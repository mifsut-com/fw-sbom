"""v2: transitive libraries, Espressif core, ESP-IDF lock files, vulnerabilities (offline), VEX, report."""
import json, subprocess, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from mifsut_scan import core, cyclonedx, espidf, linkmap, platformio, report, vex, vulns  # noqa: E402
from mifsut_scan.model import Component, exact, vcmp  # noqa: E402

FIX = ROOT / "tests" / "fixtures"


def make_pio(tmp, map_text=None):
    (tmp / "platformio.ini").write_text(
        "[env:dev]\nplatform = espressif32@6.12.0\nboard = esp32-s3-devkitc-1\nframework = arduino\n"
        "lib_deps =\n    ayushsharma82/ElegantOTA @ ^3.1.0\n    bblanchon/ArduinoJson@7.4.3\n")
    libs = tmp / ".pio" / "libdeps" / "dev"
    for name, owner, ver, deps in [
        ("ElegantOTA", "ayushsharma82", "3.1.7", [{"owner": "esp32async", "name": "ESPAsyncWebServer", "version": "^3.7.3",
                                                   "platforms": ["espressif32"]}]),
        ("ESPAsyncWebServer", "esp32async", "3.12.1", [{"owner": "ESP32Async", "name": "AsyncTCP", "version": "^3.5.0",
                                                        "platforms": ["espressif32"]},
                                                       {"name": "Hash", "platforms": ["espressif8266"]}]),
        ("AsyncTCP", "esp32async", "3.6.1", []),
        ("ArduinoJson", "bblanchon", "7.4.3", []),
    ]:
        d = libs / name
        d.mkdir(parents=True)
        (d / ".piopm").write_text(json.dumps({"type": "library", "name": name, "version": ver, "spec": {"owner": owner}}))
        (d / "library.json").write_text(json.dumps({"name": name, "version": ver, "dependencies": deps,
                                                    "repository": {"url": f"https://github.com/{owner}/{name}.git"}}))
    if map_text:
        b = tmp / ".pio" / "build" / "dev"
        b.mkdir(parents=True)
        (b / "firmware.map").write_text(map_text)
    return tmp


MAP = """Archive member included to satisfy reference by file (symbol)
Linker script and memory map
 .text.a        0x42000000      0x400 /x/lib/libmbedcrypto.a(aes.o)
 .text.b        0x42000400      0x100 /x/lib/libbt.a(bt.o)
 .text.c        0x42000500     0x9000 /x/lib/liblwip.a(tcp.o)
"""


def test_exact_and_compare():
    assert exact("1.2.3") and exact("v4.4") and exact("f71e3d4")
    assert not exact("^7") and not exact("~3.1.0") and not exact(None)
    assert vcmp("2.28.7", "2.28.10") < 0 and vcmp("v4.4.7", "4.4.7") == 0


def test_transitive_from_libdeps(tmp_path):
    comps, entries = platformio.collect(make_pio(tmp_path))
    by = {c.name: c for c in comps}
    assert by["ElegantOTA"].version == "3.1.7" and by["ElegantOTA"].declared == "^3.1.0"
    assert by["ESPAsyncWebServer"].transitive and by["AsyncTCP"].transitive
    assert "Hash" not in by  # dependency for another platform
    assert by["ESPAsyncWebServer"].ref() in by["ElegantOTA"].depends_on
    assert entries[0]["platform"] == "espressif32@6.12.0"


def test_core_chain_and_eol():
    cmap = core.load_map()
    cc, notes, roots = core.core_components([{"env": "dev", "platform": "espressif32@6.12.0",
                                              "frameworks": ["arduino"], "board": "esp32-s3-devkitc-1"}], cmap)
    by = {c.name: c for c in cc}
    assert by["arduino-esp32"].version == "2.0.17"
    assert by["esp-idf"].version == "4.4.7" and "end of life" in by["esp-idf"].note
    assert by["mbedtls"].version == "2.28.7" and by["lwip"].version == "2.1.2"
    assert roots["dev"] == by["arduino-esp32"].ref()
    assert any("END OF LIFE" in n for n in notes)
    assert core.decode_pio("~3.20017.0") == "2.0.17" and core.decode_pio("~3.50500.0") == "5.5.0"


def test_old_arduino_in_core_map():
    assert core.load_map()["arduino"]["2.0.3"]["idf"].startswith("4.4")


def test_unpinned_platform_is_reported():
    _, notes, _ = core.core_components([{"env": "x", "platform": "espressif32", "frameworks": ["arduino"], "board": "esp32dev"}],
                                       core_dir="/nonexistent")
    assert any("not pinned" in n for n in notes)


def test_espidf_lock():
    comps, idf, target = espidf.collect(FIX / "idf_project")
    assert idf == "5.1.2" and target == "esp32c3"
    assert {c.name: c.version for c in comps} == {"mdns": "1.4.2", "esp_websocket_client": "1.2.3"}


def test_nvd_range_matching(monkeypatch):
    cves = [
        {"id": "CVE-A", "descriptions": [{"lang": "en", "value": "flaw in Mbed TLS ssl handshake"}],
         "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 7.5, "baseSeverity": "HIGH"}}]},
         "configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:arm:mbed_tls:*:*:*:*:*:*:*:*",
                                                      "versionStartIncluding": "2.18.0", "versionEndExcluding": "2.28.8"}]}]}]},
        {"id": "CVE-B", "descriptions": [], "metrics": {},
         "configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:arm:mbed_tls:*:*:*:*:*:*:*:*",
                                                      "versionEndExcluding": "2.28.0"}]}]}]},
    ]
    monkeypatch.setattr(vulns, "nvd_product", lambda prefix, refresh=False: cves if "arm" in prefix else [])
    c = Component("core", "mbedtls", "2.28.7", cpe=["cpe:2.3:a:arm:mbed_tls"])
    hits, _ = vulns.nvd_matches(c)
    assert [h["id"] for h in hits] == ["CVE-A"] and hits[0]["severity"] == "high" and hits[0]["fixed"] == "2.28.8"


def test_espidf_branch_rule(monkeypatch):
    def cve(i, *versions):
        return {"id": i, "descriptions": [], "metrics": {}, "configurations": [{"nodes": [{"cpeMatch": [
            {"vulnerable": True, "criteria": f"cpe:2.3:a:espressif:esp-idf:{v}:*:*:*:*:*:*:*"} for v in versions]}]}]}
    data = [cve("CVE-OLD", "4.4.6", "5.0.6"), cve("CVE-SAME", "4.4.8", "5.1.3"), cve("CVE-NEW", "5.1.6", "5.2.5")]
    monkeypatch.setattr(vulns, "nvd_product", lambda prefix, refresh=False: data)
    c = Component("core", "esp-idf", "4.4.7", cpe=["cpe:2.3:a:espressif:esp-idf"])
    hits, un = vulns.nvd_matches(c)
    assert [h["id"] for h in hits] == ["CVE-SAME"]  # 4.4.7 <= 4.4.8 on the same branch
    assert [u["id"] for u in un] == ["CVE-NEW"]  # 4.4 branch not listed; CVE-OLD lists 4.4.6 -> fixed


def test_linkmap_suggestion(tmp_path):
    m = tmp_path / "firmware.map"
    m.write_text(MAP)
    sizes = linkmap.linked_bytes(m)
    assert sizes["libmbedcrypto.a"] == 0x400 and sizes["liblwip.a"] == 0x9000
    s = linkmap.suggest({"description": "Mbed TLS: crash in the TLS handshake"}, sizes)
    assert s["feature"].startswith("TLS") and s["strength"] == "absent"
    assert linkmap.suggest({"description": "Bluetooth L2CAP overflow"}, sizes)["strength"] == "stubs only"
    assert linkmap.suggest({"description": "lwIP TCP overflow"}, sizes) is None
    assert linkmap.suggest({"description": "Mbed TLS AES side channel"}, sizes) is None


def test_vex_load_and_analyse(tmp_path):
    p = tmp_path / "v.json"
    p.write_text(json.dumps({"CVE-A": {"state": "not_affected", "justification": "code_not_present",
                                       "detail": "no TLS", "component": "mbedtls"}}))
    d = vex.load(p)
    fs = [{"id": "CVE-A", "component": "core:mbedtls@2.28.7"}, {"id": "CVE-B", "component": "core:mbedtls@2.28.7"},
          {"id": "CVE-C", "component": "core:mbedtls@2.28.7", "verdict": "fixed-in-version", "evidence": "fix commit x is in tag"}]
    vex.analyse(fs, d, {})
    assert [f["analysis"]["state"] for f in fs] == ["not_affected", "in_triage", "false_positive"]
    assert list(vex.template(fs)) == ["$comment", "CVE-B"]
    p.write_text(json.dumps({"CVE-A": {"state": "maybe"}}))
    try:
        vex.load(p)
        assert False
    except ValueError:
        pass


def test_bom_and_report(tmp_path):
    comps, entries = platformio.collect(make_pio(tmp_path))
    cc, notes, _ = core.core_components(entries)
    f = [{"id": "CVE-A", "component": "core:mbedtls@2.28.7", "source": "NVD", "url": "u", "severity": "high", "score": 7.5,
          "method": "CVSS v31", "description": "x", "fixed": "2.28.8", "published": "2024-03-01",
          "analysis": {"state": "in_triage", "by": "mifsut-scan"}}]
    doc = cyclonedx.bom("demo", comps + cc, f, notes)
    assert doc["specVersion"] == "1.5" and doc["vulnerabilities"][0]["ratings"][0]["method"] == "CVSSv31"
    refs = {c["bom-ref"] for c in doc["components"]}
    assert all(d in refs for dep in doc["dependencies"][1:] for d in dep["dependsOn"])
    md = report.render("demo", comps + cc, f, [], notes, ["NVD"], "es")
    assert "CVE-A" in md and "fin de soporte" in md.lower()


def test_cli_offline(tmp_path, monkeypatch):
    make_pio(tmp_path, MAP)
    monkeypatch.setattr(vulns, "check", lambda comps, eol, refresh=False, verify_git=True: (
        [{"id": "CVE-T", "component": "core:mbedtls@2.28.7", "source": "NVD", "url": "u", "severity": "critical",
          "score": 9.8, "description": "Mbed TLS TLS 1.2 handshake overflow", "fixed": None}], [], []))
    from mifsut_scan import cli
    out = tmp_path / "sbom.json"
    rep = tmp_path / "r.md"
    code = cli.main([str(tmp_path), "--check", "-o", str(out), "--report", str(rep), "--fail-on", "high"])
    assert code == 1  # undecided critical
    doc = json.loads(out.read_text())
    v = doc["vulnerabilities"][0]
    assert v["analysis"]["state"] == "in_triage" and "code_not_present" in v["analysis"]["detail"]
    (tmp_path / "mifsut-scan.vex.json").write_text(json.dumps({"CVE-T": {"state": "not_affected", "justification": "code_not_present"}}))
    assert cli.main([str(tmp_path), "--check", "-o", "", "--fail-on", "high"]) == 0


def test_shim_runs():
    r = subprocess.run([sys.executable, str(ROOT / "scan.py"), "--version"], capture_output=True, text=True)
    assert r.returncode == 0 and "mifsut-scan 3." in r.stdout


def test_vex_applies_to_unassessed(tmp_path, monkeypatch):
    make_pio(tmp_path)
    monkeypatch.setattr(vulns, "check", lambda comps, eol, refresh=False, verify_git=True: (
        [], [{"id": "CVE-U", "component": "core:esp-idf@4.4.7", "source": "Espressif advisory", "url": "u",
              "severity": "high", "description": "DNS cache overflow"}], []))
    (tmp_path / "mifsut-scan.vex.json").write_text(json.dumps({"CVE-U": {"state": "not_affected", "justification": "code_not_present",
                                                                      "detail": "single-address cache"}}))
    from mifsut_scan import cli
    rep = tmp_path / "r.md"
    assert cli.main([str(tmp_path), "--check", "-o", "", "--report", str(rep)]) == 0
    assert "**not_affected** (code_not_present): single-address cache" in rep.read_text()


def test_old_vex_file_name_still_read(tmp_path, monkeypatch):
    make_pio(tmp_path)
    monkeypatch.setattr(vulns, "check", lambda comps, eol, refresh=False, verify_git=True: (
        [{"id": "CVE-T", "component": "core:mbedtls@2.28.7", "source": "NVD", "url": "u", "severity": "high",
          "score": 7.5, "description": "x", "fixed": None}], [], []))
    (tmp_path / "fw-sbom.vex.json").write_text(json.dumps({"CVE-T": {"state": "not_affected", "justification": "code_not_present"}}))
    from mifsut_scan import cli
    assert cli.main([str(tmp_path), "--check", "-o", "", "--fail-on", "high"]) == 0
