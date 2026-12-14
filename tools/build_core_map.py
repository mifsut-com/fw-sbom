#!/usr/bin/env python3
"""Build mifsut_scan/data/core_map.json: what is inside each Espressif core release.

Maps
  PlatformIO espressif32 platform version -> framework package specs
  arduino-esp32 version                   -> ESP-IDF version/commit, mbedTLS, lwIP
  ESP-IDF version                         -> mbedTLS, lwIP, end-of-life flag

Run it when Espressif or PlatformIO publish new releases and commit the result.
Uses public GitHub data only. Set GITHUB_TOKEN to avoid the 60 requests/hour limit.
"""
import json, os, re, subprocess, sys, time, urllib.request
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "mifsut_scan" / "data" / "core_map.json"
TOKEN = os.environ.get("GITHUB_TOKEN", "")


def get(url, api=False):
    req = urllib.request.Request(url, headers={"User-Agent": "mifsut-scan-build"})
    if api and TOKEN:
        req.add_header("Authorization", f"Bearer {TOKEN}")
    for attempt in range(3):
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                return r.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            time.sleep(2 + attempt * 3)
        except Exception:
            time.sleep(2 + attempt * 3)
    return None


def tags(repo, pattern):
    out = subprocess.run(["git", "ls-remote", "--tags", f"https://github.com/{repo}"], capture_output=True, text=True).stdout
    names = {l.split("refs/tags/")[1] for l in out.splitlines() if "^{}" not in l}
    return sorted((t for t in names if re.fullmatch(pattern, t)), key=lambda t: [int(x) for x in re.findall(r"\d+", t)])


def submodule_sha(repo, path, ref):
    d = get(f"https://api.github.com/repos/{repo}/contents/{path}?ref={ref}", api=True)
    try:
        return json.loads(d)["sha"] if d else None
    except (ValueError, KeyError):
        return None


def mbedtls_from_header(text):
    m = re.search(r'MBEDTLS_VERSION_STRING\s+"([^"]+)"', text or "")
    return m[1] if m else None


def lwip_from_header(text):
    if not text:
        return None
    parts = [re.search(rf"#define LWIP_VERSION_{k}\s+(\d+)", text) for k in ("MAJOR", "MINOR", "REVISION")]
    return ".".join(p[1] for p in parts) if all(parts) else None


def idf_contents(ref):
    """mbedTLS and lwIP shipped by ESP-IDF at a tag or commit."""
    res = {}
    sha = submodule_sha("espressif/esp-idf", "components/mbedtls/mbedtls", ref)
    if sha:
        res["mbedtls"] = mbedtls_from_header(get(f"https://raw.githubusercontent.com/espressif/mbedtls/{sha}/include/mbedtls/build_info.h")) \
            or mbedtls_from_header(get(f"https://raw.githubusercontent.com/espressif/mbedtls/{sha}/include/mbedtls/version.h"))
    sha = submodule_sha("espressif/esp-idf", "components/lwip/lwip", ref)
    if sha:
        res["lwip"] = lwip_from_header(get(f"https://raw.githubusercontent.com/espressif/esp-lwip/{sha}/src/include/lwip/init.h"))
    return {k: v for k, v in res.items() if v}


def idf_version_at(ref):
    t = get(f"https://raw.githubusercontent.com/espressif/esp-idf/{ref}/components/esp_common/include/esp_idf_version.h")
    if not t:
        return None
    v = [re.search(rf"#define ESP_IDF_VERSION_{k}\s+(\d+)", t) for k in ("MAJOR", "MINOR", "PATCH")]
    return ".".join(x[1] for x in v) if all(v) else None


def main():
    old = json.loads(OUT.read_text()) if OUT.exists() else {}
    data = {"generated": time.strftime("%Y-%m-%d"), "platforms": {}, "arduino": {}, "idf": {}, "idf_eol": []}

    # 1. PlatformIO espressif32 platform -> framework packages
    for t in tags("platformio/platform-espressif32", r"v\d+\.\d+\.\d+"):
        v = t[1:]
        if v in old.get("platforms", {}):
            data["platforms"][v] = old["platforms"][v]
            continue
        pj = get(f"https://raw.githubusercontent.com/platformio/platform-espressif32/{t}/platform.json")
        if not pj:
            continue
        pk = json.loads(pj).get("packages", {})
        data["platforms"][v] = {k: pk[k].get("version") for k in ("framework-arduinoespressif32", "framework-espidf") if k in pk}
        print("platform", v, data["platforms"][v], file=sys.stderr)

    # 2. arduino-esp32 -> ESP-IDF and bundled libraries
    for t in tags("espressif/arduino-esp32", r"[23]\.\d+\.\d+"):
        if "idf" in old.get("arduino", {}).get(t, {}):
            data["arduino"][t] = old["arduino"][t]
            continue
        entry = {}
        if t.startswith("2."):
            vt = get(f"https://raw.githubusercontent.com/espressif/arduino-esp32/{t}/tools/sdk/versions.txt") or ""
            m = re.search(r"esp-idf:\s*v?([\d.]+)\S*\s+([0-9a-f]+)", vt)
            if m:
                entry = {"idf": m[1], "idf_commit": m[2]}
            base = f"https://raw.githubusercontent.com/espressif/arduino-esp32/{t}/tools/sdk/esp32/include"
            if not m:  # before 2.0.5 there is no versions.txt: read the bundled header
                hv = get(f"{base}/esp_common/include/esp_idf_version.h") or ""
                v = [re.search(rf"#define ESP_IDF_VERSION_{k}\s+(\d+)", hv) for k in ("MAJOR", "MINOR", "PATCH")]
                if all(v):
                    entry = {"idf": ".".join(x[1] for x in v)}
            mb = mbedtls_from_header(get(f"{base}/mbedtls/mbedtls/include/mbedtls/version.h"))
            lw = lwip_from_header(get(f"{base}/lwip/lwip/src/include/lwip/init.h"))
            entry.update({k: v for k, v in (("mbedtls", mb), ("lwip", lw)) if v})
        else:
            tj = get(f"https://raw.githubusercontent.com/espressif/arduino-esp32/{t}/package/package_esp32_index.template.json")
            libs = None
            if tj:
                for dep in json.loads(tj)["packages"][0]["platforms"][0]["toolsDependencies"]:
                    if dep["name"] == "esp32-arduino-libs":
                        libs = dep["version"]
            m = re.search(r"idf-release_v([\d.]+)-([0-9a-f]+)", libs or "")
            if m:
                commit = m[2]
                entry = {"idf_branch": m[1], "idf_commit": commit, "arduino_libs": libs}
                full = idf_version_at(commit)
                if full:
                    entry["idf"] = full
                entry.update(idf_contents(commit))
        if entry:
            data["arduino"][t] = entry
            print("arduino", t, entry, file=sys.stderr)

    # 3. ESP-IDF releases -> mbedTLS / lwIP
    for t in tags("espressif/esp-idf", r"v[456]\.\d+(\.\d+)?"):
        v = t[1:]
        if v in old.get("idf", {}):
            data["idf"][v] = old["idf"][v]
            continue
        c = idf_contents(t)
        if c:
            data["idf"][v] = c
            print("idf", v, c, file=sys.stderr)

    # 4. End-of-life ESP-IDF releases (Espressif documentation index)
    js = get("https://dl.espressif.com/dl/esp-idf/idf_versions.js") or ""
    data["idf_eol"] = sorted({m[1].lstrip("v") for m in re.finditer(r'name:\s*"(v[\d.]+)"[^}]*end_of_life:\s*true', js)},
                             key=lambda s: [int(x) for x in s.split(".")])
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(data, indent=1, sort_keys=True) + "\n")
    print(f"wrote {OUT}: {len(data['platforms'])} platforms, {len(data['arduino'])} arduino, {len(data['idf'])} idf, {len(data['idf_eol'])} eol", file=sys.stderr)


if __name__ == "__main__":
    main()
