import json, subprocess, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent

def run(*args):
    return subprocess.run([sys.executable, str(ROOT / "scan.py"), *args], capture_output=True, text=True)

def test_example():
    r = run(str(ROOT / "examples"))
    bom = json.loads(r.stdout)
    names = {c["name"]: c for c in bom["components"]}
    assert bom["specVersion"] == "1.5"
    assert names["PubSubClient"]["version"] == "2.8.0"
    assert not any(p["name"] == "mifsut-scan:version-pinned" for p in names["PubSubClient"]["properties"])
    assert any(p["name"] == "mifsut-scan:version-pinned" for p in names["ArduinoJson"]["properties"])
    assert names["espressif32"]["version"] == "6.9.0"
    assert names["ESPAsyncWebServer"]["version"] == "f71e3d4"
    assert "not pinned" in r.stderr

def test_strict_fails_on_unpinned():
    assert run(str(ROOT / "examples"), "--strict").returncode == 1

def test_missing_ini():
    assert run("/nonexistent").returncode == 2

def test_variables_and_extends(tmp_path):
    (tmp_path / "platformio.ini").write_text(
        "[common]\nlib_deps =\n    knolleary/PubSubClient@2.8.0\n\n[base]\nframework = arduino\n\n"
        "[env:a]\nextends = base\nplatform = espressif32@6.9.0\nlib_deps =\n    ${common.lib_deps}\n    bblanchon/ArduinoJson@7.0.4\n"
    )
    bom = json.loads(run(str(tmp_path)).stdout)
    names = {c["name"]: c for c in bom["components"]}
    assert names["PubSubClient"]["version"] == "2.8.0"
    assert names["ArduinoJson"]["version"] == "7.0.4"
    assert "arduino-esp32" in names  # v2: the framework is resolved to the real core

def test_github_purl():
    bom = json.loads(run(str(ROOT / "examples")).stdout)
    c = [c for c in bom["components"] if c["name"] == "ESPAsyncWebServer"][0]
    assert c["purl"] == "pkg:github/me-no-dev/ESPAsyncWebServer@f71e3d4"
