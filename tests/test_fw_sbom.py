import json, subprocess, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent

def run(*args):
    return subprocess.run([sys.executable, str(ROOT / "fw_sbom.py"), *args], capture_output=True, text=True)

def test_example():
    r = run(str(ROOT / "examples"))
    bom = json.loads(r.stdout)
    names = {c["name"]: c for c in bom["components"]}
    assert bom["specVersion"] == "1.5"
    assert names["PubSubClient"]["version"] == "2.8.0"
    assert not any(p["name"] == "fw-sbom:version-pinned" for p in names["PubSubClient"]["properties"])
    assert any(p["name"] == "fw-sbom:version-pinned" for p in names["ArduinoJson"]["properties"])
    assert names["espressif32"]["version"] == "6.9.0"
    assert names["ESPAsyncWebServer"]["version"] == "f71e3d4"
    assert "not pinned" in r.stderr

def test_strict_fails_on_unpinned():
    assert run(str(ROOT / "examples"), "--strict").returncode == 1

def test_missing_ini():
    assert run("/nonexistent").returncode == 2
