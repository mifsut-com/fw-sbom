"""What is inside the Espressif core: platform -> arduino-esp32 -> ESP-IDF -> mbedTLS / lwIP."""
import json, re
from pathlib import Path

from .model import Component, exact, vcmp, vtuple

DATA = Path(__file__).parent / "data" / "core_map.json"

# CPE products in the NVD for each core component
CPES = {
    "esp-idf": ["cpe:2.3:a:espressif:esp-idf"],
    "arduino-esp32": ["cpe:2.3:a:espressif:arduino-esp32"],
    "mbedtls": ["cpe:2.3:a:arm:mbed_tls", "cpe:2.3:a:trustedfirmware:mbed_tls"],
    "lwip": ["cpe:2.3:a:lwip_project:lwip"],
}
REPOS = {
    "esp-idf": "https://github.com/espressif/esp-idf",
    "arduino-esp32": "https://github.com/espressif/arduino-esp32",
    "mbedtls": "https://github.com/Mbed-TLS/mbedtls",
    "lwip": "https://git.savannah.nongnu.org/git/lwip.git",
}
CHIPS = ("esp32s3", "esp32s2", "esp32c3", "esp32c6", "esp32c5", "esp32c2", "esp32h2", "esp32p4", "esp32")


def load_map():
    return json.loads(DATA.read_text(encoding="utf-8"))


def chip_of(board):
    b = (board or "").lower().replace("-", "")
    return next((c for c in CHIPS if c in b), "esp32" if b else None)


def decode_pio(spec):
    """PlatformIO package version '~3.20017.0' -> '2.0.17' (3.MMmmpp encoding)."""
    m = re.search(r"\d+\.(\d{5})\b", spec or "")
    if not m:
        return None
    n = int(m[1])
    return f"{n // 10000}.{n // 100 % 100}.{n % 100}"


def idf_eol(version, cmap):
    """True if Espressif lists this ESP-IDF release (or its branch) as end of life."""
    eol = set(cmap.get("idf_eol", []))
    t = vtuple(version)
    if not t:
        return False
    if version in eol or ".".join(map(str, t)) in eol:
        return True
    return ".".join(map(str, t[:2])) in eol


def local_platform_version(core_dir):
    pm = Path(core_dir) / "platforms" / "espressif32" / ".piopm"
    try:
        return json.loads(pm.read_text())["version"]
    except (OSError, ValueError, KeyError):
        return None


def satisfies(version, spec):
    """Rough PlatformIO/semver check for ^, ~, >= and exact specs."""
    spec = (spec or "").strip()
    if not spec or spec == "*":
        return True
    m = re.match(r"(\^|~|>=|<=|==|=)?\s*v?([\d.]+)", spec)
    if not m:
        return False
    op, base = m[1] or "=", m[2]
    v, b = vtuple(version), vtuple(base)
    if op in ("=", "=="):
        return vcmp(version, base) == 0
    if op == ">=":
        return vcmp(version, base) >= 0
    if op == "<=":
        return vcmp(version, base) <= 0
    if vcmp(version, base) < 0:
        return False
    if op == "^":
        return v[:1] == b[:1]
    return v[:2] == b[:2]  # ~


def core_components(core_entries, cmap=None, core_dir=None, overrides=None):
    """Components, notes and the top core component (env -> ref) for each environment.

    overrides: {'arduino-esp32': '2.0.17', 'esp-idf': '5.1.4'} from the command line.
    """
    cmap = cmap or load_map()
    overrides = overrides or {}
    comps, notes, roots = {}, [], {}

    def add(kind, name, version, env, parent=None, **kw):
        c = Component(kind, name, version, envs={env}, origin=kw.pop("origin", "core map"), **kw)
        c.cpe = list(CPES.get(name, []))
        c.source = REPOS.get(name)
        k = c.key()
        if k in comps:
            comps[k].envs.add(env)
            c = comps[k]
        else:
            comps[k] = c
        if parent is not None:
            parent.depends_on.add(c.ref())
        return c

    for e in core_entries:
        env, platform = e["env"], e.get("platform", "")
        pver = pkgs = None
        if not e.get("idf_only"):
            pname, _, pspec = platform.partition("@")
            if pname.split("/")[-1].strip() != "espressif32":
                if pname:
                    notes.append(f"[{env}] platform {pname} is not espressif32: core not resolved")
                continue
            pspec = pspec.strip()
            pver = pspec if exact(pspec) else None
            if not pver:
                installed = local_platform_version(core_dir) if core_dir else None
                if installed and satisfies(installed, pspec):
                    pver = installed
                    notes.append(f"[{env}] platform espressif32 not pinned ('{pspec or 'any'}'): assuming installed {installed}")
                else:
                    notes.append(f"[{env}] platform espressif32 not pinned ('{pspec or 'any'}'): pin it to know the core")
            pkgs = cmap["platforms"].get(pver.lstrip("v")) if pver else None
            if pver and pkgs is None:
                notes.append(f"[{env}] espressif32 {pver} is not in the core map: update mifsut-scan or use --core")
        platform_c = None
        board = e.get("board")
        chip = chip_of(board)

        idf_ver, parent = overrides.get("esp-idf"), None
        if "arduino" in e["frameworks"]:
            ard = overrides.get("arduino-esp32") or (decode_pio(pkgs.get("framework-arduinoespressif32")) if pkgs else None)
            if ard:
                info = cmap["arduino"].get(ard, {})
                a = add("framework", "arduino-esp32", ard, env, platform_c,
                        origin="--core" if "arduino-esp32" in overrides else f"espressif32 {pver} platform.json")
                a.purl = f"pkg:github/espressif/arduino-esp32@{ard}"
                parent = a
                roots.setdefault(env, a.ref())
                idf_ver = idf_ver or info.get("idf")
                libs = {k: info.get(k) for k in ("mbedtls", "lwip")}
                if not info:
                    notes.append(f"[{env}] arduino-esp32 {ard} is not in the core map")
            else:
                libs = {}
        elif "espidf" in e["frameworks"]:
            idf_ver = idf_ver or (decode_pio(pkgs.get("framework-espidf")) if pkgs else None)
            parent, libs = platform_c, {}
        else:
            continue
        if idf_ver:
            idf = add("core", "esp-idf", idf_ver, env, parent, origin="core map")
            idf.purl = f"pkg:github/espressif/esp-idf@v{idf_ver}"
            roots.setdefault(env, idf.ref())
            if chip:
                idf.note = f"target {chip}"
            if idf_eol(idf_ver, cmap):
                notes.append(f"[{env}] ESP-IDF {idf_ver} is END OF LIFE for Espressif: no more security fixes on that branch")
                idf.note = (idf.note + "; " if idf.note else "") + "end of life"
            idf_libs = cmap["idf"].get(idf_ver) or cmap["idf"].get(".".join(map(str, vtuple(idf_ver)[:2]))) or {}
            for lib in ("mbedtls", "lwip"):
                v = libs.get(lib) or idf_libs.get(lib)
                if v:
                    add("core", lib, v, env, idf, origin=f"bundled in ESP-IDF {idf_ver}")
    return list(comps.values()), notes, roots
