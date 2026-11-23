#!/usr/bin/env python3
"""fw-sbom: CycloneDX SBOM from a PlatformIO project (platformio.ini).

Reads platform, framework, board and lib_deps for every [env:*] section and
writes a CycloneDX 1.5 JSON. Flags dependencies without a pinned version,
because an unpinned dependency cannot be matched against vulnerability data.
Standard library only. Not an official tool; check the output before filing it.
"""
import argparse, configparser, datetime, json, re, sys, uuid
from pathlib import Path

PIN = re.compile(r"^\s*(?:(?P<owner>[\w.-]+)/)?(?P<name>[\w.\- ]+?)\s*(?:@\s*(?P<ver>.+))?$")


def parse_dep(raw):
    raw = raw.strip()
    if not raw or raw.startswith(("#", ";")):
        return None
    if "://" in raw or raw.endswith(".git"):
        url, _, ref = raw.partition("#")
        name = url.rstrip("/").split("/")[-1].removesuffix(".git")
        return {"name": name, "version": ref or None, "source": url, "owner": None}
    m = PIN.match(raw)
    if not m:
        return {"name": raw, "version": None, "source": None, "owner": None}
    return {"name": m["name"], "version": (m["ver"] or "").strip() or None, "source": None, "owner": m["owner"]}


def exact(v):
    return bool(v) and re.fullmatch(r"v?\d+(\.\d+){0,3}([-+][\w.]+)?|[0-9a-f]{7,40}", v) is not None


def read_ini(path):
    cp = configparser.ConfigParser(interpolation=None, strict=False, allow_no_value=True)
    cp.optionxform = str
    cp.read(path, encoding="utf-8")
    return cp


VAR = re.compile(r"\$\{([^.}]+)\.([^}]+)\}")


def expand(cp, section, key, depth=0):
    """Value of `key` in `section`, following `extends` and expanding ${section.key}."""
    if depth > 8 or not cp.has_section(section):
        return ""
    val = cp.get(section, key, fallback=None)
    if val is None:
        for parent in (cp.get(section, "extends", fallback="") or "").replace(",", " ").split():
            val = expand(cp, parent, key, depth + 1)
            if val:
                break
    val = val or ""
    return VAR.sub(lambda m: expand(cp, m[1], m[2], depth + 1), val)


def collect(cp):
    comps, seen = [], set()

    def add(kind, name, version, source=None, owner=None):
        key = (kind, owner, name, version)
        if key in seen:
            return
        seen.add(key)
        comps.append({"kind": kind, "name": name, "version": version, "source": source, "owner": owner})

    for sec in cp.sections():
        if not sec.startswith("env"):
            continue
        for k in ("platform", "framework", "board"):
            vals = expand(cp, sec, k) or (expand(cp, "env", k) if sec != "env" else "")
            for v in (vals or "").replace(",", "\n").split():
                if k == "platform":
                    n, _, ver = v.partition("@")
                    add("platform", n.split("/")[-1], ver or None, owner=None)
                elif k == "framework":
                    add("framework", v, None)
        deps = expand(cp, sec, "lib_deps") or (expand(cp, "env", "lib_deps") if sec != "env" else "")
        for line in deps.splitlines():
            d = parse_dep(line)
            if d:
                add("library", d["name"], d["version"], d["source"], d["owner"])
    return comps


def to_cyclonedx(comps, project):
    out = []
    for c in comps:
        ref = f"{c['kind']}:{c['owner'] + '/' if c['owner'] else ''}{c['name']}@{c['version'] or 'unpinned'}"
        item = {"type": "library" if c["kind"] == "library" else "framework", "bom-ref": ref, "name": c["name"]}
        if c["version"]:
            item["version"] = c["version"]
        if c["owner"]:
            item["group"] = c["owner"]
        props = [{"name": "fw-sbom:kind", "value": c["kind"]}]
        if c["kind"] != "framework" and not exact(c["version"]):
            props.append({"name": "fw-sbom:version-pinned", "value": "false"})
        gh = re.match(r"https?://github\.com/([^/]+)/([^/#]+?)(?:\.git)?/?$", c["source"] or "")
        if gh and c["version"]:
            item["purl"] = f"pkg:github/{gh[1]}/{gh[2]}@{c['version']}"
        if c["source"]:
            item["externalReferences"] = [{"type": "vcs", "url": c["source"]}]
        item["properties"] = props
        out.append(item)
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
        "serialNumber": "urn:uuid:" + str(uuid.uuid4()),
        "metadata": {
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
            "component": {"type": "firmware", "name": project},
            "tools": {"components": [{"type": "application", "name": "fw-sbom"}]},
        },
        "components": out,
    }


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("project", nargs="?", default=".", help="folder with platformio.ini")
    ap.add_argument("-o", "--output", default="-", help="output file (default stdout)")
    ap.add_argument("--strict", action="store_true", help="exit 1 if any dependency is not pinned")
    a = ap.parse_args(argv)
    root = Path(a.project)
    ini = root / "platformio.ini"
    if not ini.is_file():
        print(f"error: {ini} not found", file=sys.stderr)
        return 2
    comps = collect(read_ini(ini))
    bom = to_cyclonedx(comps, root.resolve().name)
    text = json.dumps(bom, indent=2)
    if a.output == "-":
        print(text)
    else:
        Path(a.output).write_text(text + "\n")
    loose = [c["name"] for c in comps if c["kind"] != "framework" and not exact(c["version"])]
    print(f"{len(comps)} components, {len(loose)} not pinned" + (f": {', '.join(loose)}" if loose else ""), file=sys.stderr)
    return 1 if (a.strict and loose) else 0


if __name__ == "__main__":
    sys.exit(main())
