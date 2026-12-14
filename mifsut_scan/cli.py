"""Command line: mifsut-scan [project] [-o sbom.json] [--check] [--vex FILE] [--report report.md]."""
import argparse, datetime, json, os, sys
from pathlib import Path

from . import __version__, core, cyclonedx, espidf, linkmap, platformio, report, vex as vexmod

SEVERITY = ["low", "medium", "high", "critical"]


def build(root, env=None, overrides=None, core_dir=None):
    """Components and notes for a PlatformIO or ESP-IDF project."""
    root = Path(root)
    if (root / "platformio.ini").is_file():
        comps, entries = platformio.collect(root, env)
        cc, notes, roots = core.core_components(entries, core_dir=core_dir, overrides=overrides)
        for c in comps:
            if c.kind == "platform":
                for e in c.envs:
                    if e in roots:
                        c.depends_on.add(roots[e])
        if (root / "dependencies.lock").is_file():  # PlatformIO + ESP-IDF framework with managed components
            more, _, _ = espidf.collect(root)
            comps += more
        return comps + cc, notes
    if (root / "dependencies.lock").is_file():
        comps, idf, target = espidf.collect(root)
        ov = dict(overrides or {})
        if idf and "esp-idf" not in ov:
            ov["esp-idf"] = idf
        cc, notes, _ = core.core_components([{"env": "idf", "frameworks": ["espidf"], "board": target, "idf_only": True}],
                                            overrides=ov)
        if not idf and "esp-idf" not in ov:
            notes.append("dependencies.lock has no idf version: use --core esp-idf=X.Y.Z")
        return comps + cc, notes
    raise FileNotFoundError(f"no platformio.ini or dependencies.lock in {root}")


def parse_core(values):
    out = {}
    for v in values or []:
        k, _, val = v.partition("=")
        if k not in ("arduino-esp32", "esp-idf") or not val:
            raise SystemExit(f"--core expects arduino-esp32=X.Y.Z or esp-idf=X.Y.Z, got {v!r}")
        out[k] = val.lstrip("v")
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(prog="mifsut-scan", description="SBOM, known vulnerabilities and CRA evidence for ESP32 firmware "
                                 "(PlatformIO/Arduino and ESP-IDF).")
    ap.add_argument("project", nargs="?", default=".", help="folder with platformio.ini or dependencies.lock")
    ap.add_argument("-o", "--output", default="-", help="CycloneDX JSON output (default stdout; '' to skip)")
    ap.add_argument("--env", help="only this PlatformIO environment")
    ap.add_argument("--strict", action="store_true", help="exit 1 if a dependency is declared without an exact version")
    ap.add_argument("--check", action="store_true", help="look up known vulnerabilities (NVD, Espressif advisories, OSV)")
    ap.add_argument("--fail-on", choices=SEVERITY, help="with --check: exit 1 if an undecided vulnerability is this severe or worse")
    ap.add_argument("--vex", help="VEX file with your decisions (default: mifsut-scan.vex.json in the project, if present)")
    ap.add_argument("--vex-template", help="write a VEX file to fill in with the open findings")
    ap.add_argument("--report", help="write a Markdown report for the CRA technical file")
    ap.add_argument("--lang", default="en", choices=["en", "es"], help="report language")
    ap.add_argument("--core", action="append", metavar="NAME=VERSION", help="force arduino-esp32=… or esp-idf=… if it cannot be resolved")
    ap.add_argument("--map", help="linker map file (default: .pio/build/*/firmware.map or build/*.map)")
    ap.add_argument("--refresh", action="store_true", help="ignore the 24 h cache of vulnerability data")
    ap.add_argument("--no-git", action="store_true", help="do not check fix commits in git history")
    ap.add_argument("--version", action="version", version=f"mifsut-scan {__version__}")
    a = ap.parse_args(argv)

    root = Path(a.project)
    core_dir = os.environ.get("PLATFORMIO_CORE_DIR") or str(Path.home() / ".platformio")
    try:
        comps, notes = build(root, a.env, parse_core(a.core), core_dir)
    except FileNotFoundError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2

    findings = unassessed = None
    errors, sources, map_info = [], [], None
    if a.check or a.report or a.vex_template:
        from . import vulns
        eol = [c.ref() for c in comps if c.note and "end of life" in c.note]
        findings, unassessed, errors = vulns.check(comps, eol, refresh=a.refresh, verify_git=not a.no_git)
        sources = ["NVD (CPE)", "Espressif security advisories (GitHub)", "OSV.dev"] + ([] if a.no_git else ["git history (fix commits)"])
        sources = [f"{s} — {datetime.date.today().isoformat()}" for s in sources]
        maps = [Path(a.map)] if a.map else linkmap.find_maps(root)
        sizes = linkmap.linked_bytes(maps[0]) if maps else {}
        if maps:
            map_info = f"{maps[0].name}, {datetime.datetime.fromtimestamp(maps[0].stat().st_mtime).date().isoformat()}"
        sugg = {}
        for f in findings + unassessed:
            s = linkmap.suggest(f, sizes)
            if s:
                sugg[(f["component"], f["id"])] = s
                if f in unassessed:
                    f["suggestion"] = s
        vex_path = Path(a.vex) if a.vex else root / "mifsut-scan.vex.json"
        if not a.vex and not vex_path.is_file() and (root / "fw-sbom.vex.json").is_file():
            vex_path = root / "fw-sbom.vex.json"  # name used up to v2 (fw-sbom)
        decisions = {}
        if vex_path.is_file():
            try:
                decisions = vexmod.load(vex_path)
            except (ValueError, KeyError) as e:
                print(f"error: {vex_path}: {e}", file=sys.stderr)
                return 2
        elif a.vex:
            print(f"error: {vex_path} not found", file=sys.stderr)
            return 2
        vexmod.analyse(findings, decisions, sugg)
        for u in unassessed:  # the manufacturer can also decide on advisories the vendor did not assess
            e = decisions.get(u["id"])
            if e and vexmod.applies(e, u):
                u["analysis"] = {k: v for k, v in e.items() if v and k != "component"}
        for u in unassessed:
            if u.get("suggestion"):
                s = u["suggestion"]
                u["description"] = f"[{s['feature']}: {s['bytes']} bytes linked] " + (u.get("description") or "")

    if a.output != "":
        doc = cyclonedx.bom(root.resolve().name, comps, findings, notes)
        text = json.dumps(doc, indent=2, ensure_ascii=False)
        if a.output == "-":
            print(text)
        else:
            Path(a.output).write_text(text + "\n", encoding="utf-8")
    if a.report:
        Path(a.report).write_text(report.render(root.resolve().name, comps, findings, unassessed, notes, sources, a.lang, map_info),
                                  encoding="utf-8")
    if a.vex_template:
        Path(a.vex_template).write_text(json.dumps(vexmod.template(findings), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    loose = [c.name for c in comps if c.kind in ("library", "component", "platform") and not c.declared_pinned]
    msg = f"{len(comps)} components ({sum(c.transitive for c in comps)} transitive), {len(loose)} not pinned"
    msg += f": {', '.join(loose)}" if loose else ""
    print(msg, file=sys.stderr)
    for n in notes:
        print(f"note: {n}", file=sys.stderr)
    code = 1 if (a.strict and loose) else 0
    if findings is not None:
        open_ = [f for f in findings if f["analysis"]["state"] in ("in_triage", "exploitable")]
        expl = sum(f["analysis"]["state"] == "exploitable" for f in findings)
        un_dec = sum("analysis" in u for u in unassessed)
        print(f"{len(findings)} known vulnerabilities: {len(open_) - expl} to decide, {expl} exploitable, "
              f"{len(findings) - len(open_)} not affected or dismissed; {len(unassessed)} vendor advisories not assessed "
              f"for this version ({un_dec} decided in the VEX file)", file=sys.stderr)
        for e in errors:
            print(f"warning: source unavailable: {e}", file=sys.stderr)
        if a.fail_on:
            lim = SEVERITY.index(a.fail_on)
            bad = [f for f in open_ if f.get("severity") in SEVERITY and SEVERITY.index(f["severity"]) >= lim]
            if bad:
                print(f"fail: {len(bad)} open (to decide or exploitable) at {a.fail_on} or above: "
                      f"{', '.join(f['id'] for f in bad[:10])}", file=sys.stderr)
                code = 1
            if errors:
                code = code or 3
    return code


if __name__ == "__main__":
    sys.exit(main())
