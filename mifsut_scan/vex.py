"""VEX: the manufacturer's decision on each vulnerability ("affects us / does not, and why").

Input file (mifsut-scan.vex.json), either a CycloneDX document with `vulnerabilities[].analysis`
or the short form:

    {"CVE-2024-28960": {"state": "not_affected", "justification": "code_not_present",
                        "detail": "PSA crypto not used", "component": "mbedtls"}}

States and justifications are the CycloneDX 1.5 ones.
"""
import json
from pathlib import Path

STATES = {"resolved", "resolved_with_pedigree", "exploitable", "in_triage", "false_positive", "not_affected"}
JUSTIFICATIONS = {"code_not_present", "code_not_reachable", "requires_configuration", "requires_dependency",
                  "requires_environment", "protected_by_compiler", "protected_at_runtime",
                  "protected_at_perimeter", "protected_by_mitigating_control"}


def load(path):
    """{vuln id: {state, justification, detail, component}}; raises ValueError on a bad file."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    out = {}
    if isinstance(data, dict) and data.get("bomFormat") == "CycloneDX":
        for v in data.get("vulnerabilities", []):
            a = v.get("analysis") or {}
            comp = None
            for af in v.get("affects", []):
                comp = af.get("ref")
            out[v["id"]] = {"state": a.get("state"), "justification": a.get("justification"),
                            "detail": a.get("detail"), "component": comp}
    elif isinstance(data, dict):
        for k, v in data.items():
            if k.startswith("$"):
                continue
            out[k] = {"state": v.get("state"), "justification": v.get("justification"),
                      "detail": v.get("detail"), "component": v.get("component")}
    else:
        raise ValueError("VEX file must be a JSON object")
    for k, v in out.items():
        if v["state"] not in STATES:
            raise ValueError(f"{k}: unknown state {v['state']!r} (use one of {', '.join(sorted(STATES))})")
        if v["justification"] and v["justification"] not in JUSTIFICATIONS:
            raise ValueError(f"{k}: unknown justification {v['justification']!r}")
    return out


def applies(entry, finding):
    """The VEX entry is for this finding (same id and, if given, same component name)."""
    comp = entry.get("component")
    return not comp or comp in finding["component"]


def analyse(findings, vex, suggestions):
    """Attach `analysis` to each finding: the VEX decision, or an automatic state with evidence."""
    for f in findings:
        e = vex.get(f["id"])
        if e and applies(e, f):
            f["analysis"] = {k: v for k, v in e.items() if v and k != "component"}
            f["analysis"]["by"] = "manufacturer (VEX file)"
        elif f.get("verdict") == "fixed-in-version":
            f["analysis"] = {"state": "false_positive", "detail": f["evidence"] + " (checked in git history)",
                             "by": "mifsut-scan (automatic)"}
        else:
            f["analysis"] = {"state": "in_triage", "by": "mifsut-scan"}
            s = suggestions.get((f["component"], f["id"]))
            if s:
                f["analysis"]["suggestion"] = (
                    f"not_affected / code_not_present? {s['feature']}: {s['bytes']} bytes linked "
                    f"({'not in the firmware' if s['strength'] == 'absent' else 'init stubs only'}). Confirm in the VEX file.")
    return findings


def template(findings):
    """A VEX file to fill in, with every open finding and the suggestions as hints."""
    out = {"$comment": "Fill in state (not_affected, exploitable, resolved, in_triage, false_positive) "
                       "and, for not_affected, a justification. Keep it in the repo next to platformio.ini."}
    for f in findings:
        if f["analysis"]["by"] != "mifsut-scan":
            continue
        name = f["component"].split(":", 1)[1].split("@")[0].split("/")[-1]
        hint = f["analysis"].get("suggestion")
        out[f["id"]] = {"component": name, "state": "in_triage", "justification": None,
                        "detail": hint or ""}
    return out
