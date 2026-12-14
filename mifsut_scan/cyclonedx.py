"""CycloneDX 1.5 JSON: components, dependency graph and (optionally) vulnerabilities with VEX analysis."""
import datetime, re, uuid

from . import __version__

GH = re.compile(r"https?://github\.com/([^/]+)/([^/#]+?)(?:\.git)?/?$")
TYPES = {"library": "library", "component": "library", "core": "library", "framework": "framework", "platform": "platform"}


def component(c):
    item = {"type": TYPES.get(c.kind, "library"), "bom-ref": c.ref(), "name": c.name}
    if c.version:
        item["version"] = c.version
    if c.owner:
        item["group"] = c.owner
    gh = GH.match(c.source or "")
    if c.purl:
        item["purl"] = c.purl
    elif gh and c.version:
        item["purl"] = f"pkg:github/{gh[1]}/{gh[2]}@{c.version}"
    if c.cpe and c.version:
        p = c.cpe[0].split(":")
        item["cpe"] = f"cpe:2.3:a:{p[3]}:{p[4]}:{c.version}:*:*:*:*:*:*:*"
    if c.source:
        item["externalReferences"] = [{"type": "vcs" if "components.espressif" not in c.source else "distribution",
                                       "url": c.source}]
    props = [{"name": "mifsut-scan:kind", "value": c.kind},
             {"name": "mifsut-scan:origin", "value": c.origin}]
    if c.declared and c.declared != c.version:
        props.append({"name": "mifsut-scan:declared", "value": c.declared})
    if c.kind in ("library", "component", "platform") and not c.declared_pinned:
        props.append({"name": "mifsut-scan:version-pinned", "value": "false"})
    if c.transitive:
        props.append({"name": "mifsut-scan:transitive", "value": "true"})
    if c.envs:
        props.append({"name": "mifsut-scan:environments", "value": ",".join(sorted(c.envs))})
    if c.note:
        props.append({"name": "mifsut-scan:note", "value": c.note})
    item["properties"] = props
    return item


SEV = {"critical", "high", "medium", "low", "info", "none", "unknown"}


def vulnerability(f):
    v = {"bom-ref": f"vuln:{f['id']}:{f['component']}", "id": f["id"],
         "source": {"name": f["source"].split(", ")[0], "url": f.get("url")},
         "description": (f.get("description") or "")[:2000],
         "affects": [{"ref": f["component"]}]}
    if f.get("score") is not None or f.get("severity"):
        r = {"severity": f.get("severity") if f.get("severity") in SEV else "unknown"}
        if f.get("score") is not None:
            r["score"] = f["score"]
        if f.get("method"):
            m = f["method"].replace(" ", "").lower()
            r["method"] = {"cvssv31": "CVSSv31", "cvssv30": "CVSSv3", "cvssv40": "CVSSv4", "cvssv2": "CVSSv2"}.get(m, "other")
        v["ratings"] = [r]
    if f.get("published"):
        v["published"] = f["published"] + "T00:00:00Z"
    refs = [x for x in (f.get("ghsa"), f.get("osv")) if x]
    if refs:
        v["references"] = [{"id": x, "source": {"name": "GitHub" if x.startswith("GHSA") else "OSV"}} for x in refs]
    a = f.get("analysis") or {}
    if a:
        an = {"state": a["state"]}
        if a.get("justification"):
            an["justification"] = a["justification"]
        detail = "; ".join(x for x in (a.get("detail"), a.get("suggestion"), f"by {a.get('by')}" if a.get("by") else None) if x)
        if detail:
            an["detail"] = detail
        v["analysis"] = an
    if f.get("fixed"):
        v["recommendation"] = f"Upgrade to {f['fixed']} or later (NVD range)"
    return v


def bom(project, comps, findings=None, notes=None):
    refs = {c.ref() for c in comps}
    doc = {
        "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
        "serialNumber": "urn:uuid:" + str(uuid.uuid4()),
        "metadata": {
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
            "component": {"type": "firmware", "bom-ref": f"firmware:{project}", "name": project},
            "tools": {"components": [{"type": "application", "name": "mifsut-scan", "version": __version__,
                                      "externalReferences": [{"type": "vcs", "url": "https://github.com/mifsut-com/mifsut-scan"}]}]},
            "properties": [{"name": "mifsut-scan:note", "value": n} for n in (notes or [])],
        },
        "components": [component(c) for c in comps],
    }
    top = sorted(c.ref() for c in comps if not c.transitive and c.kind in ("platform", "library", "component"))
    deps = [{"ref": f"firmware:{project}", "dependsOn": top}]
    for c in comps:
        deps.append({"ref": c.ref(), "dependsOn": sorted(d for d in c.depends_on if d in refs)})
    doc["dependencies"] = deps
    if findings is not None:
        doc["vulnerabilities"] = [vulnerability(f) for f in findings]
    return doc
