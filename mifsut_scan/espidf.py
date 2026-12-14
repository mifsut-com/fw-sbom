"""ESP-IDF projects: dependencies.lock of the IDF Component Manager.

Works from the lock file alone: no ESP-IDF install and no build needed (esp-idf-sbom needs a
build to read project_description.json), so it runs in any CI.
"""
from pathlib import Path

from .model import Component

REGISTRY = "https://components.espressif.com/components/"


def _scalar(v):
    v = v.strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
        return v[1:-1]
    if v in ("", "~", "null"):
        return None
    if v in ("true", "false"):
        return v == "true"
    return v


def load_yaml(text):
    """Block-style YAML subset used by dependencies.lock: maps, lists, scalars, no anchors."""
    lines = [l.rstrip() for l in text.splitlines() if l.strip() and not l.lstrip().startswith("#")]
    pos = 0

    def indent(l):
        return len(l) - len(l.lstrip(" "))

    def block(level):
        nonlocal pos
        if pos >= len(lines):
            return None
        if lines[pos].lstrip().startswith("- "):
            seq = []
            while pos < len(lines) and indent(lines[pos]) == level and lines[pos].lstrip().startswith("- "):
                item = lines[pos].lstrip()[2:]
                if ":" in item and not item.startswith(("'", '"')):
                    # list item that is a map: rewrite as a map line one level deeper
                    lines[pos] = " " * (level + 2) + item
                    seq.append(block(level + 2))
                else:
                    pos += 1
                    seq.append(_scalar(item))
            return seq
        out = {}
        while pos < len(lines) and indent(lines[pos]) == level and not lines[pos].lstrip().startswith("- "):
            key, _, rest = lines[pos].strip().partition(":")
            pos += 1
            key = _scalar(key)
            if rest.strip():
                out[key] = _scalar(rest)
            elif pos < len(lines) and (indent(lines[pos]) > level or
                                       (indent(lines[pos]) == level and lines[pos].lstrip().startswith("- "))):
                out[key] = block(indent(lines[pos]))
            else:
                out[key] = None
        return out

    return block(indent(lines[0])) if lines else {}


def collect(root):
    """(components, idf version or None, target or None) from dependencies.lock."""
    lock = Path(root) / "dependencies.lock"
    data = load_yaml(lock.read_text(encoding="utf-8")) or {}
    deps = data.get("dependencies") or {}
    direct = set(data.get("direct_dependencies") or deps.keys())
    comps, idf = {}, None
    for name, d in deps.items():
        d = d or {}
        src = (d.get("source") or {})
        if name == "idf" or src.get("type") == "idf":
            idf = d.get("version")
            continue
        owner, _, short = name.rpartition("/")
        stype = src.get("type")
        c = Component("component", short, d.get("version"), owner=owner or None, envs={"idf"},
                      origin="dependencies.lock", transitive=name not in direct)
        if stype == "service":
            c.source = REGISTRY + name
            c.purl = f"pkg:generic/{name}@{d.get('version')}?repository_url=components.espressif.com"
        elif stype == "git":
            c.source = src.get("git")
            c.note = f"git ref {src.get('git_ref') or d.get('version')}"
        elif stype in ("local", "path"):
            c.note = "local component (not tracked by the registry)"
        comps[name] = c
    for name, d in deps.items():
        if name not in comps:
            continue
        for sub in (d or {}).get("dependencies") or []:
            n = sub.get("name") if isinstance(sub, dict) else sub
            if n in comps:
                comps[name].depends_on.add(comps[n].ref())
    return list(comps.values()), idf, data.get("target")
