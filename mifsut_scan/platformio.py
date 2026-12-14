"""PlatformIO projects: platformio.ini (declared) and .pio/libdeps (resolved)."""
import configparser, json, re
from pathlib import Path

from .model import Component

PIN = re.compile(r"^\s*(?:(?P<owner>[\w.-]+)/)?(?P<name>[\w.\- ]+?)\s*(?:@\s*(?P<ver>.+))?$")
VAR = re.compile(r"\$\{([^.}]+)\.([^}]+)\}")
GH = re.compile(r"https?://github\.com/([^/]+)/([^/#]+?)(?:\.git)?/?$")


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


def read_ini(path):
    cp = configparser.ConfigParser(interpolation=None, strict=False, allow_no_value=True)
    cp.optionxform = str
    cp.read(path, encoding="utf-8")
    return cp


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


def env_value(cp, sec, key):
    return expand(cp, sec, key) or (expand(cp, "env", key) if sec != "env" else "")


def envs(cp):
    """[env:*] sections; a bare [env] counts only if there is no named one."""
    named = [s for s in cp.sections() if s.startswith("env:")]
    return named or [s for s in cp.sections() if s == "env"]


def _norm(s):
    return re.sub(r"[^a-z0-9]", "", (s or "").lower())


def read_libdir(d):
    """One installed library in .pio/libdeps/<env>/<lib>: exact version, owner, repo, dependencies."""
    meta = {"name": d.name, "version": None, "owner": None, "repo": None, "deps": []}
    pm = d / ".piopm"
    if pm.is_file():
        try:
            j = json.loads(pm.read_text(encoding="utf-8"))
            meta.update(name=j.get("name") or meta["name"], version=j.get("version"))
            spec = j.get("spec") or {}
            meta["owner"] = spec.get("owner")
            if spec.get("uri"):
                meta["repo"] = spec["uri"]
        except (ValueError, OSError):
            pass
    lj = d / "library.json"
    if lj.is_file():
        try:
            j = json.loads(lj.read_text(encoding="utf-8"))
            meta["version"] = meta["version"] or j.get("version")
            repo = j.get("repository")
            meta["repo"] = meta["repo"] or (repo.get("url") if isinstance(repo, dict) else repo)
            deps = j.get("dependencies") or []
            if isinstance(deps, dict):
                deps = [{"name": k, "version": v} for k, v in deps.items()]
            meta["deps"] = [x for x in deps if isinstance(x, dict) and x.get("name")]
        except (ValueError, OSError):
            pass
    lp = d / "library.properties"
    if lp.is_file():
        props = dict(l.split("=", 1) for l in lp.read_text(encoding="utf-8", errors="replace").splitlines() if "=" in l)
        meta["version"] = meta["version"] or props.get("version", "").strip() or None
        meta["repo"] = meta["repo"] or props.get("url", "").strip() or None
        if not meta["deps"] and props.get("depends"):
            meta["deps"] = [{"name": n.strip()} for n in props["depends"].split(",") if n.strip()]
    return meta


def dep_applies(dep, platform):
    plats = dep.get("platforms")
    if not plats or plats == "*":
        return True
    plats = [plats] if isinstance(plats, str) else plats
    return platform in plats or "*" in plats


def collect(root, env_filter=None):
    """Components of a PlatformIO project (all [env:*] or just one)."""
    root = Path(root)
    cp = read_ini(root / "platformio.ini")
    comps, chosen = {}, [e for e in envs(cp) if not env_filter or e in (env_filter, f"env:{env_filter}")]
    core = []  # (env, platform spec, frameworks, board)

    def add(c):
        k = c.key()
        if k in comps:
            comps[k].envs |= c.envs
            comps[k].depends_on |= c.depends_on
            if not c.transitive:
                comps[k].transitive = False
                comps[k].declared = comps[k].declared or c.declared
            if c.scope == "required":
                comps[k].scope = "required"
        else:
            comps[k] = c
        return comps[k]

    for sec in chosen:
        env = sec.split(":", 1)[-1]
        platform = env_value(cp, sec, "platform").strip()
        frameworks = env_value(cp, sec, "framework").replace(",", " ").split()
        board = env_value(cp, sec, "board").strip() or None
        core.append({"env": env, "platform": platform, "frameworks": frameworks, "board": board})
        pname, _, pver = platform.partition("@")
        pname = pname.split("/")[-1].strip()
        if pname:
            add(Component("platform", pname, pver.strip() or None, envs={env}, origin="platformio.ini"))

        declared = [d for d in map(parse_dep, env_value(cp, sec, "lib_deps").splitlines()) if d]
        libdir = root / ".pio" / "libdeps" / env
        installed = {}
        if libdir.is_dir():
            for d in libdir.iterdir():
                if d.is_dir():
                    m = read_libdir(d)
                    installed[_norm(m["name"])] = m
        used = set()

        def from_installed(m, declared_ver, direct):
            gh = GH.match(m["repo"] or "")
            c = Component("library", m["name"], m["version"], owner=m["owner"] or (gh[1] if gh else None),
                          source=m["repo"], declared=declared_ver, envs={env},
                          scope="required", origin=".pio/libdeps" if not direct else "platformio.ini + .pio/libdeps",
                          transitive=not direct)
            return add(c)

        direct_refs = []
        for d in declared:
            m = installed.get(_norm(d["name"]))
            if m:
                used.add(_norm(d["name"]))
                c = from_installed(m, d["version"], True)
                if not c.source and d["source"]:
                    c.source = d["source"]
            else:
                c = add(Component("library", d["name"], d["version"], owner=d["owner"], source=d["source"],
                                  declared=d["version"], envs={env}, origin="platformio.ini"))
            direct_refs.append(c)

        # transitive: walk library.json dependencies of what is installed
        pkey = pname
        queue = list(direct_refs)
        seen = set()
        while queue:
            parent = queue.pop()
            if parent.key() in seen:
                continue
            seen.add(parent.key())
            m = installed.get(_norm(parent.name))
            if not m:
                continue
            for dep in m["deps"]:
                if not dep_applies(dep, pkey):
                    continue
                child_meta = installed.get(_norm(dep["name"]))
                if not child_meta:
                    continue
                used.add(_norm(dep["name"]))
                child = from_installed(child_meta, dep.get("version"), False)
                parent.depends_on.add(child.ref())
                queue.append(child)

        # installed but not explained (e.g. pulled by the LDF from #include)
        for k, m in installed.items():
            if k not in used:
                from_installed(m, None, False).origin = ".pio/libdeps (not declared)"
    return list(comps.values()), core
