"""Known vulnerabilities for the components: NVD (core), Espressif advisories (ESP-IDF), OSV (libraries).

Network access only here. Responses are cached in ~/.cache/mifsut-scan for 24 h.
Free sources only; set NVD_API_KEY to go faster (optional, free).
"""
import hashlib, json, os, re, time, urllib.error, urllib.request
from pathlib import Path

from .model import vcmp, vtuple

UA = {"User-Agent": "mifsut-scan (+https://github.com/mifsut-com/mifsut-scan)"}
CACHE = Path(os.environ.get("MIFSUT_SCAN_CACHE") or os.environ.get("FW_SBOM_CACHE") or Path.home() / ".cache" / "mifsut-scan")
TTL = 24 * 3600
NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"


class Offline(Exception):
    pass


def _http(url, data=None, headers=None, timeout=60):
    req = urllib.request.Request(url, data=json.dumps(data).encode() if data is not None else None,
                                 headers={**UA, **(headers or {}), **({"Content-Type": "application/json"} if data is not None else {})})
    last = None
    for attempt in range(4):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            last = e
            time.sleep(6 * (attempt + 1) if e.code in (403, 429, 503) else 2)
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            last = e
            time.sleep(2)
    raise Offline(f"{url.split('?')[0]}: {last}")


def _cached(name, fetch, refresh=False):
    f = CACHE / name
    if not refresh and f.is_file() and time.time() - f.stat().st_mtime < TTL:
        return json.loads(f.read_text())
    data = fetch()
    CACHE.mkdir(parents=True, exist_ok=True)
    f.write_text(json.dumps(data))
    return data


# ---------- NVD ----------

def nvd_product(cpe_prefix, refresh=False):
    """All CVEs that mention a CPE product (e.g. cpe:2.3:a:arm:mbed_tls), cached."""
    def fetch():
        key = os.environ.get("NVD_API_KEY")
        out, start = [], 0
        while True:
            d = _http(f"{NVD}?virtualMatchString={cpe_prefix}&resultsPerPage=2000&startIndex={start}",
                      headers={"apiKey": key} if key else None)
            if d is None:
                break
            out += [v["cve"] for v in d.get("vulnerabilities", [])]
            start += d.get("resultsPerPage", 0)
            if not d.get("resultsPerPage") or start >= d.get("totalResults", 0):
                break
            time.sleep(1 if key else 6)
        return out
    name = "nvd-" + re.sub(r"[^a-z0-9]+", "_", cpe_prefix.lower().split("cpe:2.3:a:")[-1]) + ".json"
    return _cached(name, fetch, refresh)


def _in_range(version, m):
    """Does an NVD cpeMatch include `version`?"""
    crit = m["criteria"].split(":")
    cv = crit[5] if len(crit) > 5 else "*"
    if cv not in ("*", "-"):
        return vcmp(version, cv) == 0 and vtuple(cv) != ()
    bounds = {k: m[k] for k in ("versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding") if k in m}
    if not bounds:
        return "unbounded"
    if "versionStartIncluding" in bounds and vcmp(version, bounds["versionStartIncluding"]) < 0:
        return False
    if "versionStartExcluding" in bounds and vcmp(version, bounds["versionStartExcluding"]) <= 0:
        return False
    if "versionEndIncluding" in bounds and vcmp(version, bounds["versionEndIncluding"]) > 0:
        return False
    if "versionEndExcluding" in bounds and vcmp(version, bounds["versionEndExcluding"]) >= 0:
        return False
    return True


def _severity(cve):
    for k in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        for m in cve.get("metrics", {}).get(k, []):
            d = m.get("cvssData", {})
            sev = d.get("baseSeverity") or m.get("baseSeverity")
            if d.get("baseScore") is not None:
                return d["baseScore"], (sev or "").lower() or None, k.replace("cvssMetric", "CVSS ").replace("V", "v")
    return None, None, None


def _desc(cve):
    return next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")


def nvd_matches(component, refresh=False):
    """Findings for one component with CPEs and an exact version.

    ESP-IDF entries in the NVD list the LAST affected release of each branch (5.1.6, 5.2.5...):
    a version is affected if it is on a listed branch and not newer. A branch that is not listed
    was not assessed (typical for end-of-life branches): those go to the second list.
    """
    found, unassessed = {}, {}
    per_branch = component.name == "esp-idf"
    branch = vtuple(component.version)[:2]
    for prefix in component.cpe:
        for cve in nvd_product(prefix, refresh):
            hit, fixed, branches = False, None, set()
            for cfg in cve.get("configurations", []):
                for node in cfg.get("nodes", []):
                    for m in node.get("cpeMatch", []):
                        if not m.get("vulnerable") or not m["criteria"].startswith(prefix + ":"):
                            continue
                        cv = m["criteria"].split(":")[5]
                        if per_branch and cv not in ("*", "-"):
                            branches.add(vtuple(cv)[:2])
                            if vtuple(cv)[:2] == branch and vcmp(component.version, cv) <= 0:
                                hit = True
                            continue
                        r = _in_range(component.version, m)
                        if r:
                            hit = hit if hit is True else r
                            fixed = fixed or m.get("versionEndExcluding")
            score, sev, method = _severity(cve)
            item = {
                "id": cve["id"], "component": component.ref(), "source": "NVD",
                "url": f"https://nvd.nist.gov/vuln/detail/{cve['id']}",
                "score": score, "severity": sev, "method": method,
                "description": _desc(cve), "fixed": fixed, "published": cve.get("published", "")[:10],
            }
            if hit:
                item["confidence"] = "low (no version range in NVD)" if hit == "unbounded" else "high"
                found[cve["id"]] = item
            elif per_branch and branches and branch not in branches and branch < max(branches):
                item["confidence"] = "branch not assessed (NVD lists " + ", ".join(".".join(map(str, b)) for b in sorted(branches)) + ")"
                unassessed[cve["id"]] = item
    return list(found.values()), list(unassessed.values())


# ---------- verification against git history (backported fixes) ----------

GITHUB_REPO = {
    "mbedtls": ("Mbed-TLS/mbedtls", lambda v: [f"v{v}", f"mbedtls-{v}"]),
    "lwip": ("lwip-tcpip/lwip", lambda v: ["STABLE-" + v.replace(".", "_") + "_RELEASE"]),
    "esp-idf": ("espressif/esp-idf", lambda v: [f"v{v}"]),
}
REPO_ALIASES = {
    "mbedtls": ("github.com/mbed-tls/mbedtls", "github.com/armmbed/mbedtls"),
    "lwip": ("git.savannah.nongnu.org/git/lwip", "github.com/lwip-tcpip/lwip", "git.savannah.gnu.org/git/lwip"),
    "esp-idf": ("github.com/espressif/esp-idf",),
}


def _contains(repo, commit, tags, refresh=False):
    """True/False if `commit` is an ancestor of the first tag that exists; None if unknown."""
    tok = os.environ.get("GITHUB_TOKEN")
    for tag in tags:
        def fetch(tag=tag):
            return _http(f"https://api.github.com/repos/{repo}/compare/{commit}...{tag}",
                         headers={"Authorization": f"Bearer {tok}"} if tok else None) or {}
        try:
            d = _cached(f"gh-{repo.replace('/', '_')}-{commit[:12]}-{tag}.json", fetch, refresh)
        except Offline:
            return None
        if d.get("status"):
            return d["status"] in ("ahead", "identical")
    return None


def verify(finding, component, refresh=False):
    """Check the fix commits that OSV records for this CVE against the component's release tag.

    Only positive evidence is used: finding['verdict'] = 'fixed-in-version' when a fix commit is
    an ancestor of the tag. Anything else stays 'to verify by hand'.
    """
    gh = GITHUB_REPO.get(component.name)
    if not gh or not finding["id"].startswith("CVE-"):
        return finding
    repo, tagf = gh
    try:
        osv = _cached(f"osv-{finding['id']}.json", lambda: _http(f"https://api.osv.dev/v1/vulns/{finding['id']}"), refresh) or {}
    except Offline:
        return finding
    fixes = []
    for a in osv.get("affected", []):
        for r in a.get("ranges", []):
            url = (r.get("repo") or "").lower().replace("https://", "").replace("http://", "").removesuffix(".git").rstrip("/")
            if r.get("type") != "GIT" or url not in REPO_ALIASES[component.name]:
                continue
            for ev in r.get("events", []):
                if ev.get("fixed"):
                    fixes.append(ev["fixed"])
    if not fixes:
        return finding
    tags = tagf(component.version)
    for c in dict.fromkeys(fixes):
        if _contains(repo, c, tags, refresh):
            finding.update(verdict="fixed-in-version", evidence=f"fix commit {c[:12]} is in {repo}@{tags[0]}")
            return finding
    # A fix commit that is NOT in the tag proves nothing: maintenance branches get the fix as a
    # cherry-pick with another hash (and some flaws never existed on the old branch). Manual check.
    return finding


# ---------- Espressif advisories on GitHub (ESP-IDF) ----------

def espressif_advisories(refresh=False):
    def fetch():
        out, page = [], 1
        while True:
            d = _http(f"https://api.github.com/repos/espressif/esp-idf/security-advisories?per_page=100&page={page}&state=published")
            if not d:
                break
            out += d
            if len(d) < 100:
                break
            page += 1
        return out
    return _cached("espressif-esp-idf-advisories.json", fetch, refresh)


def espressif_matches(idf_component, eol, refresh=False):
    """ESP-IDF advisories. Espressif lists the last affected release of each supported branch.

    For a branch it no longer lists (usually an end-of-life branch) the result is 'not assessed'.
    """
    v = idf_component.version
    branch = vtuple(v)[:2]
    hits, unassessed = [], []
    for a in espressif_advisories(refresh):
        rows = a.get("vulnerabilities") or []
        status = None
        for r in rows:
            last = re.search(r"v?(\d+\.\d+(?:\.\d+)?)", r.get("vulnerable_version_range") or "")
            if not last or vtuple(last[1])[:2] != branch:
                continue
            status = "affected" if vcmp(v, last[1]) <= 0 else "fixed"
        cve = a.get("cve_id") or a["ghsa_id"]
        base = {"id": cve, "ghsa": a["ghsa_id"], "component": idf_component.ref(), "source": "Espressif advisory",
                "url": a.get("html_url"), "severity": (a.get("severity") or "").lower() or None,
                "score": (a.get("cvss") or {}).get("score") or (a.get("cvss_severities", {}).get("cvss_v3") or {}).get("score"),
                "description": a.get("summary", ""), "published": (a.get("published_at") or "")[:10]}
        if status == "affected":
            hits.append({**base, "confidence": "high", "fixed": None})
        elif status is None and rows:
            unassessed.append({**base, "confidence": "not assessed by Espressif for this branch" + (" (end of life)" if eol else "")})
    return hits, unassessed


# ---------- OSV (libraries) ----------

def osv_matches(components, refresh=False):
    """Libraries with a GitHub repo and exact version, matched as GIT tags in OSV."""
    queries, owners = [], []
    for c in components:
        if not c.source or not c.version or "github.com" not in c.source:
            continue
        repo = re.sub(r"\.git$", "", c.source.rstrip("/"))
        for tag in {c.version, "v" + c.version.lstrip("v")}:
            queries.append({"package": {"name": repo, "ecosystem": "GIT"}, "version": tag})
            owners.append(c)
    if not queries:
        return []
    key = "osv-q-" + hashlib.sha256(json.dumps(queries, sort_keys=True).encode()).hexdigest()[:16] + ".json"
    res = _cached(key, lambda: _http("https://api.osv.dev/v1/querybatch", {"queries": queries}), refresh) or {}
    found = {}
    for c, r in zip(owners, res.get("results", [])):
        for v in r.get("vulns", []) or []:
            det = _cached(f"osv-{v['id']}.json", lambda vid=v["id"]: _http(f"https://api.osv.dev/v1/vulns/{vid}"), refresh) or {}
            cve = next((a for a in det.get("aliases", []) if a.startswith("CVE-")), v["id"])
            found[(c.ref(), cve)] = {"id": cve, "osv": v["id"], "component": c.ref(), "source": "OSV",
                                     "url": f"https://osv.dev/vulnerability/{v['id']}", "severity": None, "score": None,
                                     "description": det.get("summary") or det.get("details", "")[:300],
                                     "published": det.get("published", "")[:10], "confidence": "high", "fixed": None}
    return list(found.values())


def check(components, eol_components=(), refresh=False, verify_git=True):
    """All findings plus 'not assessed' advisories and the errors of sources that failed."""
    findings, unassessed, errors = {}, [], []

    def merge(f):
        k = (f["component"], f["id"])
        if k in findings:
            old = findings[k]
            old["source"] = ", ".join(sorted(set(old["source"].split(", ")) | {f["source"]}))
            for x in ("score", "severity", "fixed", "ghsa", "osv"):
                old[x] = old.get(x) or f.get(x)
        else:
            findings[k] = f

    for c in components:
        if c.cpe and c.version:
            try:
                hits, un = nvd_matches(c, refresh)
                for f in hits:
                    merge(verify(f, c, refresh) if verify_git else f)
                unassessed += un
            except Offline as e:
                errors.append(f"NVD: {e}")
        if c.name == "esp-idf" and c.version:
            try:
                hits, un = espressif_matches(c, c.ref() in eol_components, refresh)
                for f in hits:
                    merge(f)
                known = {f["id"] for f in findings.values() if f["component"] == c.ref()} | {u["id"] for u in unassessed}
                unassessed += [u for u in un if u["id"] not in known]
            except Offline as e:
                errors.append(f"Espressif advisories: {e}")
    try:
        for f in osv_matches([c for c in components if c.kind == "library"], refresh):
            merge(f)
    except Offline as e:
        errors.append(f"OSV: {e}")
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, None: 4}
    out = sorted(findings.values(), key=lambda f: (order.get(f.get("severity"), 4), -(f.get("score") or 0), f["id"]))
    return out, unassessed, errors
