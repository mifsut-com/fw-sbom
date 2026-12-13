"""Shared data model."""
import re
from dataclasses import dataclass, field

EXACT = re.compile(r"v?\d+(\.\d+){0,3}([-+][\w.]+)?|[0-9a-f]{7,40}")


def exact(v):
    """True if `v` names one version (1.2.3, v1.2, a commit), not a range (^1.2, ~1, >=1)."""
    return bool(v) and EXACT.fullmatch(v.strip()) is not None


def vtuple(v):
    """'v4.4.7' -> (4, 4, 7); suffixes are ignored. Empty tuple if there is no number."""
    m = re.match(r"v?(\d+(?:\.\d+)*)", (v or "").strip())
    return tuple(int(x) for x in m[1].split(".")) if m else ()


def vcmp(a, b):
    a, b = vtuple(a), vtuple(b)
    n = max(len(a), len(b))
    a, b = a + (0,) * (n - len(a)), b + (0,) * (n - len(b))
    return (a > b) - (a < b)


@dataclass
class Component:
    kind: str                      # platform | framework | core | library | component
    name: str
    version: str | None = None
    owner: str | None = None
    source: str | None = None      # repository URL
    declared: str | None = None    # what the project asked for (may be a range)
    envs: set = field(default_factory=set)
    scope: str = "required"
    origin: str = ""               # where we learnt it
    transitive: bool = False
    depends_on: set = field(default_factory=set)
    cpe: list = field(default_factory=list)
    purl: str | None = None
    note: str | None = None

    def key(self):
        return (self.kind, (self.owner or "").lower(), self.name.lower(), self.version or "")

    def ref(self):
        o = f"{self.owner}/" if self.owner else ""
        return f"{self.kind}:{o}{self.name}@{self.version or 'unpinned'}"

    @property
    def pinned(self):
        """The build is reproducible for this component: the version used is known exactly."""
        return exact(self.version)

    @property
    def declared_pinned(self):
        return exact(self.declared if self.declared is not None else self.version)
