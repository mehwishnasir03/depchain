"""Compare the scored findings of two releases of the same client. Pure.

Answers the operator question "if I move from release A to release B, which
known risks go away, which appear, and which stay?".

A finding is identified across releases by (package name, advisory key), where
the advisory key is the CVE id when there is one, otherwise the OSV id. The
package version is expected to differ between releases, so it is reported, not
matched on.

The result is factual. It does not say a release is "safe": it only compares
the known, scored advisories of the two scans. Unscored findings are not part
of either side and are counted separately by the caller.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

# Convention used only for the summary counts: CVSS calls 7.0 and above "High".
HIGH_RISK_THRESHOLD = 7.0


@dataclass(frozen=True)
class ComparedFinding:
    package_name: str
    advisory_key: str
    summary: str | None
    from_version: str | None
    to_version: str | None
    from_score: float | None
    to_score: float | None
    is_kev: bool

    def as_dict(self) -> dict[str, Any]:
        return {
            "package_name": self.package_name,
            "advisory_key": self.advisory_key,
            "summary": self.summary,
            "from_version": self.from_version,
            "to_version": self.to_version,
            "from_score": self.from_score,
            "to_score": self.to_score,
            "is_kev": self.is_kev,
        }


@dataclass
class Comparison:
    removed: list[ComparedFinding] = field(default_factory=list)
    added: list[ComparedFinding] = field(default_factory=list)
    remaining: list[ComparedFinding] = field(default_factory=list)

    def counts(self) -> dict[str, int]:
        def high(items, attr):
            return sum(1 for f in items if (getattr(f, attr) or 0.0) >= HIGH_RISK_THRESHOLD)

        def kev(items):
            return sum(1 for f in items if f.is_kev)

        return {
            "removed": len(self.removed),
            "removed_high": high(self.removed, "from_score"),
            "removed_kev": kev(self.removed),
            "added": len(self.added),
            "added_high": high(self.added, "to_score"),
            "added_kev": kev(self.added),
            "remaining": len(self.remaining),
            "remaining_high": high(self.remaining, "to_score"),
            "remaining_kev": kev(self.remaining),
        }


def _key(entry: dict[str, Any]) -> tuple[str, str]:
    return (entry["package_name"], entry.get("advisory_key") or entry.get("osv_id") or "")


def _best_per_key(entries: list[dict[str, Any]]) -> dict[tuple[str, str], dict[str, Any]]:
    best: dict[tuple[str, str], dict[str, Any]] = {}
    for e in entries:
        k = _key(e)
        if k not in best or (e.get("final_score") or 0.0) > (best[k].get("final_score") or 0.0):
            best[k] = e
    return best


def compare(
    from_entries: list[dict[str, Any]],
    to_entries: list[dict[str, Any]],
    to_versions: dict[str, str] | None = None,
) -> Comparison:
    """``to_versions`` (package -> version in the target release) fills in the
    target version of removed advisories, whose package usually still exists
    in the target release, just at a fixed version."""
    to_versions = to_versions or {}
    a = _best_per_key(from_entries)
    b = _best_per_key(to_entries)
    result = Comparison()
    for k in a.keys() | b.keys():
        ea, eb = a.get(k), b.get(k)
        src = eb or ea
        item = ComparedFinding(
            package_name=k[0],
            advisory_key=k[1],
            summary=src.get("summary"),
            from_version=ea.get("version") if ea else None,
            to_version=eb.get("version") if eb else to_versions.get(k[0]),
            from_score=round(ea["final_score"], 2) if ea else None,
            to_score=round(eb["final_score"], 2) if eb else None,
            is_kev=bool((ea or {}).get("is_kev") or (eb or {}).get("is_kev")),
        )
        if ea and not eb:
            result.removed.append(item)
        elif eb and not ea:
            result.added.append(item)
        else:
            result.remaining.append(item)
    result.removed.sort(key=lambda f: (-(f.from_score or 0.0), f.package_name, f.advisory_key))
    result.added.sort(key=lambda f: (-(f.to_score or 0.0), f.package_name, f.advisory_key))
    result.remaining.sort(key=lambda f: (-(f.to_score or 0.0), f.package_name, f.advisory_key))
    return result


def _advisories(n: int) -> str:
    return "advisory" if n == 1 else "advisories"


def verdict(counts: dict[str, int], from_tag: str, to_tag: str) -> str:
    """One factual sentence for operators. Never claims a release is safe."""
    removed, added = counts["removed"], counts["added"]
    rh, ah = counts["removed_high"], counts["added_high"]
    rk, ak = counts["removed_kev"], counts["added_kev"]
    parts = [
        f"Moving from {from_tag} to {to_tag} removes {removed} known "
        f"{_advisories(removed)} "
        f"({rh} scored 7.0 or higher, {rk} known exploited) and adds {added} "
        f"({ah} scored 7.0 or higher, {ak} known exploited); "
        f"{counts['remaining']} remain."
    ]
    if ak > 0:
        parts.append("The target release adds known-exploited advisories: review them before upgrading.")
    elif rh > ah:
        parts.append("On known, scored advisories the upgrade lowers high-risk exposure.")
    elif ah > rh:
        parts.append("On known, scored advisories the upgrade raises high-risk exposure.")
    else:
        parts.append("On known, scored advisories the upgrade makes no high-risk difference.")
    if rk > 0 and ak == 0:
        parts.append(f"It removes {rk} known-exploited {_advisories(rk)}.")
    parts.append("This covers known advisories only, not unknown flaws.")
    return " ".join(parts)
