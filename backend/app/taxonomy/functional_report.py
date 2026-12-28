"""Per-scan functional report: what each library does x where it sits.

Read-only. Combines:

* the function label of every dependency (``functional.classify`` plus the
  people's labels in ``library_function_labels``);
* the structural zones the structure phase assigned (``dependency_role_assignments``);
* the scan's findings (and, when the risk phase ran, their scores).

Nothing here changes a score: ``depchain-risk-v1`` is frozen.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from typing import Any

from sqlalchemy.orm import Session

from app.db.models import (
    Dependency,
    DependencyRoleAssignment,
    DependencyVersion,
    Finding,
    FunctionalRole,
    LibraryFunctionLabel,
    ReleaseDependency,
    Scan,
)
from app.taxonomy import functional

# Code that handles secrets or parses bytes from outside the node.
SENSITIVE_FUNCTIONS = ("cryptography", "serialization", "networking", "rpc_api", "storage", "compression")
# Zones where a fault touches consensus, keys, peers or the public API.
SENSITIVE_ZONES = ("consensus", "cryptography", "p2p_networking", "rpc_surface")
BUILD_OR_TEST = ("testing", "build_codegen")
NO_ZONE = "(no zone)"


def manual_labels(db: Session) -> dict[str, dict[str, str]]:
    """ecosystem -> {normalised package name -> role} from people's labels."""
    out: dict[str, dict[str, str]] = defaultdict(dict)
    for eco, name, role in db.query(
        LibraryFunctionLabel.ecosystem, LibraryFunctionLabel.package_name, LibraryFunctionLabel.role
    ):
        out[eco][functional.normalise(name)] = role
    return out


def _dependencies(db: Session, scan_id: int) -> list[dict[str, Any]]:
    rows = (
        db.query(DependencyVersion.id, Dependency.ecosystem, Dependency.package_name,
                 DependencyVersion.version, ReleaseDependency.is_direct, ReleaseDependency.depth)
        .join(DependencyVersion, DependencyVersion.id == ReleaseDependency.dependency_version_id)
        .join(Dependency, Dependency.id == DependencyVersion.dependency_id)
        .filter(ReleaseDependency.scan_id == scan_id)
        .all()
    )
    return [
        {"dependency_version_id": dv, "ecosystem": eco, "package_name": name, "version": ver,
         "is_direct": bool(direct), "depth": depth}
        for dv, eco, name, ver, direct, depth in rows
    ]


def _zones(db: Session, scan_id: int) -> dict[int, dict[str, float]]:
    out: dict[int, dict[str, float]] = defaultdict(dict)
    rows = (
        db.query(DependencyRoleAssignment.dependency_version_id, FunctionalRole.slug,
                 DependencyRoleAssignment.structural_exposure)
        .join(FunctionalRole, FunctionalRole.id == DependencyRoleAssignment.functional_role_id)
        .filter(DependencyRoleAssignment.scan_id == scan_id)
    )
    for dv, slug, exposure in rows:
        out[dv][slug] = max(out[dv].get(slug, 0.0), float(exposure or 0.0))
    return out


def _findings(db: Session, scan_id: int) -> tuple[dict[int, int], dict[int, float], bool]:
    """(advisory count, highest final score, scores available) per dependency version."""
    counts: Counter[int] = Counter()
    for (dv,) in db.query(Finding.dependency_version_id).filter(Finding.scan_id == scan_id):
        counts[dv] += 1
    best: dict[int, float] = {}
    scored = False
    try:
        from app.pipeline import risk_engine
        from app.pipeline.scored_findings import scored_findings

        scan = db.get(Scan, scan_id)
        if risk_engine.risk_state(scan).get("status") == risk_engine.RISK_STATUS_SUCCEEDED:
            scored = True
            for e in scored_findings(db, scan_id):
                dv = e["dependency_version_id"]
                best[dv] = max(best.get(dv, 0.0), float(e["final_score"] or 0.0))
    except Exception:  # noqa: BLE001 - scores are optional in this report
        scored = False
    return dict(counts), best, scored


def build_report(db: Session, scan_id: int, rows: bool = True) -> dict[str, Any]:
    manual = manual_labels(db)
    deps = _dependencies(db, scan_id)
    zones = _zones(db, scan_id)
    counts, best, scored = _findings(db, scan_id)

    for d in deps:
        label = functional.classify(d["package_name"], manual.get(d["ecosystem"]), d["ecosystem"])
        d.update(function=label.role, method=label.method, confidence=label.confidence)
        z = zones.get(d["dependency_version_id"], {})
        d["zones"] = dict(sorted(z.items(), key=lambda kv: -kv[1]))
        d["findings"] = counts.get(d["dependency_version_id"], 0)
        d["max_score"] = best.get(d["dependency_version_id"])

    by_function: dict[str, dict[str, Any]] = {}
    for role in [*functional.CATEGORIES, functional.UNCLASSIFIED]:
        members = [d for d in deps if d["function"] == role]
        if not members:
            continue
        scores = [d["max_score"] for d in members if d["max_score"] is not None]
        by_function[role] = {
            "dependencies": len(members),
            "with_zone": sum(1 for d in members if d["zones"]),
            "with_findings": sum(1 for d in members if d["findings"]),
            "findings": sum(d["findings"] for d in members),
            "max_score": max(scores) if scores else None,
        }

    zone_names = sorted({z for d in deps for z in d["zones"]})
    matrix: dict[str, dict[str, int]] = {}
    for d in deps:
        row = matrix.setdefault(d["function"], {})
        for z in (d["zones"] or {NO_ZONE: 0}):
            row[z] = row.get(z, 0) + 1

    crossings = [
        d for d in deps
        if d["function"] in SENSITIVE_FUNCTIONS and any(z in SENSITIVE_ZONES for z in d["zones"])
    ]
    build_test_on_path = [d for d in deps if d["function"] in BUILD_OR_TEST and d["zones"]]

    def _agreement(zone: str, function: str) -> dict[str, Any]:
        in_zone = [d for d in deps if zone in d["zones"]]
        of_fn = [d for d in deps if d["function"] == function]
        both = [d for d in in_zone if d["function"] == function]
        return {
            "zone": zone, "function": function,
            "in_zone": len(in_zone), "of_function": len(of_fn), "both": len(both),
            "share_of_zone_with_function": round(len(both) / len(in_zone), 3) if in_zone else None,
            "share_of_function_in_zone": round(len(both) / len(of_fn), 3) if of_fn else None,
        }

    def _brief(d: dict[str, Any]) -> dict[str, Any]:
        return {k: d[k] for k in ("package_name", "version", "function", "method", "zones",
                                  "findings", "max_score")}

    crossings.sort(key=lambda d: (-(d["max_score"] or 0), -d["findings"], d["package_name"]))
    report: dict[str, Any] = {
        "scan_id": scan_id,
        "taxonomy_version": functional.TAXONOMY_VERSION,
        "scores_available": scored,
        "note": ("Function labels are reported next to the structural zones. They do not "
                 "change any score: depchain-risk-v1 is frozen."),
        "totals": {
            "dependencies": len(deps),
            "by_method": dict(Counter(d["method"] for d in deps)),
            "unclassified": sum(1 for d in deps if d["function"] == functional.UNCLASSIFIED),
            "with_zone": sum(1 for d in deps if d["zones"]),
        },
        "by_function": by_function,
        "zones": zone_names,
        "matrix": matrix,
        "sensitive_crossings": {
            "definition": (f"function in {list(SENSITIVE_FUNCTIONS)} and reached from a zone in "
                           f"{list(SENSITIVE_ZONES)}"),
            "count": len(crossings),
            "with_findings": sum(1 for d in crossings if d["findings"]),
            "items": [_brief(d) for d in crossings[:50]],
        },
        "build_or_test_on_runtime_path": {
            "note": ("Libraries named like test or build-time code that node code reaches. "
                     "Lock files do not always separate build-time from runtime, so read these as "
                     "'worth a look', not as defects."),
            "count": len(build_test_on_path),
            "items": [_brief(d) for d in sorted(build_test_on_path, key=lambda d: d["package_name"])[:50]],
        },
        "agreement": [
            _agreement("cryptography", "cryptography"),
            _agreement("p2p_networking", "networking"),
            _agreement("storage", "storage"),
            _agreement("rpc_surface", "rpc_api"),
        ],
    }
    if rows:
        report["dependencies"] = sorted(
            deps, key=lambda d: (d["function"], -(d["max_score"] or 0), d["package_name"]))
    return report
