"""Backtest: where does one library rank by structural context alone? (read-only)

    python -m scripts.backtest_structure <scan_id> org.apache.logging.log4j:log4j-core

Log4Shell (CVE-2021-44228) was published on 10 December 2021. Besu 21.10.0 was
released on 1 November 2021 with log4j-core 2.14.1. Before the advisory existed
there was no severity to rank by, so the only DepChain signal available then
was *structural*: how close each library sits to consensus, networking, RPC,
storage or cryptography code. This script ranks every dependency of a scan by
that signal alone (role context C = max over roles of weight x exposure) and
reports where the named library lands and how many others share its value.

It uses no vulnerability data, so it can be run as if before the advisory.
"""

from __future__ import annotations

import sys

from app.db.models import (
    Dependency,
    DependencyRoleAssignment,
    DependencyVersion,
    FunctionalRole,
    ReleaseDependency,
)
from app.db.session import SessionLocal
from app.risk.config import ROLE_WEIGHTS


def context_by_dependency(db, scan_id: int) -> tuple[dict[str, float], int]:
    """package name -> role context C, plus the number of dependencies with no role."""
    names = {
        dv: name for dv, name in
        db.query(ReleaseDependency.dependency_version_id, Dependency.package_name)
        .join(DependencyVersion, DependencyVersion.id == ReleaseDependency.dependency_version_id)
        .join(Dependency, Dependency.id == DependencyVersion.dependency_id)
        .filter(ReleaseDependency.scan_id == scan_id).all()
    }
    context: dict[str, float] = {}
    for dv, role, exposure in (
        db.query(DependencyRoleAssignment.dependency_version_id, FunctionalRole.slug,
                 DependencyRoleAssignment.structural_exposure)
        .join(FunctionalRole, FunctionalRole.id == DependencyRoleAssignment.functional_role_id)
        .filter(DependencyRoleAssignment.scan_id == scan_id).all()
    ):
        name = names.get(dv)
        if name is None:
            continue
        value = ROLE_WEIGHTS.get(role, 0.0) * float(exposure)
        context[name] = max(context.get(name, 0.0), value)
    unreached = len(set(names.values()) - set(context))
    return context, unreached


def report(context: dict[str, float], unreached: int, target: str) -> dict:
    ranked = sorted(context.items(), key=lambda kv: -kv[1])
    value = context.get(target)
    out = {"dependencies_with_a_role": len(context), "dependencies_without_a_role": unreached,
           "target": target, "target_context": value}
    if value is not None:
        out["rank_best"] = 1 + sum(1 for _, v in ranked if v > value)
        out["sharing_this_value"] = sum(1 for _, v in ranked if v == value)
        out["top_share"] = out["sharing_this_value"] / len(context) if value == ranked[0][1] else None
    return out


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print(__doc__)
        return 2
    scan_id, target = int(argv[0]), argv[1]
    db = SessionLocal()
    try:
        context, unreached = context_by_dependency(db, scan_id)
    finally:
        db.close()
    if not context:
        print(f"scan {scan_id} has no role assignments: run the structure step first")
        return 1
    r = report(context, unreached, target)
    print(f"scan {scan_id}: {r['dependencies_with_a_role']} dependencies have a role, "
          f"{r['dependencies_without_a_role']} have none (unknown context)")
    if r["target_context"] is None:
        print(f"{target}: no role (not declared by any module, or not in the SBOM)")
        return 0
    print(f"{target}: role context C = {r['target_context']:.2f}; rank {r['rank_best']} "
          f"(tied with {r['sharing_this_value'] - 1} others at this value)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
