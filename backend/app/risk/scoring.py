"""Pure risk scoring: typed, no DB, no network, no side effects.

Implements the DepChain risk formula:

    S = cvss_score / 10              (real numeric CVSS -> severity_basis='cvss')
        label_estimate(label)         (severity_basis='label_estimate')
        UNSCORED                      (no score and no label -> no row)

    C = max over dep's roles of weight(role) * exposure(role)
        no role rows -> C=0.5, context_known=false

    final = 10 * S * (0.5 + 0.5 * C)   clipped to [0, 10]
    if is_kev: final = max(final, 7.0), kev_floor_applied=true

    exploitability_component = epss_score if known else 0.0
"""

from dataclasses import dataclass, field

from app.risk import config


@dataclass(frozen=True)
class RoleContribution:
    """One role's contribution to the context component C."""

    role: str
    weight: float
    exposure: float
    product: float


@dataclass(frozen=True)
class ScoredFinding:
    """Complete scoring result for one finding."""

    finding_id: int
    severity_basis: str  # "cvss", "label_estimate", or "unscored"
    s_component: float  # S in [0,1]
    c_component: float  # C in [0,1]
    context_known: bool
    role_multiplier: float  # winning role's weight
    exposure_multiplier: float  # winning role's exposure
    role_contributions: list[RoleContribution] = field(default_factory=list)
    base_severity_component: float = 0.0
    exploitability_component: float = 0.0
    final_score: float = 0.0
    kev_floor_applied: bool = False
    hub_free_score: float | None = None
    cvss_only_score: float | None = None
    epss_known: bool = False
    explanation: str = ""
    # Package-level variant fields (additive, v1 final_score unchanged).
    pkg_level_score: float | None = None
    pkg_applicability: str | None = None  # 'unavailable' | 'none_compiled' | 'some_compiled'
    pkg_kev_not_compiled: bool = False
    pkg_role_contributions: list[RoleContribution] = field(default_factory=list)


def _clip(value: float, lo: float, hi: float) -> float:
    return max(lo, min(hi, value))


def _cvss_to_s(cvss_score: float | None) -> float | None:
    """Convert a numeric CVSS score to S in [0,1]. Returns None when absent."""
    if cvss_score is None:
        return None
    return _clip(cvss_score / config.CVSS_MAX_SCORE, 0.0, 1.0)


def _label_to_s(severity_label: str | None) -> float | None:
    """Convert a qualitative severity label to S. Returns None when absent."""
    if severity_label is None:
        return None
    return config.SEVERITY_LABEL_ESTIMATES.get(severity_label.upper())


def _compute_context(
    role_exposures: list[tuple[str, float]],
    weights: dict[str, float] | None = None,
    other_weight: float | None = None,
) -> tuple[float, bool, float, float, list[RoleContribution]]:
    """Compute C = max(weight * exposure) over roles.

    Returns (C, context_known, role_multiplier, exposure_multiplier, contributions).
    When no roles are present: C=0.5, context_known=False.
    """
    if weights is None:
        weights = config.ROLE_WEIGHTS
    if other_weight is None:
        other_weight = config.ROLE_OTHER

    if not role_exposures:
        return config.CONTEXT_UNKNOWN, False, 0.0, 0.0, []

    contributions: list[RoleContribution] = []
    best_product = -1.0
    best_weight = 0.0
    best_exposure = 0.0
    for role, exposure in role_exposures:
        weight = weights.get(role, other_weight)
        product = weight * exposure
        contributions.append(
            RoleContribution(
                role=role,
                weight=weight,
                exposure=exposure,
                product=product,
            )
        )
        if product > best_product:
            best_product = product
            best_weight = weight
            best_exposure = exposure

    return _clip(best_product, 0.0, 1.0), True, best_weight, best_exposure, contributions


def _final_score(s: float, c: float) -> float:
    """final = 10 * S * (0.5 + 0.5 * C), clipped to [0, 10]."""
    return _clip(
        config.FINAL_SCALE * s * (config.CONTEXT_BASE + config.CONTEXT_GAIN * c),
        config.FINAL_MIN,
        config.FINAL_MAX,
    )


def score(
    *,
    finding_id: int,
    cvss_score: float | None,
    severity_label: str | None,
    epss_score: float | None,
    is_kev: bool,
    role_exposures: list[tuple[str, float]],
    hub_free_exposures: list[tuple[str, float]] | None = None,
    role_weights: dict[str, float] | None = None,
) -> ScoredFinding:
    """Score one finding. Pure function: no DB, no network, no side effects.

    ``role_weights`` overrides ``config.ROLE_WEIGHTS`` for sensitivity
    analysis; when None the configured weights are used.
    """
    weights = role_weights if role_weights is not None else config.ROLE_WEIGHTS
    other_weight = weights.get("other", config.ROLE_OTHER)

    # --- S component ---
    s_cvss = _cvss_to_s(cvss_score)
    if s_cvss is not None:
        severity_basis = "cvss"
        s_component = s_cvss
    else:
        s_label = _label_to_s(severity_label)
        if s_label is not None:
            severity_basis = "label_estimate"
            s_component = s_label
        else:
            severity_basis = "unscored"
            s_component = 0.0

    # --- C component (all-roles) ---
    c_component, context_known, role_weight, role_exposure, contributions = (
        _compute_context(role_exposures, weights, other_weight)
    )

    # --- Final score ---
    final = _final_score(s_component, c_component)
    kev_floor_applied = False
    if is_kev and final < config.KEV_FLOOR:
        final = config.KEV_FLOOR
        kev_floor_applied = True

    # --- Hub-free variant ---
    hub_free_score = None
    if hub_free_exposures is not None:
        hub_free_c, _, _, _, _ = _compute_context(hub_free_exposures)
        hub_free_score = _final_score(s_component, hub_free_c)
        if is_kev and hub_free_score < config.KEV_FLOOR:
            hub_free_score = config.KEV_FLOOR

    # --- cvss_only_score (C=0.5, i.e. context unknown baseline) ---
    cvss_only_score = _final_score(s_component, config.CONTEXT_UNKNOWN)

    # --- Exploitability ---
    epss_known = epss_score is not None
    exploitability_component = epss_score if epss_known else 0.0

    # --- Base severity component (S stored as-is) ---
    base_severity_component = s_component

    # --- Explanation ---
    if severity_basis == "unscored":
        explanation = "No numeric CVSS score or severity label available; finding is unscored."
    elif contributions:
        top = max(contributions, key=lambda c: c.product)
        explanation = (
            f"Highest role contribution: {top.role} (weight={top.weight}, "
            f"exposure={top.exposure}, product={top.product:.3f})."
        )
    else:
        explanation = "No structural context roles; scored with unknown-context baseline."

    return ScoredFinding(
        finding_id=finding_id,
        severity_basis=severity_basis,
        s_component=s_component,
        c_component=c_component,
        context_known=context_known,
        role_multiplier=role_weight,
        exposure_multiplier=role_exposure,
        role_contributions=contributions,
        base_severity_component=base_severity_component,
        exploitability_component=exploitability_component,
        final_score=final,
        kev_floor_applied=kev_floor_applied,
        hub_free_score=hub_free_score,
        cvss_only_score=cvss_only_score,
        epss_known=epss_known,
        explanation=explanation,
    )


def pkg_level_score(
    *,
    finding_id: int,
    cvss_score: float | None,
    severity_label: str | None,
    epss_score: float | None,
    is_kev: bool,
    applicability: str,
    package_role_exposures: list[tuple[str, float]] | None = None,
    role_exposures: list[tuple[str, float]] | None = None,
    role_weights: dict[str, float] | None = None,
) -> ScoredFinding:
    """Package-level risk score (additive variant; v1 final_score unchanged).

    ``applicability`` selects how the context component C is derived:

    * ``unavailable`` -- no affected import paths at all; C comes from the
      module-level ``role_exposures`` so the result equals the v1 final score.
    * ``none_compiled`` -- affected paths exist but none is compiled in this
      release; C = ``config.NOT_COMPILED_CONTEXT`` (0.0).
    * ``some_compiled`` -- at least one affected path is compiled; C comes from
      ``package_role_exposures`` (min distance per role, exposure = 1/distance).

    The KEV floor applies the same way as v1, plus ``kev_not_compiled`` is set
    when ``is_kev`` and applicability is ``none_compiled``.

    Pure function: no DB, no network, no side effects.
    """
    weights = role_weights if role_weights is not None else config.ROLE_WEIGHTS
    other_weight = weights.get("other", config.ROLE_OTHER)

    # --- S component (identical to v1) ---
    s_cvss = _cvss_to_s(cvss_score)
    if s_cvss is not None:
        severity_basis = "cvss"
        s_component = s_cvss
    else:
        s_label = _label_to_s(severity_label)
        if s_label is not None:
            severity_basis = "label_estimate"
            s_component = s_label
        else:
            severity_basis = "unscored"
            s_component = 0.0

    # --- C component (depends on applicability) ---
    kev_not_compiled = False
    if applicability == "unavailable":
        # Same as module-level: use module-level role exposures.
        c_component, context_known, role_weight, role_exposure, contributions = (
            _compute_context(role_exposures or [], weights, other_weight)
        )
    elif applicability == "none_compiled":
        c_component = config.NOT_COMPILED_CONTEXT
        context_known = True
        role_weight = 0.0
        role_exposure = 0.0
        contributions = []
        if is_kev:
            kev_not_compiled = True
    else:  # "some_compiled"
        c_component, context_known, role_weight, role_exposure, contributions = (
            _compute_context(package_role_exposures or [], weights, other_weight)
        )

    pkg_role_contributions = list(contributions)

    # --- Final score ---
    # v1 final_score is computed from module-level exposures (unchanged by the
    # package-level variant). pkg_level_score is the additive variant.
    module_c, module_ctx, _, _, _ = _compute_context(
        role_exposures or [], weights, other_weight
    )
    v1_final = _final_score(s_component, module_c)
    v1_kev_floor = False
    if is_kev and v1_final < config.KEV_FLOOR:
        v1_final = config.KEV_FLOOR
        v1_kev_floor = True

    final = _final_score(s_component, c_component)
    kev_floor_applied = False
    if is_kev and final < config.KEV_FLOOR:
        final = config.KEV_FLOOR
        kev_floor_applied = True

    # --- cvss_only_score ---
    cvss_only_score = _final_score(s_component, config.CONTEXT_UNKNOWN)

    # --- Exploitability ---
    epss_known = epss_score is not None
    exploitability_component = epss_score if epss_known else 0.0

    # --- Explanation ---
    if applicability == "none_compiled":
        explanation = "No affected package compiled in this release; scored with no structural context."
    elif applicability == "unavailable":
        explanation = "No affected import paths available; scored at module level."
    elif contributions:
        top = max(contributions, key=lambda c: c.product)
        explanation = (
            f"Highest package role contribution: {top.role} "
            f"(weight={top.weight}, exposure={top.exposure}, product={top.product:.3f})."
        )
    else:
        explanation = "No package structural context roles."

    return ScoredFinding(
        finding_id=finding_id,
        severity_basis=severity_basis,
        s_component=s_component,
        c_component=c_component,
        context_known=context_known,
        role_multiplier=role_weight,
        exposure_multiplier=role_exposure,
        role_contributions=contributions,
        base_severity_component=s_component,
        exploitability_component=exploitability_component,
        final_score=v1_final,
        kev_floor_applied=v1_kev_floor,
        hub_free_score=None,
        cvss_only_score=cvss_only_score,
        epss_known=epss_known,
        explanation=explanation,
        pkg_level_score=final,
        pkg_applicability=applicability,
        pkg_kev_not_compiled=kev_not_compiled,
        pkg_role_contributions=pkg_role_contributions,
    )


def evidence_breakdown(scored: ScoredFinding) -> dict:
    """Build the evidence JSONB content for a scored finding."""
    return {
        "s_component": scored.s_component,
        "severity_basis": scored.severity_basis,
        "role_contributions": [
            {
                "role": c.role,
                "weight": c.weight,
                "exposure": c.exposure,
                "product": c.product,
            }
            for c in scored.role_contributions
        ],
        "c_component": scored.c_component,
        "context_known": scored.context_known,
        "kev_floor_applied": scored.kev_floor_applied,
        "epss_known": scored.epss_known,
        "hub_free_score": scored.hub_free_score,
        "cvss_only_score": scored.cvss_only_score,
        "explanation": scored.explanation,
        # Package-level variant (additive; absent/None when not computed).
        "pkg_level_score": scored.pkg_level_score,
        "pkg_applicability": scored.pkg_applicability,
        "pkg_kev_not_compiled": scored.pkg_kev_not_compiled,
        "pkg_role_contributions": [
            {
                "role": c.role,
                "weight": c.weight,
                "exposure": c.exposure,
                "product": c.product,
            }
            for c in scored.pkg_role_contributions
        ],
    }
