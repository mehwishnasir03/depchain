"""Pure risk-scoring configuration: named constants, formula version, sha256.

Every numeric constant here is an unvalidated assumption pending domain
review; none of them is derived from the CVSS, EPSS, or KEV specifications.
"""

import hashlib
from pathlib import Path

# --- Severity label estimates (0..1) used when no numeric CVSS exists.
# Unvalidated assumption: these are rough label-to-probability mappings.
SEVERITY_LABEL_LOW = 0.2
SEVERITY_LABEL_MEDIUM = 0.55
SEVERITY_LABEL_HIGH = 0.8
SEVERITY_LABEL_CRITICAL = 0.95
SEVERITY_LABEL_NONE = 0.0

SEVERITY_LABEL_ESTIMATES: dict[str, float] = {
    "LOW": SEVERITY_LABEL_LOW,
    "MEDIUM": SEVERITY_LABEL_MEDIUM,
    "HIGH": SEVERITY_LABEL_HIGH,
    "CRITICAL": SEVERITY_LABEL_CRITICAL,
    "NONE": SEVERITY_LABEL_NONE,
}

# --- Role weights (0..1) for the context component C.
# Unvalidated assumption: consensus and cryptography are most critical.
ROLE_CONSENSUS = 1.0
ROLE_CRYPTOGRAPHY = 1.0
ROLE_P2P_NETWORKING = 0.8
ROLE_RPC_SURFACE = 0.6
ROLE_STORAGE = 0.6
ROLE_OTHER = 0.3
ROLE_CLI_TOOLING = 0.1

ROLE_WEIGHTS: dict[str, float] = {
    "consensus": ROLE_CONSENSUS,
    "cryptography": ROLE_CRYPTOGRAPHY,
    "p2p_networking": ROLE_P2P_NETWORKING,
    "rpc_surface": ROLE_RPC_SURFACE,
    "storage": ROLE_STORAGE,
    "other": ROLE_OTHER,
    "cli_tooling": ROLE_CLI_TOOLING,
}

# --- Context-component floor when no role rows exist (not reached / non-Go).
# Unvalidated assumption: a dependency with no structural context is scored at
# a neutral 0.5 context.
CONTEXT_UNKNOWN = 0.5

# --- Context component for advisories whose affected package is named only as
# a module root with no compiled import path in the go list graph.
# Unvalidated assumption: an advisory whose affected package is not compiled in
# this release gets no structural context at all.
NOT_COMPILED_CONTEXT = 0.0

# --- Final-score formula constants.
# final = 10 * S * (0.5 + 0.5 * C), clipped to [0, 10].
# Unvalidated assumption: the 0.5 + 0.5*C blend gives unknown context a
# baseline of 0.5 (i.e. final = 5 * S when context is unknown).
CONTEXT_BASE = 0.5
CONTEXT_GAIN = 0.5
FINAL_SCALE = 10.0
FINAL_MIN = 0.0
FINAL_MAX = 10.0

# --- KEV floor.
# Unvalidated assumption: a known-exploited vulnerability is never scored
# below 7.0 regardless of the formula output.
KEV_FLOOR = 7.0

# --- CVSS normalization.
CVSS_MAX_SCORE = 10.0

# --- Formula provenance.
FORMULA_VERSION = "depchain-risk-v1"

# Public constant names for role slugs expected by the pipeline.
ROLE_SLUGS = tuple(sorted(ROLE_WEIGHTS.keys()))


def config_sha256() -> str:
    """SHA-256 of this config module's source, for provenance recording."""
    source = Path(__file__).read_bytes()
    return hashlib.sha256(source).hexdigest()
