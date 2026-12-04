# Risk Methodology (formula `depchain-risk-v1`, tag `formula-v1-frozen`)

Constants live in `backend/app/risk/config.py`; the formula in
`backend/app/risk/scoring.py`. All weights are **unvalidated assumptions**.

## Inputs

- **S (severity, 0..1):** CVSS / 10. If no numeric CVSS: LOW 0.2, MEDIUM 0.55, HIGH 0.8, CRITICAL 0.95.
- **C (context, 0..1):** the strongest role the dependency plays:
  `C = max over roles ( role_weight x exposure )`.
- **Exposure:** `1 / distance`, where distance is the shortest import path from the
  zone's seed packages (BFS on the Go import graph).
- **Role weights:** consensus 1.0, cryptography 1.0, p2p_networking 0.8,
  rpc_surface 0.6, storage 0.6, other 0.3, cli_tooling 0.1.

## Formula

```
final = 10 * S * (0.5 + 0.5 * C)        clipped to [0, 10]
unknown context:  C = 0.5
CISA KEV:         final = max(final, 7.0)
not reached:      no score (NULL), never 0
```

## Package-level variant

Looks at the exact affected package rather than the whole module. Classes:
`unavailable`, `none_compiled`, `some_compiled`, `compiled_unreached`. Own-module
path filtering and alias path merging avoid crediting stdlib paths to the module.

## Known limits

- Weights are an assumption; a sensitivity run with equal weights is reported.
- About 23% of advisories carry no package information; they are marked
  `unavailable`, and a KEV match is still held at 7.0.
- Structure (zones) exists for Geth only.
- Spearman against CVSS is a sanity check, not a validation.
