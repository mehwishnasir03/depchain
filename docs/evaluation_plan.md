# Evaluation plan (written before the oracle results)
Oracle: govulncheck source mode, symbol-level "called" = positive label.
Scores compared: CVSS-only, DepChain v1 (module-level zones), DepChain package-level, hub-free variant.
Metrics: ROC AUC, tie-aware precision@10 and @20, base rate. n shown everywhere.
Uncertainty: bootstrap clustered by dependency module, 1000 resamples, fixed seed.
H1: v1 and package-level have higher AUC than CVSS-only. Not assumed; a null result is reported.
H2: no advisory classed "none_compiled" is called by govulncheck. Any counterexample is reported.
H3: ranking stability under random role weights is reported as a range, not tuned.
Formula and weights frozen at git tag formula-v1-frozen. No tuning after oracle results.
Limits: retrospective OSV data, small n, same advisories recur across releases, Geth only for structure.
