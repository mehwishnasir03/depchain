# Evaluation

The full pre-registered plan is in `docs/evaluation_plan.md` (written before the
oracle results; formula frozen at tag `formula-v1-frozen`).

## Oracle

`govulncheck` in source mode is used as an independent reachability oracle
(levels: module < package < symbol). Run on `./cmd/geth` it marks only 4
non-stdlib advisories as called, against 22 for the whole repository (`./...`).

## Metrics

ROC AUC, tie-aware precision@10 and @20, base rate, bootstrap confidence
intervals clustered by dependency module, Spearman against CVSS (sample size
always shown; "not meaningful" under 10).

## Results so far (Geth)

- Spearman of v1 vs CVSS: 0.74 (n = 62); equal weights: 0.79.
- Geth v1.10.26: 14 `x/crypto/ssh` advisories (up to CVSS 9.1) are reached only through
  `cmd/puppeth` (cli_tooling); the package-level score of a 9.1 advisory falls to about 5.0.
- 21 `docker/docker` advisories are reached only by test helpers.
- govulncheck on `./cmd/geth` marks none of the `x/crypto` or `docker` advisories as called.

## Still to do

Fix the oracle pipeline, scale to about 8 Geth releases with a coverage gate,
compute AUC and precision@k, run the historical CVE backtest, and give
descriptive numbers for Besu and Agave.
