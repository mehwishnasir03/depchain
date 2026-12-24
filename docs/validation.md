# Validation: does DepChain add anything over existing tools?

Two read-only checks, both run on real scans.

## 1. Ranking against govulncheck ground truth (Go)

`GET /scans/{id}/validation/reachability?pattern=./cmd/geth`

govulncheck (Go's official tool) says, for each advisory in the main Geth
program, whether the vulnerable function is actually **called**. That is the
closest thing to ground truth available without exploiting anything. The check
ranks the same scored third-party advisories three ways and asks where the
called ones land:

| Ordering | What it is |
|---|---|
| `cvss_only` | Severity alone: how a flat scanner sorted by CVSS ranks them |
| `depchain` | DepChain's score (severity x node-role context) |
| `pkg_level` | DepChain's package-level variant, where present |

Reported per ordering: the rank of each called advisory, AUC (the chance that a
called advisory outranks a not-called one; 0.5 = no better than chance) and
precision in the top 5 and top 10. Go standard-library advisories are left out,
as are advisories govulncheck has no entry for in that run.

**Honest limit:** Geth v1.10.26 `./cmd/geth` has only 3 called third-party
advisories. With fewer than 5 of each class the API marks the result
`meaningful: false`: read it as three worked examples, not as statistics.

Command line: `docker compose exec backend python -m scripts.oracle_eval 7 ./cmd/geth`.

## 2. OSV-Scanner baseline (Go and Rust)

`POST /scans/{id}/baseline`, then `GET /scans/{id}/baseline`

OSV-Scanner v2.8.1 (Google, open source) scans the same lock file (`go.mod` for
Geth, the root `Cargo.lock` for Agave) with call analysis off: the plain scan
most teams run. It uses the same OSV data as DepChain, so the comparison shows:

* **Coverage** (`overlap`): advisories both report, only OSV-Scanner reports
  (DepChain misses them: each must be explained), and only DepChain reports
  (for example modules Syft finds that `go.mod` does not list).
* **What DepChain adds** for the same advisories: a ranked score with node-role
  context instead of a flat list, RustSec warnings separated from real
  vulnerabilities, govulncheck "called" evidence for Go, and the upgrade advisor.

Units: OSV-Scanner's advisory *groups* (aliases merged) per package version, and
DepChain's (dependency version, advisory) pairs. Go standard-library groups are
counted apart. The sandbox needs network access to api.osv.dev; it runs with
the source read-only, no capabilities and a read-only root filesystem. Only a
compact summary of OSV-Scanner's output is stored.

Build the sandbox once (slow the first time, it compiles OSV-Scanner):
`docker build -t depchain-osv-scanner:latest scanner_sandbox/osv-scanner`
