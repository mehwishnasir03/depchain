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

## Results so far (December 2026)

### OSV-Scanner baseline

| | Geth v1.10.26 (scan 7) | Agave v4.5.0 (scan 8) |
|---|---|---|
| OSV-Scanner advisories (aliases merged) | 90 | 30 |
| DepChain advisories | 94 | 31 |
| Found by both | **90** | **30** |
| Only OSV-Scanner (DepChain misses) | **0** | **0** |
| Only DepChain | 5 | 1 |
| OSV-Scanner advisories with no severity | 37 of 90 | 26 of 30 |
| DepChain advisories with a score | 89 of 94 | 6 of 31 |

* **Coverage:** DepChain finds every advisory OSV-Scanner finds, for both
  clients. A first comparison showed 6 Geth advisories only in OSV-Scanner;
  all were published after DepChain's vulnerability step had run (November).
  After re-running that step the gap was 0. Lesson: vulnerability data must be
  refreshed before results are reported.
* **Only DepChain (5 for Geth):** still to be explained one by one (for example
  `CVE-2023-44487` in `golang.org/x/net`). Until then they are not claimed as an
  advantage.
* **Severity:** for Geth, DepChain has a score for 89 of 94 advisories, because
  it reads severity from each advisory's aliases (GHSA, CVE); OSV-Scanner's
  groups carry none for 37 of 90. For Agave most advisories have no severity in
  any source; DepChain separates them into 12 real vulnerabilities and 19
  RustSec warnings (the warning flag is inside OSV's records, which OSV-Scanner
  passes through).

### Ranking against govulncheck (Geth v1.10.26, `./cmd/geth`)

47 scored third-party advisories matched govulncheck's results; **2 are called**.

| Ordering | Ranks of the 2 called advisories (of 47) | AUC |
|---|---|---|
| Severity only | 18, 47 | 0.31 |
| DepChain score (v1) | 19, 47 | 0.30 |
| DepChain package-level variant | **1**, 45 | 0.52 |

* **Negative result, reported as is:** on this example DepChain's main score did
  not rank the called advisories higher than severity alone.
* The package-level variant, which only gives context to libraries compiled
  into the program, put one called advisory first. The main score gives context
  from the whole repository's import graph, including tools and tests.
* **Two called advisories prove nothing either way** (`meaningful: false`). The
  frozen formula `depchain-risk-v1` is not changed because of this result. A
  future version that uses the compiled-in signal must be tested on releases
  other than the one that suggested it.
