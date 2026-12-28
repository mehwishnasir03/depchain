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
| DepChain advisories | 90 | 30 |
| Found by both | **90** | **30** |
| Only OSV-Scanner (DepChain misses) | **0** | **0** |
| Only DepChain | **0** | **0** |
| OSV-Scanner advisories with no severity | 37 of 90 | 26 of 30 |

* **Coverage is identical** for both clients: same advisories, none missed.
* How we got there, recorded honestly: the first comparison showed 6 Geth
  advisories only in OSV-Scanner (published after DepChain's November
  vulnerability step; 0 after a refresh) and 6 only in DepChain. Those 6 were
  two DepChain faults the comparison exposed: the comparison paired advisories
  through "related" ids (fixed), and DepChain counted an advisory with no CVE
  twice when two databases give it different ids, for example `GO-2023-2101`
  and `GHSA-pffg-92cg-xf5c` (fixed: such aliases now count once). Before the
  fix DepChain reported 94 Geth and 31 Agave advisories; the correct numbers
  are 90 and 30.
* **Severity:** for Geth DepChain has a score for almost every advisory,
  because it reads severity from each advisory's aliases (GHSA, CVE);
  OSV-Scanner's groups carry none for 37 of 90. For Agave most advisories have
  no severity in any source; DepChain separates them into 12 real
  vulnerabilities and 18 RustSec warnings.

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

## 3. RQ3: does node context reorder priorities?

`GET /scans/{id}/validation/rank-shift` (and the dashboard's Evidence tab;
`python -m scripts.rank_shift` for all scans at once).

For one scan's scored advisories, DepChain's order is compared with three
orders a team would use without DepChain: severity only (same severity input,
node context left out), the raw CVSS score, and EPSS. Reported: Spearman and
Kendall tau-b, top-5/top-10 overlap, how many distinct values each order uses
(ties a team must break by hand), and the advisories that moved most with the
role that moved them. Results per scan are recorded in `docs/evaluation.md`.

### RQ3 results (December 2026, run on the test laptop)

Scans 10 and 11 are earlier Besu runs made before the Syft memory fix and are
left out. Besu figures use scans 12 (21.10.0) and 13 (21.10.6).

| Scan | Release | Scored advisories | ρ vs severity-only | τ-b | Top-10 shared | ρ vs CVSS | ρ vs EPSS | Distinct values (DepChain / severity-only) |
|---|---|---|---|---|---|---|---|---|
| 5 | Geth v1.17.6 | 27 | 0.32 | 0.26 | 5 of 10 | 0.46 | 0.20 | 15 / 7 |
| 7 | Geth v1.10.26 | 85 | 0.70 | 0.59 | 8 of 8 | 0.74 | 0.23 | 39 / 22 |
| 8 | Agave v4.5.0 | 5 | 0.67 | 0.53 | 5 of 5 | 1.00 | -0.50 | 5 / 4 |
| 9 | Agave v2.0.24 | 42 | 0.91 | 0.78 | 8 of 10 | 0.93 | 0.19 | 26 / 13 |
| 12 | Besu 21.10.0 | 140 | 0.84 | 0.72 | 4 of 6 | 0.83 | 0.33 | 41 / 29 |
| 13 | Besu 21.10.6 | 127 | 0.82 | 0.69 | 3 of 15 | 0.82 | 0.21 | 35 / 24 |

("Top-10 shared" shows "x of y" because ties at the cut-off can make the top
set larger or smaller than 10.)

**What this shows**

* **Node context changes the order on every client.** The rank correlation
  with the severity-only order is 0.32–0.91, never 1.0. The change is largest
  on Geth v1.17.6 and smallest on Agave v2.0.24. On Agave most crates are
  reached from most zones (see `docs/functional-taxonomy.md`, results), so
  context separates less there.
* **There are fewer ties.** DepChain uses about 1.4–2.1 times as many distinct
  score values. Severity-only leaves more equal scores, which a team must order
  by hand.
* **EPSS ranks very differently** (ρ 0.19–0.33). EPSS measures how likely an
  exploit is in general, not what the advisory touches in this node. The two are
  complementary, and DepChain already uses EPSS only as recorded evidence.
* Agave v4.5.0 has 5 scored advisories, which is too few to read anything from.

**Example moves (severity-only → DepChain rank)**

* Geth v1.10.26, moved up:
  * `golang.org/x/net` CVE-2023-44487 (HTTP/2 "Rapid Reset"): 73 → 17.
  * Four `golang.org/x/crypto` advisories reached from consensus code: 73 → 26.5.
* Geth v1.10.26, moved down: `github.com/docker/docker` CVE-2019-14271,
  2 → 24. It is reached only from CLI and tooling code (Geth does not run Docker
  in the node).
* Besu 21.10.0, moved up: `jackson-databind` CVE-2026-59889, 69.5 → 25,
  because consensus code reaches it.
* Besu 21.10.0, moved down: the Splunk logging library GHSA-94g7-hpv8-h9qm,
  2.5 → 84, because only CLI and tooling code reaches it.
  **To check by hand:** in Besu the Splunk appender is configured at runtime,
  so "CLI only" may understate it. This is a known weakness of mapping zones
  from Gradle module declarations.

**What this does not show.** A different order is not proof of a better order.
Which order is *better* needs ground truth: the govulncheck oracle (section 1,
too few called advisories on Geth) and the Log4Shell backtest (`docs/besu.md`,
where Log4Shell is #1). RQ3 shows that the structural input matters. RQ2 and
RQ4 are where we test whether it helps.
