# DepChain roadmap

Agreed plan, kept with the code so it is not lost between work sessions.
Last updated: 19 December 2026.

## What makes DepChain different

Generic SCA tools report "this library has a vulnerability". DepChain reports
which known vulnerabilities matter for a blockchain node, using the library's
role inside the node, its import distance from that role's code,
independent reachability evidence, and (planned) how much of the network runs
the affected client. Unknowns stay unknown; they are never shown as safe.

## Order of work

FYP and industry value first. Huawei-only work waits until the Huawei
Innovation Competition entry is selected.

| # | Piece | Why | Status |
|---|---|---|---|
| 1 | Geth pipeline: fetch, SBOM, OSV/EPSS/KEV, role zones, score v1 | Base | Done |
| 2 | AI risk explanations, evidence-grounded (`docs/ai-explanations.md`) | Plain-English answers for operators | Done (M1) |
| 3 | Upgrade advisor: `GET /scans/{a}/compare/{b}` | Operators' "should I upgrade?" question | Done (M2) |
| 4 | govulncheck reachability: offline database, no-network sandbox, real JSON parsing | Strongest evidence should run | Done (M3): Geth v1.10.26 `./cmd/geth`, 3 of 52 library advisories called |
| 5a | Solana Agave (Rust, Cargo.lock) scanning | Multi-client comparison | Done (M4): v2.0.24 and v4.5.0 scanned and compared |
| 5b | Hyperledger Besu (Java, Gradle) scanning | Multi-client comparison; Log4j case | Done (M7): 21.10.0 and 21.10.6 scanned and compared |
| 6 | AI role classifier, checked against the hand-made Geth zones | Role zones for new clients without hand-writing | Planned |
| 7a | Validation against govulncheck ground truth and comparison with OSV-Scanner (`docs/validation.md`) | Shows what DepChain adds over a flat scanner, and that it misses nothing | Done (M5): identical coverage to OSV-Scanner on Geth and Agave; ranking test inconclusive (2 called advisories) |
| 7b | Backtest on past incidents (Log4j on Besu) | Shows the score would have flagged real incidents | Done (M7): log4j-core in the top structural group (15 of 175); see docs/besu.md |
| 8 | Web dashboard (`/dashboard/`) | Visual access to results for the demo and for users | Built (M6) |
| 9 | Suspicious-release warning (dependency changes between releases) | Supply-chain attacks before a CVE exists | Stretch |
| 10 | Network impact: score x share of the network running the client | Blockchain-specific | Stretch |
| 11 | Redis cache (Huawei DCS) and Huawei Cloud deployment (ECS, RDS, MaaS) | Only if the Huawei entry is selected | On hold |
| 12 | Industry interviews (outreach tracker) | Real feedback and backing | Ongoing |

## Rules

- Score v1 (`depchain-risk-v1`) stays frozen; any change goes into a new version.
- Role weights are documented assumptions until validation (item 7).
- Unknown is never stored as 0 and never described as safe.
- AI features explain stored evidence; they never set or change a score.
- One milestone per branch; tests pass before it is merged.

## Note on an earlier concern (Log4j)

We worried that a logging library like Log4j would score low because
"logging" is not a critical role. That is not how DepChain assigns roles: a
library gets the role of every zone whose code imports it, at the import
distance found. A logging library imported directly by networking or
consensus code therefore gets those roles with exposure 1.0, and a high score.
The planned "attack-surface fix" was dropped for this reason; item 7 will
check the Log4j case on a real Besu release.
