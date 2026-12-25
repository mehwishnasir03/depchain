# Solana Agave (Rust) in DepChain

## What is different from Geth

| Step | Geth (Go) | Agave (Rust) |
|---|---|---|
| SBOM | Syft over the source tree | Built by DepChain from the root `Cargo.lock` |
| Dependency graph | `go list` package graph | `Cargo.lock` crate graph |
| Role zones | Go package paths (`geth_zones*.json`) | Workspace crate names (`agave_zones*.json`) |
| Vulnerabilities | OSV ecosystem `Go` | OSV ecosystem `crates.io` |
| Risk score | `depchain-risk-v1` | Same formula, same role weights |
| Package-level variant | Yes | No (needs Go's package graph) |
| govulncheck reachability | Yes | No (Go only) |

## Why the root `Cargo.lock` and not Syft

Agave's repository has four `Cargo.lock` files: the validator workspace, on-chain
test programs (`programs/sbf`), developer binaries (`dev-bins`) and CI tooling
(`ci/xtask`). Syft merges all four, and it also lists Agave's own workspace
crates (`solana-core`, `solana-gossip` ...) as if they were third-party. The root
`Cargo.lock` is exactly what `cargo build` uses for the validator, and in it
Agave's own crates are the packages with no `source`, so they can be told apart
from third-party crates.

The file is copied out of the fetched source with Docker's `get_archive`. The
container is created and removed, never started, so nothing from the repository
runs.

## Role zones

`backend/app/taxonomy/agave_zones_v2_v4.json` maps every workspace crate of
Agave v2.0.25, v3.0.14 and v4.5.1 to one of the same seven roles as Geth
(consensus, p2p networking, RPC, storage, cryptography, CLI tooling, other).
All workspace crates of those three releases are matched (126, 140 and 128).
Patterns for crates that a release does not have are reported per scan as
dead patterns. Hub crates: `agave-validator` and `solana-core`.

## RustSec warnings are not vulnerabilities

Many Rust advisories come from RustSec and are marked *informational*:
`unmaintained` (nobody maintains the crate any more), `unsound` (safe code can
misbehave; usually no known exploit) or `notice`. They have no CVSS score by
design. DepChain labels every finding with a `kind` (`vulnerability`,
`unmaintained`, `unsound`, `notice`), counts advisories per kind
(`GET /scans/{id}/findings` -> `advisories_by_kind`, filter with `?kind=`),
and splits the risk step's unscored findings the same way (`unscored_by_kind`).
A GHSA copy of a RustSec warning inherits its kind when the two records name
each other for the same crate version. The score formula is unchanged.

## First live result: Agave v4.5.0

| Measure | Result |
|---|---|
| Agave's own workspace crates | 128 |
| Third-party crates (root `Cargo.lock`) | 943, of which 290 used directly |
| Findings / distinct advisories | 34 / 30 |
| Known exploited (KEV) | 0 |
| Findings with a CVSS score | 4 |
| Findings with no severity at all | 25 |

Most of the 25 are RustSec warnings (unmaintained or unsound crates). The rest
are real vulnerabilities whose advisories publish no severity, for example a
heap buffer overflow in `libz-sys` and stack overflows in `url` and
`serde_json`: these cannot be ranked by the formula and must be reviewed by
hand. The exact split per kind is recorded by the scan.

## Upgrade comparison: v2.0.24 -> v4.5.0

(Counted after the fix that merges alias ids without a CVE; see `docs/validation.md`.)

Advisories per kind, from `GET /scans/{id}/findings` (`advisories_by_kind`):

| Kind | v2.0.24 (Jan 2025) | v4.5.0 (Dec 2026) |
|---|---|---|
| Real vulnerabilities | 49 | 12 |
| Unmaintained crates | 23 | 11 |
| Unsound code | 21 | 7 |

The upgrade advisor (`GET /scans/9/compare/8`) compares *scored* advisories
only: 34 removed (2 scored 7.0 or higher), 1 added (none high), 4 remain.
None were known exploited (KEV) in either release. Advisories with no
published severity are not in that comparison; they are counted in the table
above and listed for manual review.

## Known limits (state these when presenting results)

1. **Crate-level graph.** One crate depending on another is one hop, even if
   only a small module uses it. Go's graph in DepChain is package-level.
2. **The crate graph is dense.** Almost every third-party crate is reachable
   from the consensus zone through some path, so for Agave the *distance*
   (exposure = 1/distance) does most of the ranking, not the role. Offline
   check on v4.5.1: role context C ranges from 0.03 to 1.0, and about 19% of
   crates get C = 1.0.
3. **`Cargo.lock` is wider than one binary.** It includes workspace crates'
   dev-dependencies (test-only) and crates for every platform. Measured on
   v4.5.1: removing dev-only edges would cut reachable crates from 943 to 916,
   so the effect is small; it is not done yet.
4. **Role zones are hand-written**, like Geth's, and are documented
   assumptions, not measured values.
