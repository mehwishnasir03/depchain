# Hyperledger Besu (Java) in DepChain

## What is different

| Step | Geth (Go) | Agave (Rust) | Besu (Java) |
|---|---|---|---|
| SBOM | Syft on the source | root `Cargo.lock` | Syft on the **runtime jars of the official release image** (`hyperledger/besu:<version>`, `/opt/besu/lib`) |
| Graph for roles | `go list` packages | `Cargo.lock` crates | `settings.gradle` + each module's `build.gradle` |
| Role zones | `geth_zones*.json` | `agave_zones*.json` | `besu_zones*.json` (Gradle module paths) |
| OSV ecosystem | Go | crates.io | Maven (`groupId:artifactId`) |

Why the release image: Besu's repository has no lock file, and resolving the
runtime classpath would mean running Gradle (a JVM, network, and code from the
repository). The image already contains exactly the jars that run. A container
is created from it (never started) to copy `/opt/besu/lib` into the scan's
volume; Syft then catalogues the jars. Besu's own module jars (release version
and a Besu name) are left out as first party. The image reference and digest
are recorded with the scan.

## Checks recorded with every Java scan

* **Coverage:** DepChain lists the jars it copied and compares them with the
  archives Syft read (`java_dist.jars_not_catalogued`, plus a
  `coverage_warning`). The first live run read only part of the jars: Syft
  copies each jar to `/tmp`, and a 32 MB `/tmp` filled up while jars were read
  in parallel, so `log4j-core`, `log4j-api`, `netty-handler` and `vertx-core`
  were silently skipped. Java scans now get a 512 MB `/tmp` and read one jar
  at a time.
* **Group repair:** jars without Maven metadata get a guessed name from Syft
  (web3j's `core-4.8.6.jar` became `core:core`). When exactly one library the
  build declares has that artifact name, DepChain uses its real group
  (`org.web3j:core`), so OSV is asked about the right package
  (`java_dist.groups_repaired`).
* **First party:** Besu's own module jars carry the release version
  (`core-21.10.0.jar`, `crypto-21.10.0.jar`); they are left out by version,
  not by name.

## Known limits

1. **Only directly declared libraries get a role.** `build.gradle` lists what
   each module declares; libraries that arrive through another library are not
   in it and keep the "unknown context" value (C = 0.5).
2. Only runtime configurations count (`implementation`, `api`, `runtimeOnly`,
   old `compile`/`runtime`); test, compile-only and annotation-processor ones
   do not. Version catalogs (`libs.x`) are not read.
3. No OSV-Scanner baseline or govulncheck-style reachability for Java yet.

## The Log4j backtest

Log4Shell (CVE-2021-44228, CVSS 10, now on CISA KEV) was published on
**10 December 2021**. Besu **21.10.0** was released on **1 November 2021** with
`log4j-core` **2.14.1** (`gradle/versions.gradle`), and these modules declared
`log4j-core` at runtime: `ethereum/core` and `ethereum/p2p` (runtimeOnly),
`ethereum/api` (implementation), `crypto`, `services/kvstore`, among others.

The question: **before the advisory existed, would DepChain's structural signal
have pointed at log4j-core?** Before 10 December there was no severity to rank
by, so only the role context could. `scripts/backtest_structure.py` ranks every
dependency by role context alone (no vulnerability data):

```
docker compose exec backend python -m scripts.backtest_structure <scan_id> org.apache.logging.log4j:log4j-core
```

Read the answer together with how many other libraries share log4j-core's
value: a top rank shared with most dependencies says little.

### Result (live scans, December 2026)

Besu 21.10.0 (scan 12): 208 jars copied from `hyperledger/besu:21.10.0`, 207
read by Syft (`javax.inject-1.jar` not read), 26 guessed groups repaired, Besu's
own module jars left out. 175 third-party dependencies: 53 have a role from the
Gradle declarations, 122 arrive transitively and keep the unknown context.

**Structure alone, no vulnerability data (the "before 10 December" view):**
`log4j-core` has role context **C = 1.00**, the highest value, because the
consensus, p2p, RPC, cryptography and storage modules declare it. It shares
that top value with 14 other libraries: **15 of 175 dependencies (about 9%)**.
So DepChain's structural signal alone would have put log4j-core in the small
group of libraries worth watching most closely, but not singled it out.

**With today's data:** Log4Shell (`CVE-2021-44228`, KEV) is DepChain's #1
finding for Besu 21.10.0 (score 10.0), followed by `CVE-2021-45046` (KEV) and
`CVE-2021-45105`, all in log4j-core. With CVSS 10 and KEV, a severity-sorted
scanner would also put it first; the structural result above is the part only
DepChain adds.

**Upgrade advisor, 21.10.0 -> 21.10.6:** removes 13 advisories (3 high, 2 KEV),
adds none; all four log4j-core CVEs (`CVE-2021-44228`, `-45046`, `-45105`,
`-44832`) are removed as log4j-core goes from 2.14.1 to 2.17.1. 124 remain
(16 high), so the patch release fixed Log4j but not the rest.

**Limits of this backtest:** one incident, one client; the role comes from
where log4j-core is *declared* (runtimeOnly in many modules), not from how its
code is used; and the KEV and CVSS values used for the scores are today's.
