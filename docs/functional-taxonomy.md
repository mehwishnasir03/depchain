# Functional taxonomy: what each library does

Stage A planned three ideas: functional taxonomy, structural exposure and
longitudinal tracking. Structural exposure answers **where** a library sits in
the node, meaning which zones reach it and how closely. This document covers the
first idea, which answers **what the library does**. Crossing the two answers
gives statements a generic scanner cannot make, for example "a *serialization*
library reached from *p2p* code has an advisory".

Version: `depchain-functional-v1` (`backend/app/taxonomy/functional.py`).

## Categories (fixed list)

| Category | Meaning |
|---|---|
| cryptography | signatures, hashing, encryption, keys, TLS, zero-knowledge, curves |
| networking | sockets, QUIC, UDP/TCP, DNS, NAT, HTTP clients |
| rpc_api | HTTP/JSON-RPC/GraphQL/gRPC/WebSocket servers and frameworks |
| serialization | JSON, protobuf, RLP, SSZ, YAML, TOML, serde, bincode, parsers |
| storage | key-value stores, LevelDB/RocksDB/Pebble, files, mmap, locks |
| compression | snappy, zstd, gzip, lz4, brotli, checksums |
| concurrency | async runtimes, thread pools, channels, locks |
| observability | logging, metrics, tracing, profiling |
| cli_config | command line, configuration, terminal output |
| math_data | big integers, numeric code, collections, caches, bloom filters |
| platform | OS and hardware interfaces, FFI, allocators |
| build_codegen | proc-macros, derive helpers, code generators, annotation processors |
| testing | test frameworks, mocks, fuzzing |
| cloud_sdk | AWS/Azure/GCP/Cloudflare/Kubernetes SDKs |
| chain_protocol | blockchain protocol libraries published separately (Solana SDK crates, web3j, consensus-spec libraries) |
| utility | errors, strings, time, regex, UUIDs, bytes |
| ci_workflow | GitHub Actions steps that Syft found in the repository's CI files: they run on the build server, never in the node |
| unclassified | no rule matched (DepChain never guesses) |

`chain_protocol` was added during tuning. Agave pulls about 300 `solana-*` /
`spl-*` crates. They are blockchain logic, not generic libraries, and forcing
them into "cryptography" or "serialization" would have been wrong.

## How a label is chosen

0. **ecosystem**: components from the `github` ecosystem (GitHub Actions) are
   `ci_workflow`. They are kept because OSV has advisories for actions, but they
   are not node libraries.
1. **manual**: a person's label, or an AI suggestion a person approved
   (`library_function_labels`). Confidence 1.0.
2. **seed**: a curated list of 642 package names reviewed by hand. Go
   sub-packages inherit their module's label (`golang.org/x/crypto/sha3` →
   cryptography). Confidence 1.0.
3. **keyword**: 18 ordered name rules. Confidence 0.6. For Go, only the path
   after the owner is read, so the host and owner (`github.com/consensys/…`)
   never decide the label. Short words (`net`, `log`, `cli`, `sys`) must stand
   alone between separators, so `catalog` is not logging and `internals` is not
   networking.
4. **unclassified**: confidence 0.

**AI suggestions** (`POST /scans/{id}/functional/suggest`). The configured model
may only answer with a category from the list. Every answer is stored as
`pending` (shown as `llm-suggested-unverified`) and **is never used** until a
person approves it (`POST /functional/suggestions/{id}/approve`). A rejected
suggestion stays stored for audit. The model labels; it is not the source of
truth.

**The risk score does not use these labels.** `depchain-risk-v1` is frozen. The
labels are reported next to the structural zones.

## Coverage on the real clients (measured while tuning)

Lists: Geth `go.mod` of v1.10.26 + v1.17.6, Agave `Cargo.lock`, and Besu
`gradle/versions.gradle`.

| Ecosystem | Names | Curated list | Name rule | Unlabelled |
|---|---|---|---|---|
| Go (Geth) | 186 | 127 | 59 | 0 |
| Cargo (Agave) | 937 | 429 | 508 | 0 |
| Maven (Besu) | 102 | 55 | 47 | 0 |

**Honest limits.**

- Zero unlabelled here is partly *because* these same lists were used to build
  the curated list. A new client or a new release will have some unlabelled
  names. That is expected: they can be labelled by hand or with an approved AI
  suggestion.
- **Accuracy of the name rules:** we checked a random sample of 100 rule-labelled
  names by hand. 4 were clearly wrong (`crc-catalog` read as logging because of
  "log", `enum-as-inner` as data structures, `universal-hash` as data structures,
  `console_error_panic_hook` as CLI). 3 were debatable (`hyper-util`, `ctutils`,
  `stream-cancel`). The 4 errors were then fixed, so that sample is no longer an
  independent test. A fresh sample on a new client is the right check.
- One label per library. A library that does two things (for example a crate
  that is both Solana logic and a signature check) gets the first matching
  category.

## What the per-scan report shows (`GET /scans/{id}/functional`, dashboard "Libraries" tab)

- **by_function**: for each function, the number of libraries, how many are
  reached from a zone, how many have advisories, and the highest score.
- **matrix**: function × zone counts. `(no zone)` means no zone reaches the
  library.
- **sensitive_crossings**: libraries whose function handles secrets or parses
  outside input (cryptography, serialization, networking, rpc_api, storage,
  compression) and that are reached from consensus, cryptography, p2p or RPC
  code. These are listed with their advisories, for review.
- **agreement**: of the libraries reached from the *cryptography* zone, how
  many are *cryptography* libraries (and the same for p2p/networking,
  storage/storage and RPC/rpc_api). If zone and function always agreed, one
  dimension would be enough. Where they disagree, the two views tell you
  different things. This is the RQ1 argument for keeping both.
- **build_or_test_on_runtime_path**: test or build-time libraries that node
  code reaches. Lock files do not always separate build-time from runtime, so
  these are "worth a look", not defects.

```bash
docker compose exec backend python -m scripts.functional_report       # all scans
docker compose exec backend python -m scripts.functional_report 12    # one scan in detail
```

## API

| Method | Path | Does |
|---|---|---|
| GET | `/taxonomy/functional` | Categories and method order |
| GET | `/scans/{id}/functional` | The per-scan report (`?rows=false` drops per-library rows) |
| GET / PUT | `/functional/labels` | List people's labels / set one `{ecosystem, package_name, role, note}` |
| DELETE | `/functional/labels/{id}` | Remove a label |
| POST | `/scans/{id}/functional/suggest` | Ask the model about unlabelled names (`?include=keyword` also asks about rule-labelled ones); answers are stored as pending |
| GET | `/functional/suggestions?status=pending` | Suggestions waiting for a person |
| POST | `/functional/suggestions/{id}/approve` or `/reject` | A person decides |

## Results on the stored scans (December 2026)

`python -m scripts.functional_report` on the test laptop. Besu uses scans 12
and 13; 10 and 11 were made before the Syft memory fix.

| Scan | Release | Libraries | Curated list | Name rule | Unlabelled | Reached from a zone | Sensitive crossings (with advisories) | Crypto-zone libraries that are crypto libraries |
|---|---|---|---|---|---|---|---|---|
| 5 | Geth v1.17.6 | 172 | 111 | 55 | 6 | 147 | 40 (5) | 3 of 7 |
| 7 | Geth v1.10.26 | 100 | 68 | 31 | 1 | 83 | 21 (4) | 3 of 4 |
| 8 | Agave v4.5.0 | 943 | 444 | 499 | 0 | 943 | 266 (14) | 106 of 794 |
| 9 | Agave v2.0.24 | 686 | 368 | 318 | 0 | 686 | 215 (31) | 68 of 405 |
| 12 | Besu 21.10.0 | 178 | 54 | 94 | 30 | 53 | 26 (11) | 2 of 11 |
| 13 | Besu 21.10.6 | 176 | 54 | 92 | 30 | 53 | 26 (11) | 2 of 11 |

**Reading it honestly**

* **Besu has 30 unlabelled libraries (17%).** The curated list was tuned on
  Besu's `versions.gradle` (102 names), but the release image ships 178 jars.
  This is the expected behaviour on names we have not seen, not a fault. They
  are labelled by a person or through an approved AI suggestion.
* **On Agave every crate is reached from some zone, and the cryptography zone
  reaches 794 of 943 crates.** Agave's workspace crates depend on each other so
  widely that structural exposure alone hardly separates libraries there. Only
  13% of the crates the cryptography zone reaches are cryptography libraries.
  The function label is what separates them. This is the clearest case for
  keeping both dimensions (RQ1).
* **Geth's zones are sharper.** In v1.10.26, 3 of the 4 libraries reached from
  the cryptography zone are cryptography libraries.
* The sensitive crossings with advisories are the libraries one would expect a
  reviewer to look at first:
  * Geth v1.10.26: `golang.org/x/crypto`, `golang-jwt/jwt`,
    `google.golang.org/protobuf` and `gorilla/websocket`.
  * Besu 21.10.0: `jackson-databind`, `dnsjava`, `snappy-java`, `okhttp`,
    `graphql-java`, `bouncycastle` and `vertx`.

### Follow-up: the unlabelled names, reviewed by hand

* **Geth v1.17.6:** all 6 unlabelled names were GitHub Actions (`actions/checkout`,
  `actions/setup-go`, `vmactions/freebsd-vm`, ...), found in the repository's
  CI workflow files. They now get the `ci_workflow` label from their ecosystem.
* **Besu 21.10.0:** 24 of the 30 unlabelled jars were labelled by hand
  (ASM, JavaParser and checker-qual → build_codegen; Reactor, RxJava, Kotlin
  coroutines and JCTools → concurrency; JLine → cli_config; Tuweni KV →
  storage; Tuweni Kademlia → networking; and so on).
* **Left unlabelled on purpose:** `core:core`, `tuples:tuples` and `units:unit`.
  Syft guessed their group from the jar name, so we cannot tell which project
  they belong to. `org.connid:framework` and `org.connid:framework-internal`
  are an identity-connector framework, and we could not confirm what Besu uses
  them for. A person should check these in the image before labelling them.
