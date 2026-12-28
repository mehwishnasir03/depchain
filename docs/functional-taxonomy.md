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
| unclassified | no rule matched (DepChain never guesses) |

`chain_protocol` was added during tuning. Agave pulls about 300 `solana-*` /
`spl-*` crates. They are blockchain logic, not generic libraries, and forcing
them into "cryptography" or "serialization" would have been wrong.

## How a label is chosen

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
