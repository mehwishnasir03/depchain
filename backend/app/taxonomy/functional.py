"""Functional taxonomy: what a dependency *does* (Phase 9, Stage A pillar 1).

DepChain has two separate questions about every third-party library:

* **Where does it sit?** (structural exposure, ``pipeline/structure.py``):
  which zones of the node (consensus, p2p, RPC, storage, ...) reach it, and
  how closely.
* **What does it do?** (this module): is it a cryptography library, a
  networking stack, a database, a serializer, a logger, ...

Crossing the two is what no generic scanner offers: "a *cryptography* library
on the *consensus* path" or "a *serializer* parsing input on the *p2p* path"
is a statement about the node, not just about the package.

How a label is chosen, in order (method and confidence are stored with it):

1. ``manual``: a label a person set or approved (database), confidence 1.0;
2. ``seed``: the curated list below (exact package names), confidence 1.0;
3. ``keyword``: name rules below, confidence 0.6;
4. ``unclassified``: no rule matched. DepChain does not guess.

AI suggestions (``llm-suggested``) are stored apart and never used as labels
until a person approves them (Stage A, section 4 item 15: the taxonomy is the
contribution, the model is only a labelling aid).

The risk formula ``depchain-risk-v1`` does not use these labels: it is frozen.
They are reported (RQ1) and shown next to the structural roles.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

TAXONOMY_VERSION = "depchain-functional-v1"

CATEGORIES: dict[str, str] = {
    "cryptography": "Signatures, hashing, encryption, key handling, TLS, zero-knowledge and elliptic-curve code",
    "networking": "Transport and peer networking: sockets, QUIC, UDP/TCP stacks, DNS, NAT traversal, HTTP clients",
    "rpc_api": "Servers and frameworks that expose an API: HTTP servers, JSON-RPC, GraphQL, gRPC, WebSocket",
    "serialization": "Encoding and parsing of data: JSON, protobuf, RLP, SSZ, YAML, TOML, bincode, serde",
    "storage": "Databases and persistent storage: key-value stores, LevelDB, RocksDB, Pebble, file locking, mmap",
    "compression": "Compression codecs: snappy, zstd, gzip, lz4, brotli",
    "concurrency": "Async runtimes, thread pools, channels and synchronisation primitives",
    "observability": "Logging, metrics, tracing and profiling",
    "cli_config": "Command-line parsing, configuration, terminal output and colours",
    "math_data": "Big integers, numeric code and data structures (collections, bitsets, caches, bloom filters)",
    "platform": "Operating-system and hardware interfaces: syscalls, FFI, allocators, Windows/Unix APIs",
    "build_codegen": "Build-time code: procedural macros, derive helpers, code generators, annotation processors",
    "testing": "Test frameworks, mocks, fuzzing and assertion helpers",
    "cloud_sdk": "Cloud and third-party service SDKs (AWS, Azure, GCP, Cloudflare, Kubernetes)",
    "chain_protocol": "Blockchain protocol types and SDKs published as separate libraries (Solana SDK crates, web3j, Ethereum consensus-spec libraries)",
    "utility": "General helpers: errors, strings, time, regex, UUIDs, bytes, iterators",
    "ci_workflow": "CI workflow steps (GitHub Actions): run on the build server, never inside the node",
}
# Ecosystems whose components are not node libraries at all.
ECOSYSTEM_ROLES: dict[str, str] = {"github": "ci_workflow"}
UNCLASSIFIED = "unclassified"

# Exact package names, as DepChain stores them (Go module path without a
# major-version suffix, Maven "group:artifact", crate name). Reviewed by hand.
SEED: dict[str, str] = {
    # --- cryptography
    "golang.org/x/crypto": "cryptography", "github.com/consensys/gnark-crypto": "cryptography",
    "github.com/crate-crypto/go-eth-kzg": "cryptography", "github.com/crate-crypto/go-ipa": "cryptography",
    "github.com/crate-crypto/go-kzg-4844": "cryptography", "github.com/ethereum/c-kzg-4844": "cryptography",
    "github.com/supranational/blst": "cryptography", "github.com/decred/dcrd/dcrec/secp256k1": "cryptography",
    "github.com/btcsuite/btcd/btcec": "cryptography", "github.com/golang-jwt/jwt": "cryptography",
    "github.com/jedisct1/go-minisign": "cryptography", "github.com/protolambda/bls12-381-util": "cryptography",
    "github.com/kilic/bls12-381": "cryptography", "github.com/ethereum/go-bigmodexpfix": "cryptography",
    "github.com/dchest/siphash": "cryptography",
    "org.bouncycastle:bcprov-jdk15on": "cryptography", "org.bouncycastle:bcpkix-jdk15on": "cryptography",
    "org.bouncycastle:bcprov-jdk18on": "cryptography", "org.bouncycastle:bcpkix-jdk18on": "cryptography",
    "io.vertx:vertx-auth-jwt": "cryptography", "org.springframework.security:spring-security-crypto": "cryptography",
    "rustls": "cryptography", "ring": "cryptography", "ed25519-dalek": "cryptography",
    "curve25519-dalek": "cryptography", "x25519-dalek": "cryptography", "libsecp256k1": "cryptography",
    "sha2": "cryptography", "sha3": "cryptography", "blake3": "cryptography", "aes-gcm-siv": "cryptography",
    "openssl": "cryptography", "openssl-sys": "cryptography", "webpki-roots": "cryptography",
    "rustls-webpki": "cryptography", "subtle": "cryptography", "zeroize": "cryptography",
    "blst": "cryptography", "ark-bn254": "cryptography", "ark-ec": "cryptography", "ark-ff": "cryptography",
    "ark-serialize": "serialization", "digest": "cryptography", "hmac": "cryptography", "pbkdf2": "cryptography",
    "tiny-bip39": "cryptography", "bs58": "serialization", "keccak": "cryptography", "tiny-keccak": "cryptography",
    # --- networking
    "github.com/huin/goupnp": "networking", "github.com/jackpal/go-nat-pmp": "networking",
    "github.com/pion/stun": "networking", "github.com/libp2p/go-libp2p": "networking",
    "golang.org/x/net": "networking", "github.com/miekg/dns": "networking",
    "io.netty:netty-handler": "networking", "io.netty:netty-transport": "networking",
    "io.netty:netty-codec": "networking", "io.netty:netty-buffer": "networking",
    "io.netty:netty-common": "networking", "io.netty:netty-resolver": "networking",
    "io.netty:netty-tcnative-boringssl-static": "cryptography",
    "dnsjava:dnsjava": "networking", "org.jupnp:org.jupnp": "networking", "org.jupnp:org.jupnp.support": "networking",
    "com.squareup.okhttp3:okhttp": "networking", "org.java-websocket:Java-WebSocket": "networking",
    "quinn": "networking", "quinn-proto": "networking", "quinn-udp": "networking", "socket2": "networking",
    "hyper": "networking", "reqwest": "networking", "h2": "networking", "http": "networking",
    "url": "networking", "idna": "networking", "mio": "networking", "tokio-tungstenite": "networking",
    "tungstenite": "networking", "netlink-packet-route": "networking",
    # --- rpc / api
    "github.com/graph-gophers/graphql-go": "rpc_api", "github.com/gorilla/websocket": "rpc_api",
    "github.com/rs/cors": "rpc_api", "io.vertx:vertx-web": "rpc_api", "io.vertx:vertx-core": "rpc_api",
    "com.graphql-java:graphql-java": "rpc_api", "jsonrpc-core": "rpc_api", "jsonrpc-http-server": "rpc_api",
    "jsonrpc-pubsub": "rpc_api", "jsonrpc-ws-server": "rpc_api", "jsonrpc-derive": "build_codegen",
    "tonic": "rpc_api", "axum": "rpc_api", "warp": "rpc_api", "tower": "rpc_api", "tower-http": "rpc_api",
    # --- serialization
    "github.com/golang/protobuf": "serialization", "google.golang.org/protobuf": "serialization",
    "github.com/gogo/protobuf": "serialization", "github.com/ferranbt/fastssz": "serialization",
    "github.com/goccy/go-json": "serialization", "github.com/naoina/toml": "serialization",
    "gopkg.in/yaml": "serialization", "github.com/fjl/jsonw": "serialization",
    "com.fasterxml.jackson.core:jackson-databind": "serialization", "com.fasterxml.jackson.core:jackson-core": "serialization",
    "com.fasterxml.jackson.core:jackson-annotations": "serialization", "com.google.code.gson:gson": "serialization",
    "com.google.protobuf:protobuf-java": "serialization", "org.apache.tuweni:tuweni-rlp": "serialization",
    "org.apache.tuweni:tuweni-ssz": "serialization", "org.apache.tuweni:tuweni-toml": "serialization",
    "serde": "serialization", "serde_json": "serialization", "bincode": "serialization", "prost": "serialization",
    "borsh": "serialization", "toml": "serialization", "serde_yaml": "serialization", "base64": "serialization",
    "hex": "serialization", "rlp": "serialization",
    # --- storage
    "github.com/syndtr/goleveldb": "storage", "github.com/cockroachdb/pebble": "storage",
    "github.com/VictoriaMetrics/fastcache": "storage", "github.com/edsrzf/mmap-go": "storage",
    "github.com/gofrs/flock": "storage", "github.com/holiman/billy": "storage",
    "org.rocksdb:rocksdbjni": "storage", "rocksdb": "storage", "librocksdb-sys": "storage",
    "memmap2": "storage", "fs_extra": "storage", "tempfile": "storage", "fd-lock": "storage",
    # --- compression
    "github.com/golang/snappy": "compression", "github.com/klauspost/compress": "compression",
    "github.com/DataDog/zstd": "compression", "org.xerial.snappy:snappy-java": "compression",
    "zstd": "compression", "zstd-sys": "compression", "lz4": "compression", "flate2": "compression",
    "bzip2": "compression", "brotli": "compression", "libz-sys": "compression", "snap": "compression",
    # --- concurrency
    "tokio": "concurrency", "futures": "concurrency", "rayon": "concurrency", "crossbeam": "concurrency",
    "crossbeam-channel": "concurrency", "parking_lot": "concurrency", "async-trait": "build_codegen",
    "golang.org/x/sync": "concurrency", "io.vertx:vertx-unit": "testing",
    # --- observability
    "github.com/prometheus/client_golang": "observability", "github.com/getsentry/sentry-go": "observability",
    "github.com/grafana/pyroscope-go": "observability", "github.com/influxdata/influxdb-client-go": "observability",
    "github.com/influxdata/influxdb1-client": "observability", "org.apache.logging.log4j:log4j-core": "observability",
    "org.apache.logging.log4j:log4j-api": "observability", "org.slf4j:slf4j-api": "observability",
    "io.prometheus:simpleclient": "observability", "com.splunk.logging:splunk-library-javalogging": "observability",
    "log": "observability", "env_logger": "observability", "tracing": "observability",
    # --- cli / config
    "github.com/urfave/cli": "cli_config", "github.com/fatih/color": "cli_config",
    "github.com/mattn/go-colorable": "cli_config", "github.com/mattn/go-isatty": "cli_config",
    "github.com/peterh/liner": "cli_config", "github.com/olekukonko/tablewriter": "cli_config",
    "info.picocli:picocli": "cli_config", "org.fusesource.jansi:jansi": "cli_config",
    "clap": "cli_config", "console": "cli_config", "indicatif": "cli_config", "dialoguer": "cli_config",
    # --- math / data
    "github.com/holiman/uint256": "math_data", "github.com/holiman/bloomfilter": "math_data",
    "github.com/hashicorp/golang-lru": "math_data", "github.com/bits-and-blooms/bitset": "math_data",
    "github.com/deckarep/golang-set": "math_data", "github.com/cespare/xxhash": "math_data",
    "github.com/ethereum/go-verkle": "math_data", "org.apache.tuweni:tuweni-bytes": "math_data",
    "com.github.ben-manes.caffeine:caffeine": "math_data", "num-bigint": "math_data", "num-traits": "math_data",
    "primitive-types": "math_data", "uint": "math_data", "hashbrown": "math_data", "indexmap": "math_data",
    "lru": "math_data", "dashmap": "math_data", "smallvec": "math_data", "bytes": "utility",
    # --- platform
    "golang.org/x/sys": "platform", "github.com/Microsoft/go-winio": "platform", "github.com/StackExchange/wmi": "platform",
    "github.com/go-ole/go-ole": "platform", "github.com/shirou/gopsutil": "platform",
    "github.com/ethereum/hid": "platform", "github.com/gballet/go-libpcsclite": "platform",
    "libc": "platform", "nix": "platform", "jemallocator": "platform", "tikv-jemallocator": "platform",
    "tikv-jemalloc-sys": "platform", "winapi": "platform", "cc": "build_codegen", "jni": "platform",
    "com.github.jnr:jffi": "platform", "net.java.dev.jna:jna": "platform",
    # --- build / codegen
    "github.com/fjl/gencodec": "build_codegen", "github.com/garslo/gogen": "build_codegen",
    "github.com/deepmap/oapi-codegen": "build_codegen", "golang.org/x/tools": "build_codegen",
    "syn": "build_codegen", "quote": "build_codegen", "proc-macro2": "build_codegen",
    "com.google.dagger:dagger": "build_codegen", "com.google.errorprone:error_prone_annotations": "build_codegen",
    "com.google.code.findbugs:jsr305": "build_codegen", "javax.inject:javax.inject": "build_codegen",
    # --- testing
    "github.com/stretchr/testify": "testing", "github.com/davecgh/go-spew": "testing",
    "github.com/google/gofuzz": "testing", "github.com/pmezard/go-difflib": "testing",
    "junit:junit": "testing", "org.assertj:assertj-core": "testing", "org.mockito:mockito-core": "testing",
    "proptest": "testing", "criterion": "testing", "assert_matches": "testing", "serial_test": "testing",
    # --- cloud
    "github.com/cloudflare/cloudflare-go": "cloud_sdk", "github.com/aws/smithy-go": "cloud_sdk",
    "io.kubernetes:client-java": "cloud_sdk",
    # --- utility
    "github.com/google/uuid": "utility", "github.com/cockroachdb/errors": "utility",
    "github.com/dlclark/regexp2": "utility", "github.com/dop251/goja": "utility",
    "com.google.guava:guava": "utility", "commons-codec:commons-codec": "serialization",
    "regex": "utility", "chrono": "utility", "uuid": "utility", "thiserror": "build_codegen",
    "anyhow": "utility", "itertools": "utility", "lazy_static": "utility", "once_cell": "utility",
    "rand": "utility", "rand_core": "utility", "rand_chacha": "utility", "getrandom": "platform",
}


# Second batch: common Rust, Go and Java libraries reviewed by hand while
# measuring coverage on Agave v2.0.25/v4.5.1, Geth v1.10.26/v1.17.6 and Besu 21.10.
_MORE = {
    "cryptography": "aead ctr cmov polyval k256 merlin rfc6979 sec1 spki der der-parser const-oid ff group primefield primeorder wnaf base16ct sha-1 shake sponge-cursor untrusted sct security-framework inout block-buffer block-padding opaque-debug fake-simd bip39 tiny-bip39 derivation-path bitcoin_hashes bitcoin-private github.com/tyler-smith/go-bip39 github.com/status-im/keycard-go keystone-ur ur-parse-lib reed-solomon-erasure asn1-rs asn1-rs-impl",
    "networking": "soketto headers headers-core mime mime_guess uriparse gethostname want github.com/pion/transport tarpc tarpc-plugins github.com/donovanhide/eventsource",
    "serialization": "ciborium ciborium-io ciborium-ll csv csv-core ryu itoa winnow nom combine pest pest_generator pest_meta minimal-lexical scroll goblin object gimli addr2line rle-decode-fast simd_cesu8 five8 five8_const five8_core wincode wincode-dynamic github.com/go-sourcemap/sourcemap github.com/russross/blackfriday github.com/jmespath/go-jmespath github.com/emicklei/dot google.golang.org/genproto/googleapis/api google.golang.org/genproto/googleapis/rpc go.opentelemetry.io/proto/otlp ieee754 half",
    "storage": "io-uring pickledb tar xattr same-file symlink camino include_dir dir-diff filedescriptor page_size github.com/cespare/cp github.com/fsnotify/fsnotify github.com/rjeczalik/notify github.com/prometheus/tsdb",
    "compression": "adler adler2 adler32 simd-adler32 miniz_oxide crc crc32fast github.com/minio/minlz",
    "concurrency": "event-listener parking loom shuttle shuttle-engine shuttle-schedulers shuttle-std generator corosensei seqlock slab sharded-slab arc-swap boxcar try-lock task-local-extensions github.com/cenkalti/backoff backoff instant shaq io.reactivex.rxjava2:rxjava org.apache.tuweni:tuweni-concurrent go.uber.org/automaxprocs",
    "observability": "rolling-file valuable env_filter matchers gag github.com/beorn7/perks github.com/prometheus/common github.com/go-logr/stdr github.com/fjl/memsize go.opentelemetry.io/auto/sdk go.opentelemetry.io/otel/metric go.opentelemetry.io/otel/sdk github.com/go-stack/stack rustc-demangle",
    "cli_config": "anes anstyle anstyle-parse anstyle-query anstyle-wincon atty ctrlc shell-words shlex rtoolbox number_prefix percentage byte-unit unit-prefix powerfmt github.com/mattn/go-runewidth github.com/rivo/uniseg github.com/kr/pretty plotters plotters-backend plotters-svg tinytemplate",
    "math_data": "im imbl imbl-sized-chunks sized-chunks bitmaps bit-vec bv archery arrayref generic-array hybrid-array typenum crunchy funty radium wyz num num_enum libm float-cmp wide safe_arch fnv hash32 equivalent multimap maplit litemap vec_map index_list trees petgraph prio-graph phf phf_generator phf_shared zerovec yoke zerofrom tap stable_deref_trait github.com/cockroachdb/swiss github.com/cockroachdb/fifo github.com/RaduBerinde/axisds github.com/cockroachdb/crlib github.com/cockroachdb/tokenbucket org.apache.tuweni:tuweni-units",
    "platform": "android-tzdata android_system_properties aya aya-build aya-ebpf aya-ebpf-bindings aya-ebpf-cty aya-obj caps core-foundation core_detect dlopen2 foreign-types foreign-types-shared fuchsia-cprng hermit-abi home objc2 objc2-encode block2 r-efi redox_users rustix rusb sys-info sysctl systemstat wasi wasip2 which winreg ppv-lite86 bumpalo gdbstub pcap-file managed github.com/karalabe/usb golang.org/x/mobile org.jetbrains.kotlin:kotlin-stdlib io.pkts:pkts-core",
    "build_codegen": "darling darling_core ident_case heck convert_case Inflector prettyplease paste pastey educe derivative displaydoc qualifier_attr modular-bitfield modular-bitfield-impl pin-project pin-project-internal const_format eager cfg_eval cexpr cargo-platform cargo_metadata autotools feature-probe find-msvc-tools glob doc-comment aquamarine vec_extract_if_polyfill golang.org/x/mod golang.org/x/exp github.com/rogpeppe/go-internal com.google.auto.service:auto-service com.google.dagger:dagger-compiler org.immutables:value org.openjdk.jmh:jmh-generator-annprocess",
    "testing": "arbitrary bencher diff difflib mockall predicates predicates-core predicates-tree pretty_assertions rusty-fork unarray fragile github.com/kylelemons/godebug org.awaitility:awaitility org.openjdk.jmh:jmh-core org.testcontainers:testcontainers",
    "cloud_sdk": "goauth",
    "utility": "aho-corasick ascii assoc byte-slice-cast byte-tools bytecount bytemuck byteorder byteorder_slice cast deranged downcast jiff icu_locid icu_locid_transform icu_locid_transform_data icu_normalizer icu_normalizer_data icu_properties icu_properties_data icu_provider matches matchit normalize-line-endings plain unicase unreachable utf-8 utf16_iter void write16 writeable zerocopy zmij simpl no_std_io2 pin-project-lite github.com/cockroachdb/redact github.com/hashicorp/go-bexpr org.apache.tuweni:tuweni-io",
    "chain_protocol": "pinocchio org.web3j:abi org.web3j:besu org.web3j:core org.web3j:quorum org.web3j:crypto net.consensys:orion net.consensys.services:quorum-mainnet-launcher",
    "observability#2": "github.com/prometheus/client_model gopkg.in/natefinch/lumberjack.v2",
}
_MORE.update({
    "platform#2": "system-configuration system-configuration-sys gopkg.in/natefinch/npipe.v2",
    "testing#2": "go.uber.org/goleak",
    "utility#2": "github.com/xrash/smetrics",
    "cli_config#2": "rpassword anstream",
    "cryptography#2": "universal-hash",
    "build_codegen#2": "enum-as-inner",
    "observability#3": "console_error_panic_hook perfmark-api:perfmark-api",
    # Besu 21.10 jars, reviewed by hand. Several carry a group Syft guessed
    # (group == artifact, or a group built from the jar's package path).
    "build_codegen#3": "com.github.javaparser:javaparser-core io.sundr:sundr-core org.checkerframework.checker.qual:checker-qual org.objectweb.asm:asm org.objectweb.asm.tree:asm-tree org.objectweb.asm.analysis:asm-analysis",
    "concurrency#2": "io.projectreactor.reactor-core:reactor-core io.reactivex.rxjava2.rxjava:rxjava kotlinx-coroutines-core-jvm:kotlinx-coroutines-core-jvm kotlinx-coroutines-jdk8:kotlinx-coroutines-jdk8 org.jctools:jctools-core tuweni-concurrent-coroutines:tuweni-concurrent-coroutines",
    "rpc_api#2": "io.vertx:vertx-auth-common io.vertx:vertx-bridge-common",
    "storage#3": "javax.persistence:javax.persistence-api tuweni-kv:tuweni-kv",
    "cli_config#4": "jline:jline",
    "platform#4": "kotlin-stdlib-common:kotlin-stdlib-common kotlin-stdlib-jdk7:kotlin-stdlib-jdk7 kotlin-stdlib-jdk8:kotlin-stdlib-jdk8",
    "utility#3": "okio-jvm:okio-jvm org.joda:joda-convert",
    "networking#3": "tuweni-kademlia:tuweni-kademlia",
    "cryptography#3": "ark-ff-asm ark-poly ark-std trezor-client",
    "platform#3": "cpubits cpufeatures dispatch2 hidapi",
    "networking#2": "net2",
    "storage#2": "etcd-client",
    "cli_config#3": "termtree",
})
for _role, _names in _MORE.items():
    for _n in _names.split():
        SEED.setdefault(_n, _role.split("#")[0])

# Name rules, tried in order on the normalised name. Order matters: the first
# match wins, so the specific rules come before the generic ones.
KEYWORD_RULES: tuple[tuple[str, str], ...] = (
    ("chain_protocol", r"(^solana-|^agave-|^spl-|^solana_|web3j|protolambda|zrnt|ztyp|eth2|ethereum-types|alloy-)"),
    ("testing", r"(^|[-_./:])(test|tests|testing|testify|mock|mockito|assert|assertj|junit|fuzz|quickcheck|proptest|criterion|wiremock)([-_./:]|$)"),
    ("build_codegen", r"(derive|macro|macros|proc-macro|codegen|gencodec|bindgen|build-helper|annotations?|errorprone|autocfg|rustc_version|cfg-if|cfg_aliases|pkg-config|vcpkg|version_check)"),
    ("cloud_sdk", r"(aws-sdk|smithy|azure|azblob|google-cloud|gcp|cloudflare|kubernetes|k8s|docker)"),
    ("platform", r"(-sys$|_sys$)"),
    ("serialization", r"^serde"),
    ("cryptography", r"(crypt|crypto|cipher|aes|chacha|poly1305|sha1|sha2|sha3|sha256|blake|keccak|ripemd|secp256|ed25519|x25519|curve25519|bls12|bls|bn254|ecdsa|elliptic|kzg|pairing|zk|groth16|plonk|signature|signer|signing|hmac|hkdf|pbkdf|scrypt|argon|rustls|tls|ssl|webpki|x509|pkcs|pem|jwt|jose|bouncycastle|bcprov|bcpkix|merkle|poseidon|zeroize|subtle|digest|password)"),
    ("compression", r"((^|[-_./:])crc|compress|snappy|snap$|zstd|zlib|gzip|flate|lz4|brotli|bzip2|xz|lzma|libz)"),
    ("storage", r"(leveldb|rocksdb|pebble|badger|bolt|lmdb|sled|sqlite|postgres|mysql|redis|database|\bdb\b|-db$|kvstore|mmap|memmap|flock|fs-|-fs$|fs_extra|tempfile|filetime|walkdir|dirs)"),
    ("observability", r"((^|[-_./:])(log|logs|logger|logging|logr|logfmt|logtags)([-_./:]|$)|slf4j|log4j|logback|tracing|trace|metrics|prometheus|opentelemetry|otel|influx|sentry|pprof|pyroscope|statsd|histogram)"),
    ("rpc_api", r"(jsonrpc|json-rpc|graphql|grpc|tonic|websocket|vertx-web|axum|warp|actix|rocket|hyper-|tower|http-server|server|router|openapi|swagger|cors)"),
    ("networking", r"((^|[-_./:])(net|nat|h2|mio)([-_./:]|$)|netty|socket|quic|quinn|udp|tcp|dns|upnp|stun|libp2p|p2p|discovery|http|okhttp|reqwest|hyper|url|idna|ipnet|tungstenite|network|nat-pmp|xdp|anet)"),
    ("serialization", r"(serde|json|protobuf|proto|prost|rlp|ssz|yaml|toml|bincode|borsh|cbor|msgpack|base64|base58|bs58|hex|bech32|codec|encoding|avro|jackson|gson|xml)"),
    ("concurrency", r"(tokio|async|futures|rayon|crossbeam|parking_lot|thread|threadpool|channel|sync|mutex|semaphore|executor|lock_api|spin|atomic)"),
    ("cli_config", r"((^|[-_./:])cli([-_./:]|$)|clap|cobra|urfave|picocli|console|terminal|(^|[-_./:])term([-_./:]|$)|color|colour|ansi|anstream|indicatif|dialoguer|config|toml-edit|liner|tablewriter|isatty|colorable|jansi|consoleui|md2man|(^|[-_./:])(flag|args)([-_./:]|$))"),
    ("platform", r"((^|[-_./:])sys([-_./:]|$)|libc|(^|[-_./:])nix([-_./:]|$)|winapi|windows|win32|(^|[-_./:])ole([-_./:]|$)|wmi|winio|syscall|ffi|jni|jna|jnr|jffi|alloc|jemalloc|mimalloc|libloading|(^|[-_./:])hid([-_./:]|$)|pcsc|gopsutil|procfs|errno|signal|affinity|num_cpus|numcpus|cpuid|sysconf)"),
    ("math_data", r"(uint|bigint|bignum|num-|numeric|decimal|math|matrix|bitset|bitvec|bloom|lru|cache|caffeine|fastcache|hashmap|hashbrown|indexmap|btree|set$|-set|smallvec|arrayvec|tinyvec|collections|xxhash|siphash|murmur|hash$|-hash|trie|heap|queue|ring-buffer)"),
    ("utility", r"(error|errors|anyhow|thiserror|uuid|regex|time|chrono|date|bytes|itertools|strum|string|str|text|unicode|utf8|once_cell|lazy|rand|random|either|scopeguard|memchr|bitflags|static|semver|version|humantime|guava|commons|util|utils|helpers|lang)"),
)
_COMPILED = tuple((role, re.compile(pattern)) for role, pattern in KEYWORD_RULES)
_MAJOR = re.compile(r"/v\d+$")


@dataclass(frozen=True)
class Label:
    role: str
    method: str          # manual | seed | keyword | unclassified
    confidence: float
    rule: str | None = None

    def as_dict(self) -> dict:
        return {"role": self.role, "method": self.method, "confidence": self.confidence, "rule": self.rule}


def normalise(name: str) -> str:
    """Go: drop a /vN suffix; lower-case; keep Maven's group:artifact."""
    return _MAJOR.sub("", name.strip()).lower()


def _match_text(name: str) -> str:
    """The part of a name that says what the library is.

    Go module paths carry the host and owner first ("github.com/owner/repo/sub"):
    the owner says nothing about function ("github.com/consensys/...") and the
    host would match "net", so only the path after the owner is used. Maven
    names keep both group and artifact.
    """
    n = normalise(name)
    if ":" in n:
        group, _, artifact = n.partition(":")
        for tld in ("com.", "org.", "net.", "io.", "tech.", "info."):
            if group.startswith(tld):
                group = group[len(tld):]
                break
        return f"{group}:{artifact}"
    parts = n.split("/")
    if len(parts) >= 3 and "." in parts[0]:
        if parts[0] == "golang.org" and len(parts) >= 3:
            return "/".join(parts[2:])
        if parts[0] in ("gopkg.in",):
            return "/".join(parts[1:])
        return "/".join(parts[2:])
    return n


_SEED = {normalise(k): v for k, v in SEED.items()}


def classify(name: str, manual: dict[str, str] | None = None, ecosystem: str | None = None) -> Label:
    """Label one package name (as DepChain stores it)."""
    key = normalise(name)
    if manual and key in manual:
        return Label(manual[key], "manual", 1.0)
    if ecosystem and ecosystem.lower() in ECOSYSTEM_ROLES:
        return Label(ECOSYSTEM_ROLES[ecosystem.lower()], "ecosystem", 1.0)
    if key in _SEED:
        return Label(_SEED[key], "seed", 1.0)
    # A Go sub-module inherits its parent's seed label (golang.org/x/crypto/...).
    for prefix in sorted((k for k in _SEED if "/" in k), key=len, reverse=True):
        if key.startswith(prefix + "/"):
            return Label(_SEED[prefix], "seed", 1.0, rule=f"under {prefix}")
    text = _match_text(name)
    for role, pattern in _COMPILED:
        if pattern.search(text):
            return Label(role, "keyword", 0.6, rule=pattern.pattern[:60])
    return Label(UNCLASSIFIED, "unclassified", 0.0)
