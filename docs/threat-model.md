# Threat Model

## What DepChain protects against (assets)

- Blockchain node runtimes under analysis (Geth, Besu, Solana Agave) and their
  transitive dependencies.
- The DepChain host: the backend, its database, and the Docker daemon.

## Threats to the analysed software

- Known vulnerabilities (CVEs, GHSA, GO advisories) in dependencies.
- Supply-chain attacks (compromised upstream packages, typosquatting).
- Shared dependencies hitting several clients at once (example: Log4j in Besu and Teku, 2021).

## Threats to DepChain itself

| Threat | Mitigation |
|---|---|
| Malicious repository code executed during fetch or scan | Runs only in a separate sandbox container: non-root, `cap_drop: ALL`, read-only root filesystem, `no-new-privileges`, memory and pids limits |
| Source code reaching the backend container | Backend only asks the Docker daemon to start the scanner; untrusted code is never run in the backend |
| Poisoned vulnerability data | Data comes from OSV, EPSS and CISA KEV; scores keep provenance (formula version and config hash) |
| Secrets leakage | `.env` is git-ignored; `.env.example` has placeholders only |

## Residual risk

The backend mounts the Docker socket so it can start scanner containers. A
compromise of the backend therefore has broad host reach. This is accepted for a
research prototype and should be hardened before any production use.
