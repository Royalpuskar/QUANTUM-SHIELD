# QUANTUM-SHIELD

**Identity:** local post-quantum capability evidence for a specific OpenSSL build. The tool checks provider-advertised algorithm identifiers and shows the exact identifiers behind each family signal. It does not infer that an application, protocol, or deployment uses those algorithms.

## Run

Requires Python 3.10+. OpenSSL is optional but needed for capability discovery.

```sh
python3 quantum_shield.py
python3 quantum_shield.py --json > pq-readiness.json
```

The tool queries OpenSSL for key-encapsulation and signature algorithms, looks for recognized post-quantum families, and emits a small readiness summary. It makes no network requests and does not generate keys or alter configuration. OpenSSL is optional: when it is missing, the report states that no local capability discovery occurred.

## Detection method

Only successful `openssl list -kem-algorithms` and `openssl list -signature-algorithms` results are analyzed. Identifier-like tokens are normalized by uppercasing and treating underscores as hyphens. The matcher recognizes exact family identifiers and family prefixes followed by a hyphen or number, such as `ML-KEM-768` and `KYBER1024`. Generic prose containing the word `KEM` is not a signal. Each result includes `identifierEvidence` so a reviewer can inspect what triggered a match; the first 80 output lines are retained as supporting context.

This is a bounded text heuristic over output from the local OpenSSL command. Provider aliases and future naming conventions may not be recognized, and successful command execution does not prove that an application can use an algorithm. It performs no key generation, cryptographic operation, protocol negotiation, source scanning, certificate inventory, or remote testing.

## Migration workflow

Use the report as one input to a broader inventory: protocols, certificates, dependencies, client/server compatibility, vendor support, and rollback planning all matter. A listed algorithm name does not establish that a deployment is secure, interoperable, or ready to migrate.

## Reproducibility

Run `python3 -m unittest -v`. Synthetic command outputs cover recognized variants, generic-prose and substring false positives, failed-query handling, missing OpenSSL, machine-readable output, and deterministic timestamps. GitHub Actions runs the same standard-library tests on Python 3.10 and 3.12. These are functional parser checks, not a cryptographic benchmark or migration certification.

© 2026 Puskar (Royalpuskar). No license grant is implied unless a `LICENSE` file is present.

