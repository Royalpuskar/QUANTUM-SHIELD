# QUANTUM-SHIELD

A local post-quantum migration check that inspects algorithm names advertised by your installed OpenSSL build.

## Run

Requires Python 3.10+. OpenSSL is optional but needed for capability discovery.

```sh
python3 quantum_shield.py
python3 quantum_shield.py --json > pq-readiness.json
```

The tool queries OpenSSL for key-encapsulation and signature algorithms, looks for recognized post-quantum families, and creates a small readiness summary. It makes no network requests and does not generate keys or alter configuration.

## Migration workflow

Use the report as one input to a broader inventory: protocols, certificates, dependencies, client/server compatibility, vendor support, and rollback planning all matter. A listed algorithm name does not establish that a deployment is secure, interoperable, or ready to migrate.
