# jade-cli

Scan a folder on your own machine with Jade's rule engine, write a CycloneDX 1.6 cryptographic bill of materials (CBOM),
and, if you choose, upload only that CBOM to Jade for a readiness result. Source code never leaves your machine.

Readiness assessment and guidance only.

## Install

Single file, Python 3.9 or later, no dependencies:

    python3 jade-cli.pyz --version

Or as a wheel:

    pip install jade_cli-0.5.0-py3-none-any.whl
    pip install "cryptography>=41"     # optional: key types, sizes and expiry dates for certificates

Without `cryptography`, certificate files are listed by name and private keys are flagged by name only.

## Scan a folder

    python3 jade-cli.pyz scan ./my-service
    python3 jade-cli.pyz scan ./my-service -o my-service.cbom.cdx.json --name "My service"
    python3 jade-cli.pyz scan ./my-service --no-paths      # leave file paths and line numbers out of the CBOM

The CBOM lists cryptographic algorithms (with key sizes, usage, severity and whether they are quantum-vulnerable),
protocols, certificates, private key material (by location only; keys are never read) and cryptographic libraries
with their post-quantum readiness.

## Upload only the CBOM

    JADE_PIN=xxxxxx python3 jade-cli.pyz scan ./my-service --upload
    python3 jade-cli.pyz scan ./my-service --upload --server https://jade-fr.vercel.app --json

The upload goes to `POST /api/hosted/cbom-import`. It contains the CBOM only: algorithm names, key sizes, library names
and versions, certificate subjects and dates, and (unless `--no-paths`) file paths and line numbers. No file contents.
Jade answers with the free view of the readiness result (grade, score, verdict, scope and the top three findings).
