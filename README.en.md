# SSH CertFence

**Offline cryptographic audit and regression gate for OpenSSH Ed25519 user certificates.** [Portuguese README](README.md) · [Architecture](docs/ARCHITECTURE.md) · [Schema](docs/SCHEMA.md) · [Rules](docs/RULES.md) · [Threat model](docs/THREAT_MODEL.md) · [Runbook](docs/OPERATIONS.md) · [Validation](docs/VALIDATION.md)

[![CI](https://github.com/felipewatter/ssh-cert-fence/actions/workflows/ci.yml/badge.svg)](https://github.com/felipewatter/ssh-cert-fence/actions/workflows/ci.yml) [![MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

Experimental, not independently audited. This is not an SSH server, CA, KRL reader, or proof of authorization. No private keys, live server access, or certificate-provided command execution. The input policy and inventory mapping must be trusted independently.

![Architecture](docs/images/architecture.svg)

## Why

A certificate may have a valid signature but include unauthorized principals, wider source CIDRs, forwarding extensions, or excessive lifetime. Verify the real Ed25519 signature using pyca/cryptography, bind the signing CA fingerprint to an independent contract, then check the claims and current declared revocations. Compare historical evidence containing signed certificates to detect scope expansion even within a broader contract.

![Decision flow](docs/images/decision-flow.svg)

## Quick start

Python 3.11+ with `cryptography>=51.0.0,<52`; installation may need network access, analysis does not.

```bash
python -m pip install .
ssh-cert-fence audit --policy examples/policy.json --candidate examples/baseline.json --at 1800000000
ssh-cert-fence compare --policy examples/policy.json --baseline examples/baseline.json --candidate examples/healthy.json --at 1800000000
ssh-cert-fence compare --policy examples/policy.json --baseline examples/baseline.json --candidate examples/candidate.json --at 1800000000
```

Expected counts: 0, 0 and 11. Exit 0 pass, 1 blocking findings, 2 invalid input. Text/JSON/SARIF reports redact signed data and arbitrary command strings; logical inventory IDs remain visible.

![Regression example](docs/images/regression-example.svg)

## Controls

Twelve rules cover exact inventory, actual signature verification, independent CA trust, validity and duration, nonempty exact principal subset, source-address CIDR union containment, critical options/forced command, extension allowlist, scoped serial and subject-key revocation, serial uniqueness, baseline regression and revocation freshness. Only Ed25519 user certificates with Ed25519 CAs are supported. No host certificates, RSA/ECDSA/FIDO, unknown options, actual source-IP checks, sshd configuration, KRL, key-ID revocation or proof of possession. Baseline is historical evidence, not a current approval. See the detailed rule and schema documents.

## Validation and release

70 local tests passed using preinstalled cryptography 46.0.4 on synthetic fixtures (99% rounded combined coverage); required dependency 51.x could not be installed locally. One additional `ssh-keygen` interoperability test is required on Ubuntu CI and skipped locally if missing. CI installs 51.x, tests Python 3.11–3.13 on Ubuntu, Windows and macOS, checks isolated installation, verifies source equivalence and checksums, and gates release on the exact approved main revision. See [validation](docs/VALIDATION.md). Do not use the legacy local dependency for real evidence.

## Security and contributions

[Threat model](docs/THREAT_MODEL.md), [security policy](SECURITY.md), [contributing](CONTRIBUTING.md), [changelog](CHANGELOG.md), [MIT license](LICENSE). Never post production keys, certificates, revocation data or policies in public issues. Use synthetic examples only.
