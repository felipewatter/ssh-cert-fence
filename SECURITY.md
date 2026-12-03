# Security policy

## Supported versions

The latest 1.0.x release receives best-effort fixes. Experimental software, no independent security audit or SLA.

## Responsible disclosure

Use GitHub private vulnerability reporting (Security → Report a vulnerability) if enabled, or contact the repository owner privately via their GitHub profile. Do not post live certificates, keys, principal inventories, command policies, or infrastructure metadata in public issues. Share a synthetic reproducer and affected version. Never provide private keys or production credentials.

## Scope and safe usage

Read [threat model](docs/THREAT_MODEL.md). This is an offline policy gate, not an SSH authentication server. Install supported cryptography versions, protect policy and revocation inputs independently, validate time, and verify findings against actual sshd/KRL configurations. Do not use demo certificates for access. Never execute certificate-provided commands. Reports redact raw certificates and signed data, but contract identifiers remain visible.
