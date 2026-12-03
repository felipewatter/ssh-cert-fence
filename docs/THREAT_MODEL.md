# Threat model

## Assets and boundaries

Assets: approved CA fingerprints, contract definitions, inventory identity mapping, baseline certificates, explicit revocation evidence, time and CI integrity. Certificate lines are untrusted; do not infer trust from an embedded CA. The policy must be obtained through a distinct protected workflow with reviewed access. The tool verifies integrity of signed claims, not the source or completeness of the inventory or policy.

## Threats and mitigations

| Threat | Control |
|---|---|
| Forged or tampered certificate | Verify real Ed25519 signature on original signed bytes |
| Self-signed or rogue issuer | Independent exact CA fingerprint allowlist |
| Excessive privilege or wildcard/empty principals | Explicit nonempty exact principal subset |
| Origin broadening | Mathematical IPv4/IPv6 CIDR union containment |
| Extension expansion | Default-deny allowlist; unknown options rejected |
| Replay of revoked credential | Explicit CA/serial and subject-key revocation checks, freshness; no live proof |
| Ambiguous input and oversized payload | Bounded regular files, strict JSON, canonical base64, claim limits |
| Leaking evidence into CI logs | Generic messages; no signed text or raw cert output; IDs remain visible |
| Supply chain risk | Supported cryptography range, dependency updates, pinned Actions, gated distribution checks |

## Limitations

No proof of possession of private key, actual authorization, KRL parsing, CA revocation, key-ID revocation, SSH protocol handshake, MFA/PAM, `Match` rules, actual source IP, `AuthorizedPrincipals*`, `TrustedUserCAKeys` or server configuration. Removing a CA from independent policy blocks its certificates; CA policy itself is not automatically fetched. No host certificates, RSA/ECDSA CAs/subjects, FIDO certificates, certificate chains, or unknown extension support. No assurance against compromised host, clock, dependency or policy, incomplete revocation evidence, or modified baseline. Certificate and policy metadata may be confidential; do not submit real values to public CI. No independent audit. Never use the tool as a login verifier or an SSH implementation.
