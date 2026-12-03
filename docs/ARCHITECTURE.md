# Architecture

![Architecture](images/architecture.svg)

1. `model.py`: bounds input, rejects ambiguous JSON, validates independent policy and inventory, normalizes CIDR unions separately for IPv4 and IPv6.
2. `engine.py`: decodes canonical base64 and uses `load_ssh_public_identity` and `verify_cert_signature` from pyca/cryptography. Embedded CA is compared to contract fingerprint after signature check. No custom cryptographic primitives. No evaluation of untrusted CA claims against authorization rules.
3. Candidate evaluation checks inventory completeness, time, least privilege, revocation freshness and scoped serial uniqueness. Historical evidence is checked structurally before regression evaluation. Results sorted by rule, identity and context.
4. `cli.py`: prints redacted reports; JSON and SARIF structured outputs support CI; no filesystem writes from runtime other than caller redirection. Exit 0=pass, 1=policy finding, 2=invalid input.

![Decision flow](images/decision-flow.svg)

At most 256 certificates per inventory, 16 KiB line per cert, 64 principals and CIDRs, 16 options/extensions in cert, and 4 MiB JSON per file. CIDR collapsing materializes input before processing both IP families; tests verify mixed-family evidence and mathematical containment. Computational cost is bounded by inventory sizes and O(C × A × B) CIDR containment, where C≤256, A/B≤64. Signature verification is delegated to the crypto library. The report stores generic rule metadata; IDs should be pseudonymous. Policy, baseline and revocation snapshot must be authenticated externally.
