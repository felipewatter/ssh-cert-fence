# SSH CertFence v1.0.0

Initial experimental defensive release. Supports Ed25519 user certificates and Ed25519 signing CAs only. Validates signatures, explicit CA trust, principals, validity, source-address CIDRs, critical options, permitted extensions, declared revocations and regression against signed baseline evidence. No private keys or SSH access required. See README and threat model for limitations. Release assets are built only after matrix tests pass; SHA256SUMS records the two distribution digests. No production authentication or independent audit claim.
