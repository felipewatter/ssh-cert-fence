# Operations runbook

1. Define separate contracts for each logical consumer/environment. Use pseudonymous IDs and approved CA fingerprints from an independently trusted source (`ssh-keygen -lf ca.pub` may show the fingerprint). Do not copy embedded signing CA fingerprints blindly.
2. Export only public certificate lines; collect actual authoritative revocation data separately. Convert authorized serial/key revocations to schema v1; do not claim this is a KRL parser. Record authoritative timestamp and review completeness.
3. Store policy and approved baseline in a protected repository/branch separate from candidate generation. Sign or authenticate evidence externally. Keep credentials, private keys, production inventory and command text out of public logs.
4. Run `ssh-cert-fence audit --policy policy.json --candidate inventory.json`; use `compare` for changes. `--at` only for reviewed historical reproduction, not to bypass expiration. Treat exit 2 as blocking.
5. On block, inspect rule and identity, verify source evidence, correct issuance or formally approve changes outside the tool. Do not blindly regenerate the baseline. Apply changes only through authorized operations, and confirm real sshd behavior with actual server/KRL configuration and controlled tests.
6. Update independent revocation snapshot frequently; stale and future-dated snapshots block. Protect trusted time. Keep dependencies patched and monitor advisories.
7. For CI, pin policy revision independently, fail on nonzero exit; SARIF output may contain inventory IDs, so use only sanitized evidence in public CI. Release workflow gates package build and publication on all tests.

The examples use documentation-only CIDRs, ephemeral signing keys discarded after generating the public certificates and fixed evaluation epoch `1800000000`. They are not credentials for any real infrastructure.
