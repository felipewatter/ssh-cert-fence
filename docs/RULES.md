# Rule catalog

All findings block the gate (exit 1); malformed top-level input yields exit 2. Multiple findings for one certificate are distinct diagnostic conditions, not independent vulnerabilities.

| Rule | Block condition | Remediation |
|---|---|---|
| SCF001 | Required ID absent or unexpected ID | Reconcile approved inventory; investigate missing/extra evidence |
| SCF002 | Malformed/unsupported certificate, invalid signature or unsupported historical claims | Replace evidence with a supported, correctly signed public certificate |
| SCF003 | CA fingerprint not listed for contract | Verify CA independently; never trust a CA just because embedded in certificate |
| SCF004 | Not valid now, lifetime over cap, remaining lifetime too short | Reissue within approved time limits |
| SCF005 | No principals or any outside explicit allowlist | Issue exact intended principal set |
| SCF006 | Missing source-address or CIDR union outside approved networks | Constrain certificate to approved CIDRs |
| SCF007 | Unknown critical option or forced command differs from exact policy | Reissue with supported options and approved forced command |
| SCF008 | Unknown/forbidden extension or nonempty extension data | Remove permissions or seek independent approval |
| SCF009 | CA-scoped serial or subject key fingerprint revoked | Replace/revoke through authorized CA and sshd process |
| SCF010 | Serial zero, duplicate CA/serial in inventory or reuse for different cert/ID across snapshots | Issue unique nonzero serials and reconcile inventory |
| SCF011 | New principal, wider source CIDR union, new extension, changed forced command/CA or longer lifetime | Review change explicitly; approve a new baseline only outside the gate |
| SCF012 | Revocation snapshot is stale or in the future | Refresh verified evidence and clock |

Supported extensions: `permit-X11-forwarding`, `permit-agent-forwarding`, `permit-port-forwarding`, `permit-pty`, `permit-user-rc`. A permitted extension is permission to request a feature, not proof that sshd enables it. Unknown critical options are rejected (conservative), and unknown extensions are also rejected by this policy, even though OpenSSH may ignore unknown extensions. All CIDRs must be explicit; coverage uses exact mathematical union per address family. No implied DNS resolution, IPv4-mapped translation or sshd network parsing equivalence is claimed.
