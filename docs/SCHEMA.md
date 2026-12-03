# Input schema v1

All three inputs use UTF-8 JSON. Unknown/missing fields, duplicate keys, floating point, nonfinite values, wrong types and oversized values are rejected. Files are limited to 4 MiB. The policy contains all required contract IDs; inventory IDs must match exactly for a pass. IDs/principals use `[A-Za-z0-9][A-Za-z0-9_.@-]{0,79}`. Principal comparisons are exact, case-sensitive, and not glob matching.

## Policy

| Field | Type / constraint |
|---|---|
| `schema_version` | integer 1 |
| `contracts` | object with 1–256 ID keys, each value a contract |
| `revoked_serials` | array of up to 8192 unique `{ca,serial}` pairs; CA OpenSSH SHA256 fingerprint, nonzero uint64 serial |
| `revoked_keys` | array of up to 8192 unique OpenSSH SHA256 fingerprints of subject public keys |
| `revocations_as_of` | Unix UTC integer seconds, 0–253402300799 |
| `max_revocation_age` | integer 1–604800 seconds; equality accepted |

Each contract requires every field below:

| Field | Meaning |
|---|---|
| `cas` | nonempty unique list, ≤16 canonical `SHA256:` OpenSSH fingerprints, no padding |
| `principals` | nonempty unique list, ≤64 permitted principal strings; signed list must be nonempty subset |
| `networks` | nonempty unique list, ≤64 canonical-network CIDRs; union across each family |
| `extensions` | unique subset of the five supported `permit-*` options (see rules) |
| `force_command` | `null` means no forced command allowed; otherwise exact printable ASCII 1–512 chars |
| `max_lifetime` | 1–31622400 seconds |
| `min_remaining` | integer 0–max_lifetime seconds |

## Inventory

```json
{"schema_version": 1, "certificates": {"ops": "ssh-ed25519-cert-v01@openssh.com BASE64_CERTIFICATE"}}
```

Each certificate value is a single printable ASCII public OpenSSH certificate line (≤16384 chars); optional comment ignored. No private key, file path, or raw secret. The base64 must be canonical. The library parses the wire format, rejects malformed data/trailing bytes and verifies the actual signature. Certificate type must be user, both subject and signing CA Ed25519; serial 0 is denied. Only `source-address` and `force-command` critical options are understood. Explicit CIDRs with network-aligned addresses are required, not hostnames or patterns. `valid_after <= at < valid_before` is the time convention. Infinity is not supported. `--at` fixes the evaluation clock; otherwise current UTC epoch seconds are used.

## Comparison

Baseline is historical signed evidence, not a current authorization proof. Its contract IDs, cryptographic validity, CA membership, unique nonzero serials, nonempty principals and networks, and supported options must pass structural checks. Current time/revocation restrictions apply to the candidate only. All candidate findings block even when already present historically. Scope/ID binding comes from the independent policy and inventory mapping, not the certificate key ID. Reports contain rule, inventory ID, context, generic message, never raw certificate or command.
