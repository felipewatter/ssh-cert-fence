"""Verify actual signed OpenSSH user certificates, then apply independent contracts."""
from __future__ import annotations
import base64
import binascii
import hashlib
from dataclasses import dataclass
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, SSHCertificate, SSHCertificateType, load_ssh_public_identity
from .model import InputError, MAX_TIME, collapse, command, identifier, integer, network, require, subset, EXTENSIONS

KEY_TYPE = b'ssh-ed25519-cert-v01@openssh.com'
RULES = {
 'SCF001': 'Missing or unexpected inventory identity',
 'SCF002': 'Malformed, unsupported or invalidly signed certificate',
 'SCF003': 'Signing CA is not approved',
 'SCF004': 'Certificate is outside validity or lifetime policy',
 'SCF005': 'Principals exceed contract or are empty',
 'SCF006': 'Source-address restriction absent or outside contract',
 'SCF007': 'Critical options or forced command violate contract',
 'SCF008': 'Extensions exceed contract',
 'SCF009': 'Revoked certificate serial or subject key',
 'SCF010': 'Zero serial or duplicate CA/serial identity',
 'SCF011': 'Security-relevant permission drift or CA change',
 'SCF012': 'Revocation evidence stale or future-dated',
}

def fingerprint(key):
    blob = base64.b64decode(key.public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH).split()[1], validate=True)
    return 'SHA256:' + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip('=')

@dataclass(frozen=True)
class Claims:
    ca: str
    subject: str
    serial: int
    digest: str
    principals: tuple
    networks: tuple
    extensions: frozenset
    force_command: str | None
    start: int
    end: int
    unknown_options: bool
    bad_extensions: bool

def decode(line):
    try:
        parts = line.encode('ascii').split(b' ', 2)
        require(len(parts) >= 2 and parts[0] == KEY_TYPE and parts[1], 'unsupported certificate encoding')
        blob = base64.b64decode(parts[1], validate=True)
        require(base64.b64encode(blob) == parts[1], 'noncanonical certificate encoding')
        cert = load_ssh_public_identity(b' '.join(parts[:2]))
        require(isinstance(cert, SSHCertificate) and cert.type == SSHCertificateType.USER, 'not a user certificate')
        ca = cert.signature_key()
        subject = cert.public_key()
        require(isinstance(ca, Ed25519PublicKey) and isinstance(subject, Ed25519PublicKey), 'only Ed25519 supported')
        cert.verify_cert_signature()
        require(0 <= cert.valid_after < cert.valid_before <= MAX_TIME, 'invalid validity bounds')
        require(len(cert.valid_principals) <= 64 and len(cert.extensions) <= 16 and len(cert.critical_options) <= 16, 'too many certificate claims')
        principals = tuple(identifier(p.decode('ascii')) for p in cert.valid_principals)
        require(len(set(principals)) == len(principals), 'duplicate principals')
        source = cert.critical_options.get(b'source-address')
        networks = ()
        if source is not None:
            parts = source.decode('ascii').split(',')
            require(1 <= len(parts) <= 64, 'too many source networks')
            networks = collapse(network(x) for x in parts)
        forced = cert.critical_options.get(b'force-command')
        forced = None if forced is None else command(forced.decode('ascii'))
        names = frozenset(x.decode('ascii') for x in cert.extensions)
        return Claims(fingerprint(ca), fingerprint(subject), cert.serial, hashlib.sha256(blob).hexdigest(), principals, networks, names, forced, cert.valid_after, cert.valid_before, bool(set(cert.critical_options) - {b'source-address', b'force-command'}), bool(names - EXTENSIONS or any(cert.extensions.values())))
    except (InvalidSignature, UnsupportedAlgorithm, UnicodeError, ValueError, TypeError, binascii.Error):
        raise InputError('malformed, unsupported or invalidly signed certificate') from None

def analyze(policy, inventory, at, baseline=None):
    integer(at, 0, MAX_TIME)
    findings = set()
    def add(rule, identity, context='candidate'):
        findings.add((rule, identity, context))
    if not 0 <= at-policy.revocations_as_of <= policy.max_revocation_age:
        add('SCF012', 'policy')
    def collect(items, context):
        claims = {}
        serials = {}
        for identity in sorted(set(policy.contracts) ^ set(items)):
            add('SCF001', identity, context)
        for identity in sorted(set(policy.contracts) & set(items)):
            try:
                c = decode(items[identity])
            except InputError:
                add('SCF002', identity, context)
                continue
            contract = policy.contracts[identity]
            if c.ca not in contract.cas:
                add('SCF003', identity, context)
                continue  # Never compare or interpret claims from unapproved CAs.
            claims[identity] = c
            pair = (c.ca, c.serial)
            if c.serial == 0:
                add('SCF010', identity, context)
            if pair in serials:
                add('SCF010', identity, context)
                add('SCF010', serials[pair], context)
            serials[pair] = identity
            # Baseline is historical evidence; no current-time or revocation policy check.
            if context == 'baseline':
                if c.unknown_options or c.bad_extensions or not c.principals or not c.networks:
                    add('SCF002', identity, context)
                continue
            if not c.start <= at < c.end or c.end-c.start > contract.max_lifetime or c.end-at < contract.min_remaining:
                add('SCF004', identity)
            if not c.principals or not set(c.principals) <= set(contract.principals):
                add('SCF005', identity)
            if not c.networks or not subset(c.networks, contract.networks):
                add('SCF006', identity)
            if c.unknown_options or c.force_command != contract.force_command:
                add('SCF007', identity)
            if c.bad_extensions or not c.extensions <= set(contract.extensions):
                add('SCF008', identity)
            if pair in policy.revoked_serials or c.subject in policy.revoked_keys:
                add('SCF009', identity)
        return claims
    current = collect(inventory, 'candidate')
    if baseline is not None:
        old = collect(baseline, 'baseline')
        old_serials = {(v.ca, v.serial): (k, v.digest) for k, v in old.items()}
        for identity, c in current.items():
            pair = (c.ca, c.serial)
            if pair in old_serials and old_serials[pair] != (identity, c.digest):
                add('SCF010', identity)
            if identity not in old:
                continue
            b = old[identity]
            if (c.ca != b.ca or not set(c.principals) <= set(b.principals) or not subset(c.networks, b.networks) or not c.extensions <= b.extensions or c.force_command != b.force_command or c.end-c.start > b.end-b.start):
                add('SCF011', identity)
    return [{'rule': r, 'identity': i, 'context': c, 'message': RULES[r]} for r,i,c in sorted(findings)]
