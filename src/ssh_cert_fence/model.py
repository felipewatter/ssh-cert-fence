"""Strict bounded input contracts. No secret material is needed."""
from __future__ import annotations
import base64
import binascii
import ipaddress
import json
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path

MAX_FILE = 4 * 1024 * 1024
MAX_ITEMS = 256
MAX_CERT = 16384
MAX_TIME = 253402300799
ID = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.@-]{0,79}\Z')
FP = re.compile(r'SHA256:[A-Za-z0-9+/]{43}\Z')
EXTENSIONS = frozenset({'permit-X11-forwarding', 'permit-agent-forwarding', 'permit-port-forwarding', 'permit-pty', 'permit-user-rc'})

class InputError(ValueError):
    """Untrusted, malformed or unsupported input (without raw data)."""

def require(condition, message):
    if not condition:
        raise InputError(message)

def integer(v, lo, hi):
    require(type(v) is int and lo <= v <= hi, 'integer outside allowed range')
    return v

def identifier(v):
    require(isinstance(v, str) and ID.fullmatch(v) is not None, 'invalid identifier')
    return v

def fingerprint(v):
    require(isinstance(v, str) and FP.fullmatch(v) is not None, 'invalid fingerprint')
    try:
        raw = base64.b64decode(v[7:] + '=', validate=True)
    except binascii.Error:
        raise InputError('invalid fingerprint') from None
    require(len(raw) == 32 and base64.b64encode(raw).decode().rstrip('=') == v[7:], 'noncanonical fingerprint')
    return v

def fields(v, names):
    require(type(v) is dict and set(v) == set(names.split()), 'missing or unknown object fields')
    return v

def unique(v, parse, limit=MAX_ITEMS):
    require(type(v) is list and len(v) <= limit, 'invalid or oversized list')
    result = [parse(x) for x in v]
    require(len(set(result)) == len(result), 'duplicate list member')
    return tuple(result)

def network(v):
    require(isinstance(v, str) and '/' in v and len(v) <= 64 and '%' not in v, 'invalid CIDR')
    try:
        return ipaddress.ip_network(v, strict=True)
    except ValueError:
        raise InputError('invalid CIDR') from None

def collapse(values):
    values = tuple(values)
    return tuple(n for version in (4, 6) for n in ipaddress.collapse_addresses(x for x in values if x.version == version))

def subset(actual, allowed):
    return all(any(a.version == b.version and a.subnet_of(b) for b in allowed) for a in actual)

def command(v):
    require(isinstance(v, str) and 1 <= len(v) <= 512 and all(32 <= ord(c) <= 126 for c in v), 'invalid forced command')
    return v

def extension(v):
    require(isinstance(v, str) and v in EXTENSIONS, 'unsupported extension')
    return v

def pairs(pairs_):
    result = {}
    for key, value in pairs_:
        require(key not in result, 'duplicate JSON key')
        result[key] = value
    return result

def bad_number(_):
    raise InputError('noninteger JSON number')

def load(path: str | Path):
    try:
        # No special files, nonblocking where available; recheck opened descriptor.
        p = Path(path)
        require(stat.S_ISREG(p.stat().st_mode), 'input must be a regular file')
        fd = os.open(p, os.O_RDONLY | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_BINARY', 0))
        with os.fdopen(fd, 'rb') as f:
            require(stat.S_ISREG(os.fstat(f.fileno()).st_mode), 'input must be a regular file')
            data = f.read(MAX_FILE + 1)
        require(len(data) <= MAX_FILE, 'input exceeds size limit')
        return json.loads(data.decode('utf-8'), object_pairs_hook=pairs, parse_float=bad_number, parse_constant=bad_number)
    except (OSError, UnicodeError, RecursionError, ValueError) as exc:
        if isinstance(exc, InputError):
            raise
        raise InputError('cannot read strict JSON input') from None

@dataclass(frozen=True)
class Contract:
    cas: tuple
    principals: tuple
    networks: tuple
    extensions: tuple
    force_command: str | None
    max_lifetime: int
    min_remaining: int

@dataclass(frozen=True)
class Policy:
    contracts: dict[str, Contract]
    revoked_serials: frozenset
    revoked_keys: frozenset
    revocations_as_of: int
    max_revocation_age: int

def parse_policy(value):
    p = fields(value, 'schema_version contracts revoked_serials revoked_keys revocations_as_of max_revocation_age')
    integer(p['schema_version'], 1, 1)
    require(type(p['contracts']) is dict and 1 <= len(p['contracts']) <= MAX_ITEMS, 'invalid contract inventory')
    contracts = {}
    for name, c in p['contracts'].items():
        identifier(name)
        fields(c, 'cas principals networks extensions force_command max_lifetime min_remaining')
        cas = unique(c['cas'], fingerprint, 16)
        principals = unique(c['principals'], identifier, 64)
        networks = collapse(unique(c['networks'], network, 64))
        require(cas and principals and networks, 'contract must name CAs, principals and networks')
        lifetime = integer(c['max_lifetime'], 1, 366*86400)
        contracts[name] = Contract(cas, principals, networks, unique(c['extensions'], extension, 5), None if c['force_command'] is None else command(c['force_command']), lifetime, integer(c['min_remaining'], 0, lifetime))
    def revoked(v):
        fields(v, 'ca serial')
        return fingerprint(v['ca']), integer(v['serial'], 1, 2**64-1)
    return Policy(contracts, frozenset(unique(p['revoked_serials'], revoked, 8192)), frozenset(unique(p['revoked_keys'], fingerprint, 8192)), integer(p['revocations_as_of'], 0, MAX_TIME), integer(p['max_revocation_age'], 1, 7*86400))

def parse_inventory(value):
    p = fields(value, 'schema_version certificates')
    integer(p['schema_version'], 1, 1)
    require(type(p['certificates']) is dict and len(p['certificates']) <= MAX_ITEMS, 'invalid certificate inventory')
    for name, cert in p['certificates'].items():
        identifier(name)
        require(isinstance(cert, str) and 1 <= len(cert) <= MAX_CERT and cert.isascii() and all(32 <= ord(c) <= 126 for c in cert), 'invalid certificate line')
    return p['certificates']
