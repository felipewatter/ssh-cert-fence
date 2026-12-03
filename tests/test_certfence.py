import base64
import copy
import io
import json
import os
import random
import struct
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import ed25519, ec
from cryptography.hazmat.primitives.serialization import SSHCertificateBuilder, SSHCertificateType
from ssh_cert_fence.engine import analyze, decode, fingerprint, RULES
from ssh_cert_fence.model import parse_policy, parse_inventory, InputError, load, collapse, network, subset, MAX_FILE, MAX_TIME
from ssh_cert_fence.cli import main, render

AT=1800000000
CA=ed25519.Ed25519PrivateKey.generate()
OTHER=ed25519.Ed25519PrivateKey.generate()
SUBJECT=ed25519.Ed25519PrivateKey.generate()
CAFP=fingerprint(CA.public_key())

def issue(*, ca=CA, subject=SUBJECT, serial=1, principals=(b'ops',), start=AT-100, end=AT+1000, source=b'192.0.2.0/25', command=None, options=(), extensions=(), kind=SSHCertificateType.USER):
    b=SSHCertificateBuilder().public_key(subject.public_key()).serial(serial).type(kind).key_id(b'never-print-key-id').valid_after(start).valid_before(end)
    b=b.valid_principals(list(principals)) if principals else b.valid_for_all_principals()
    if source is not None:b=b.add_critical_option(b'source-address',source)
    if command is not None:b=b.add_critical_option(b'force-command',command)
    for k,v in options:b=b.add_critical_option(k,v)
    for k,v in extensions:b=b.add_extension(k,v)
    return b.sign(ca).public_bytes().decode()

def raw_policy():
    return {'schema_version':1,'contracts':{'ops':{'cas':[CAFP],'principals':['ops','deploy'],'networks':['192.0.2.0/25','192.0.2.128/25','2001:db8::/32'],'extensions':['permit-pty'],'force_command':None,'max_lifetime':3600,'min_remaining':60}},'revoked_serials':[],'revoked_keys':[],'revocations_as_of':AT-30,'max_revocation_age':300}

def codes(cert=None,p=None,baseline=None,at=AT,inventory=None):
    return {x['rule'] for x in analyze(parse_policy(p or raw_policy()), inventory if inventory is not None else {'ops':cert}, at, baseline)}

def mutate(cert, fn):
    kind, enc=cert.split()[:2]
    return kind+' '+base64.b64encode(fn(base64.b64decode(enc))).decode()

class CryptoTests(unittest.TestCase):
    def test_healthy(self): self.assertEqual(codes(issue()),set())
    def test_fingerprint(self): self.assertRegex(CAFP,r'^SHA256:[A-Za-z0-9+/]{43}$')
    def test_signature_mutation(self): self.assertEqual(codes(mutate(issue(),lambda x:x[:-1]+bytes([x[-1]^1]))),{'SCF002'})
    def test_trailing_bytes(self): self.assertEqual(codes(mutate(issue(),lambda x:x+b'x')),{'SCF002'})
    def test_truncations(self):
        c=issue();blob=base64.b64decode(c.split()[1]);
        for n in range(0,len(blob),7):
            with self.subTest(n=n):self.assertIn('SCF002',codes(mutate(c,lambda x:x[:n])))
    def test_random_bit_flips(self):
        rng=random.Random(23);c=issue();blob=base64.b64decode(c.split()[1]);
        for _ in range(300):
            i=rng.randrange(len(blob)); bit=1<<rng.randrange(8)
            self.assertIn('SCF002',codes(mutate(c,lambda x:x[:i]+bytes([x[i]^bit])+x[i+1:])))
    def test_wrong_ca(self): self.assertEqual(codes(issue(ca=OTHER)),{'SCF003'})
    def test_host(self): self.assertEqual(codes(issue(kind=SSHCertificateType.HOST)),{'SCF002'})
    def test_ecdsa_ca(self): self.assertEqual(codes(issue(ca=ec.generate_private_key(ec.SECP256R1()))),{'SCF002'})
    def test_ecdsa_subject(self): self.assertEqual(codes(issue(subject=ec.generate_private_key(ec.SECP256R1()))),{'SCF002'})
    def test_raw_public_key(self): self.assertEqual(codes('ssh-ed25519 AAAA'),{'SCF002'})
    def test_bad_base64(self): self.assertEqual(codes('ssh-ed25519-cert-v01@openssh.com !!!'),{'SCF002'})
    def test_comment_ignored(self): self.assertEqual(codes(issue()+' arbitrary public comment'),set())
    def test_invalid_principal_bytes(self): self.assertEqual(codes(issue(principals=(b'\xff',))),{'SCF002'})
    def test_duplicate_principal(self): self.assertEqual(codes(issue(principals=(b'ops',b'ops'))),{'SCF002'})
    def test_empty_principals(self): self.assertEqual(codes(issue(principals=())),{'SCF005'})
    def test_privilege_expansion(self): self.assertEqual(codes(issue(principals=(b'root',))),{'SCF005'})
    def test_valid_after_inclusive(self): self.assertEqual(codes(issue(start=AT)),set())
    def test_valid_before_exclusive(self): self.assertEqual(codes(issue(end=AT)),{'SCF004'})
    def test_future(self): self.assertEqual(codes(issue(start=AT+1)),{'SCF004'})
    def test_lifetime(self): self.assertEqual(codes(issue(end=AT+4000)),{'SCF004'})
    def test_unbounded(self): self.assertEqual(codes(issue(end=2**64-1)),{'SCF002'})
    def test_min_remaining(self): self.assertEqual(codes(issue(end=AT+59)),{'SCF004'})
    def test_min_remaining_boundary(self): self.assertEqual(codes(issue(end=AT+60)),set())
    def test_missing_source(self): self.assertEqual(codes(issue(source=None)),{'SCF006'})
    def test_source_wide(self): self.assertEqual(codes(issue(source=b'0.0.0.0/0')),{'SCF006'})
    def test_source_union(self): self.assertEqual(codes(issue(source=b'192.0.2.0/24,2001:db8:1::/48')),set())
    def test_mixed_source_bad(self): self.assertEqual(codes(issue(source=b'192.0.2.0/24,2001:db9::/32')),{'SCF006'})
    def test_source_malformed(self): self.assertEqual(codes(issue(source=b'192.0.2.1/24')),{'SCF002'})
    def test_source_empty(self): self.assertEqual(codes(issue(source=b'')),{'SCF002'})
    def test_unknown_option(self): self.assertEqual(codes(issue(options=((b'future-option',b''),))),{'SCF007'})
    def test_force_command_required(self):
        p=raw_policy();p['contracts']['ops']['force_command']='/usr/bin/true'
        self.assertEqual(codes(issue(),p),{'SCF007'});self.assertEqual(codes(issue(command=b'/usr/bin/true'),p),set())
    def test_force_command_unexpected(self): self.assertEqual(codes(issue(command=b'/usr/bin/true')),{'SCF007'})
    def test_force_command_control(self): self.assertEqual(codes(issue(command=b'foo\nbar')),{'SCF002'})
    def test_extension_allowed(self): self.assertEqual(codes(issue(extensions=((b'permit-pty',b''),))),set())
    def test_extension_forbidden(self): self.assertEqual(codes(issue(extensions=((b'permit-port-forwarding',b''),))),{'SCF008'})
    def test_extension_unknown(self): self.assertEqual(codes(issue(extensions=((b'future-extension',b''),))),{'SCF008'})
    def test_extension_data(self): self.assertEqual(codes(issue(extensions=((b'permit-pty',b'nonempty'),))),{'SCF008'})
    def test_revoked_serial(self):
        p=raw_policy();p['revoked_serials']=[{'ca':CAFP,'serial':1}];self.assertEqual(codes(issue(),p),{'SCF009'})
    def test_revoked_key(self):
        p=raw_policy();p['revoked_keys']=[fingerprint(SUBJECT.public_key())];self.assertEqual(codes(issue(),p),{'SCF009'})
    def test_zero_serial(self): self.assertEqual(codes(issue(serial=0)),{'SCF010'})
    def test_duplicate_serial(self):
        p=raw_policy();p['contracts']['other']=copy.deepcopy(p['contracts']['ops']);r=analyze(parse_policy(p),{'ops':issue(),'other':issue()},AT);self.assertEqual([(x['rule'],x['identity']) for x in r],[('SCF010','ops'),('SCF010','other')])
    def test_freshness(self):
        p=raw_policy();p['revocations_as_of']=AT-301;self.assertEqual(codes(issue(),p),{'SCF012'});p['revocations_as_of']=AT-300;self.assertEqual(codes(issue(),p),set());p['revocations_as_of']=AT+1;self.assertEqual(codes(issue(),p),{'SCF012'})
    def test_inventory_missing_extra(self): self.assertEqual(codes(inventory={'other':issue()}),{'SCF001'})
    def test_baseline_same(self):
        c=issue();self.assertEqual(codes(c,baseline={'ops':c}),set())
    def test_baseline_rotation(self): self.assertEqual(codes(issue(serial=2),baseline={'ops':issue()}),set())
    def test_baseline_expired(self): self.assertEqual(codes(issue(serial=2),baseline={'ops':issue(start=AT-1101,end=AT-1)}),set())
    def test_baseline_serial_reuse(self): self.assertEqual(codes(issue(),baseline={'ops':issue()}),{'SCF010'})
    def test_baseline_principals(self): self.assertEqual(codes(issue(serial=2,principals=(b'ops',b'deploy')),baseline={'ops':issue()}),{'SCF011'})
    def test_baseline_source(self): self.assertEqual(codes(issue(serial=2,source=b'192.0.2.0/24'),baseline={'ops':issue()}),{'SCF011'})
    def test_baseline_extension(self): self.assertEqual(codes(issue(serial=2,extensions=((b'permit-pty',b''),)),baseline={'ops':issue()}),{'SCF011'})
    def test_baseline_ca_change(self):
        p=raw_policy();p['contracts']['ops']['cas'].append(fingerprint(OTHER.public_key()));self.assertEqual(codes(issue(ca=OTHER),p,baseline={'ops':issue()}),{'SCF011'})
    def test_baseline_lifetime(self): self.assertEqual(codes(issue(serial=2,end=AT+1001),baseline={'ops':issue()}),{'SCF011'})
    def test_baseline_forced_command_change(self): self.assertEqual(codes(issue(serial=2),baseline={'ops':issue(command=b'/usr/bin/true')}),{'SCF011'})
    def test_baseline_narrowing(self): self.assertEqual(codes(issue(serial=2,source=b'192.0.2.0/26'),baseline={'ops':issue()}),set())
    def test_baseline_untrusted(self): self.assertEqual(codes(issue(serial=2),baseline={'ops':issue(ca=OTHER)}),{'SCF003'})
    def test_baseline_unknown_option(self): self.assertEqual(codes(issue(serial=2),baseline={'ops':issue(options=((b'future',b''),))}),{'SCF002'})
    def test_baseline_missing(self): self.assertEqual(codes(issue(serial=2),baseline={}),{'SCF001'})
    def test_independent_wire_encoding(self):
        # Independent RFC4251 encoder, not the cryptography certificate builder.
        s=lambda x:struct.pack('>I',len(x))+x
        raw=lambda k:k.public_key().public_bytes_raw()
        typ=b'ssh-ed25519-cert-v01@openssh.com';key=b'ssh-ed25519'
        tbs=s(typ)+s(b'nonce')+s(raw(SUBJECT))+struct.pack('>QI',99,1)+s(b'demo')+s(s(b'ops'))+struct.pack('>QQ',AT-10,AT+1000)+s(s(b'source-address')+s(s(b'192.0.2.0/25')))+s(b'')+s(b'')+s(s(key)+s(raw(CA)))
        cert=typ.decode()+' '+base64.b64encode(tbs+s(s(key)+s(CA.sign(tbs)))).decode();self.assertEqual(codes(cert),set());self.assertEqual(decode(cert).serial,99)

class InputTests(unittest.TestCase):
    def test_policy_invalid_fields(self):
        for key in raw_policy():
            p=raw_policy();del p[key]
            with self.assertRaises(InputError):parse_policy(p)
    def test_policy_bad_values(self):
        for field,value in [('cas',[]),('cas',['SHA256:invalid']),('principals',[]),('principals',['ops','ops']),('principals',['bad\n']),('networks',[]),('networks',['1.2.3.4/24']),('extensions',['unknown']),('force_command','\n'),('max_lifetime',True),('max_lifetime',0),('min_remaining',4000)]:
            p=raw_policy();p['contracts']['ops'][field]=value
            with self.subTest(field=field,value=value),self.assertRaises(InputError):parse_policy(p)
    def test_policy_bool_schema(self):
        p=raw_policy();p['schema_version']=True
        with self.assertRaises(InputError):parse_policy(p)
    def test_bad_inventory(self):
        for v in [[],{'schema_version':1,'certificates':{'bad\n':'x'}},{'schema_version':1,'certificates':{'ops':'x\n'}},{'schema_version':1,'certificates':{'ops':'x'*16385}},{'schema_version':1,'certificates':{'ops':42}},{'schema_version':1,'certificates':{'ops':'é'}}]:
            with self.subTest(v=str(v)[:60]),self.assertRaises(InputError):parse_inventory(v)
    def test_parse_valid(self):self.assertEqual(parse_inventory({'schema_version':1,'certificates':{'ops':issue()}}).keys(),{'ops'})
    def test_strict_json(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'x.json'
            for raw in [b'{"x":1,"x":2}',b'{"x":1.2}',b'{"x":NaN}',b'\xff',b'['*2000,b'{} '+b' '*MAX_FILE]:
                p.write_bytes(raw)
                with self.assertRaises(InputError):load(p)
            p.write_text('{"x":1}');self.assertEqual(load(p),{'x':1})
            with self.assertRaises(InputError):load(Path(d)/'missing')
            with self.assertRaises(InputError):load(d)
    def test_invalid_time(self):
        with self.assertRaises(InputError):codes(issue(),at=MAX_TIME+1)
    def test_network_oracle(self):
        rng=random.Random(71)
        import ipaddress
        for _ in range(500):
            a=[ipaddress.IPv4Network((int(ipaddress.IPv4Address('192.0.2.0'))+rng.randrange(256),rng.randrange(24,33)),strict=False) for _ in range(5)]
            b=[ipaddress.IPv4Network((int(ipaddress.IPv4Address('192.0.2.0'))+rng.randrange(256),rng.randrange(24,33)),strict=False) for _ in range(5)]
            self.assertEqual(subset(collapse(a),collapse(b)),set().union(*map(set,a))<=set().union(*map(set,b)))

class CLITests(unittest.TestCase):
    def test_cli(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'p.json';c=Path(d)/'c.json';b=Path(d)/'b.json'
            p.write_text(json.dumps(raw_policy()));c.write_text(json.dumps({'schema_version':1,'certificates':{'ops':issue()}}));b.write_bytes(c.read_bytes())
            args=['--policy',str(p),'--candidate',str(c),'--at',str(AT)]
            for fmt in ('text','json','sarif'):
                out=io.StringIO()
                with redirect_stdout(out):self.assertEqual(main(['audit',*args,'--format',fmt]),0)
                self.assertNotIn('never-print-key-id',out.getvalue())
                if fmt=='json':self.assertTrue(json.loads(out.getvalue())['passed'])
                if fmt=='sarif':self.assertEqual(json.loads(out.getvalue())['version'],'2.1.0')
            with redirect_stdout(io.StringIO()):self.assertEqual(main(['compare',*args,'--baseline',str(b)]),0)
            c.write_text(json.dumps({'schema_version':1,'certificates':{'ops':issue(principals=(b'root',))}}))
            out=io.StringIO()
            with redirect_stdout(out):self.assertEqual(main(['audit',*args,'--format','json']),1)
            self.assertEqual(json.loads(out.getvalue())['findings'][0]['rule'],'SCF005');self.assertNotIn('never-print-key-id',out.getvalue())
            c.write_text('bad');err=io.StringIO()
            with redirect_stderr(err):self.assertEqual(main(['audit',*args]),2)
            self.assertNotIn(str(c),err.getvalue())
    def test_version(self):
        out=io.StringIO()
        with redirect_stdout(out),self.assertRaises(SystemExit) as e:main(['--version'])
        self.assertEqual(e.exception.code,0);self.assertEqual(out.getvalue().strip(),'SSH CertFence 1.0.0')
    def test_sarif_finding(self):
        r=analyze(parse_policy(raw_policy()),{'ops':issue(source=None)},AT);self.assertEqual(json.loads(render(r,'sarif'))['runs'][0]['results'][0]['ruleId'],'SCF006')

if __name__=='__main__':unittest.main()
