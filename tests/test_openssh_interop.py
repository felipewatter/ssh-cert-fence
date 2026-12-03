"""Optional independent OpenSSH issuer interoperability test; required on Ubuntu CI."""
import os
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from ssh_cert_fence.engine import analyze, decode
from ssh_cert_fence.model import parse_policy

class OpenSSHInterop(unittest.TestCase):
    def test_real_ssh_keygen_certificate(self):
        exe=shutil.which('ssh-keygen')
        if not exe:
            if os.environ.get('SCF_REQUIRE_OPENSSH')=='1': self.fail('ssh-keygen required on Ubuntu CI')
            self.skipTest('ssh-keygen not installed in local environment')
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);ca=root/'ca';subject=root/'subject'
            def run(*args):
                subprocess.run([exe,*map(str,args)],capture_output=True,check=True,timeout=30)
            for path in (ca,subject):run('-q','-t','ed25519','-N','','-C','synthetic','-f',path)
            run('-q','-s',ca,'-I','synthetic-interop','-n','ops','-V','-1m:+5m','-z','17','-O','clear','-O','source-address=192.0.2.0/25',root/'subject.pub')
            line=(root/'subject-cert.pub').read_text().strip();claims=decode(line);now=int(time.time())
            p={'schema_version':1,'contracts':{'ops':{'cas':[claims.ca],'principals':['ops'],'networks':['192.0.2.0/24'],'extensions':[],'force_command':None,'max_lifetime':3600,'min_remaining':0}},'revoked_serials':[],'revoked_keys':[],'revocations_as_of':now,'max_revocation_age':300}
            self.assertEqual(claims.serial,17);self.assertEqual(analyze(parse_policy(p),{'ops':line},now),[])
