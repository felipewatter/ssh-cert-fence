"""Generate synthetic signed PUBLIC certificates. Private keys live only in memory."""
import base64
import json
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import SSHCertificateBuilder, SSHCertificateType
from ssh_cert_fence.engine import fingerprint
AT=1800000000
ROOT=Path(__file__).resolve().parents[1]
def main():
    ca=Ed25519PrivateKey.generate(); rogue=Ed25519PrivateKey.generate(); subject=Ed25519PrivateKey.generate()
    def issue(serial, *, ca_key=ca, principals=(b'ops',), src=b'192.0.2.0/25', end=AT+1200, ext=None, forced=None):
        b=SSHCertificateBuilder().public_key(subject.public_key()).serial(serial).type(SSHCertificateType.USER).key_id(b'synthetic-demo').valid_after(AT-60).valid_before(end).valid_principals(list(principals))
        if src is not None:b=b.add_critical_option(b'source-address',src)
        if forced is not None:b=b.add_critical_option(b'force-command',forced)
        if ext is not None:b=b.add_extension(ext,b'')
        return b.sign(ca_key).public_bytes().decode()
    ids=['api','batch','deploy','ops']
    p={'schema_version':1,'contracts':{i:{'cas':[fingerprint(ca.public_key())],'principals':['ops','deploy'],'networks':['192.0.2.0/24','2001:db8::/32'],'extensions':['permit-pty'],'force_command':None,'max_lifetime':3600,'min_remaining':60} for i in ids},'revoked_serials':[{'ca':fingerprint(ca.public_key()),'serial':90}],'revoked_keys':[],'revocations_as_of':AT-30,'max_revocation_age':300}
    b={i:issue(n) for n,i in enumerate(ids,1)}
    h={i:issue(n) for n,i in enumerate(ids,11)}
    broken=issue(91);k,e=broken.split();blob=base64.b64decode(e);tampered=k+' '+base64.b64encode(blob[:-1]+bytes([blob[-1]^1])).decode()
    c={'api':tampered,'batch':issue(92,ca_key=rogue),'deploy':issue(90,principals=(b'ops',b'root'),src=b'0.0.0.0/0',end=AT+7200,ext=b'permit-agent-forwarding',forced=b'/usr/bin/true'),'unexpected':issue(93)}
    for name,obj in [('policy',p),('baseline',{'schema_version':1,'certificates':b}),('healthy',{'schema_version':1,'certificates':h}),('candidate',{'schema_version':1,'certificates':c})]:
        (ROOT/'examples'/f'{name}.json').write_text(json.dumps(obj,indent=2)+'\n',encoding='utf-8',newline='\n')
if __name__=='__main__':main()
