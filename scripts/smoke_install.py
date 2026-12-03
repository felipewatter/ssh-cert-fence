"""Install wheel in isolated venv. --local-legacy is strictly a synthetic local fallback."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile
import venv
ROOT=Path(__file__).resolve().parents[1]
def main():
    p=argparse.ArgumentParser();p.add_argument('directory');p.add_argument('--local-legacy',action='store_true');a=p.parse_args()
    wheels=list(Path(a.directory).resolve().glob('ssh_cert_fence-*.whl'))
    if len(wheels)!=1:raise SystemExit('exactly one wheel required')
    env=dict(os.environ);env.pop('PYTHONPATH',None)
    with tempfile.TemporaryDirectory() as d:
        base=Path(d);target=base/'venv';venv.EnvBuilder(with_pip=True,system_site_packages=a.local_legacy).create(target)
        exe=target/('Scripts/python.exe' if os.name=='nt' else 'bin/python')
        cmd=[str(exe),'-m','pip','install']+(['--no-index','--no-deps'] if a.local_legacy else [])+[str(wheels[0])]
        subprocess.run(cmd,cwd=base,env=env,check=True,timeout=180)
        if not a.local_legacy:subprocess.run([str(exe),'-m','pip','check'],cwd=base,env=env,check=True,timeout=30)
        def run(args,expected):
            r=subprocess.run([str(exe),'-I','-m','ssh_cert_fence',*args],cwd=base,env=env,capture_output=True,text=True,timeout=30)
            if r.returncode!=expected:raise SystemExit(f'unexpected exit: {r.returncode}')
            return r.stdout
        version=run(['--version'],0).strip().split()[-1]
        if not wheels[0].name.startswith(f'ssh_cert_fence-{version}-'):raise SystemExit('version mismatch')
        args=['--policy',str(ROOT/'examples/policy.json'),'--at','1800000000','--format','json']
        b=str(ROOT/'examples/baseline.json');h=str(ROOT/'examples/healthy.json');c=str(ROOT/'examples/candidate.json')
        assert json.loads(run(['audit',*args,'--candidate',b],0))['passed']
        assert json.loads(run(['compare',*args,'--baseline',b,'--candidate',h],0))['passed']
        assert len(json.loads(run(['compare',*args,'--baseline',b,'--candidate',c],1))['findings'])==11
        run(['audit','--policy','missing.json','--candidate',c],2)
        command=target/('Scripts/ssh-cert-fence.exe' if os.name=='nt' else 'bin/ssh-cert-fence')
        r=subprocess.run([str(command),'--version'],cwd=base,env=env,capture_output=True,text=True,check=True,timeout=30)
        assert r.stdout.strip()==f'SSH CertFence {version}'
    print('Local legacy dependency smoke (synthetic only).' if a.local_legacy else 'Installed wheel smoke passed: version, baseline, regression, invalid input, entry point.')
if __name__=='__main__':main()
