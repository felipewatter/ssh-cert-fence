"""Check distribution identity, source equivalence and checksums without extraction."""
from email.parser import BytesParser
import hashlib
from pathlib import Path, PurePosixPath
import sys
import tarfile
import tomllib
import zipfile
ROOT = Path(__file__).resolve().parents[1]

def validate_meta(raw, version):
    meta = BytesParser().parsebytes(raw)
    if meta['Name'] != 'ssh-cert-fence' or meta['Version'] != version or set(meta.get_all('Requires-Dist', [])) != {'cryptography<52,>=51.0.0'}:
        raise SystemExit('distribution identity or dependencies mismatch')

def safe_names(names):
    if len(set(names)) != len(names):
        raise SystemExit('duplicate archive member')
    for name in names:
        p = PurePosixPath(name)
        if p.is_absolute() or '..' in p.parts or '\\' in name:
            raise SystemExit('unsafe archive member')

def main():
    if len(sys.argv) != 2: raise SystemExit('usage: check_release.py DIST')
    folder = Path(sys.argv[1]); version = tomllib.loads((ROOT/'pyproject.toml').read_text())['project']['version']
    stem = f'ssh_cert_fence-{version}'
    wheel, sdist = folder/f'{stem}-py3-none-any.whl', folder/f'{stem}.tar.gz'
    if set(folder.glob('*.whl')) != {wheel} or set(folder.glob('*.tar.gz')) != {sdist}:
        raise SystemExit('unexpected distributions')
    source_files = sorted((ROOT/'src/ssh_cert_fence').glob('*.py'))
    with zipfile.ZipFile(wheel) as z:
        names = z.namelist(); safe_names(names)
        if z.testzip() is not None: raise SystemExit('wheel CRC failed')
        metadata = [n for n in names if n.endswith('.dist-info/METADATA')]
        if len(metadata) != 1: raise SystemExit('wheel metadata invalid')
        validate_meta(z.read(metadata[0]), version)
        for path in source_files:
            if z.read(f'ssh_cert_fence/{path.name}') != path.read_bytes():
                raise SystemExit('wheel source mismatch')
    required = [ROOT/n for n in ('README.md','README.en.md','LICENSE','pyproject.toml','MANIFEST.in','SECURITY.md','CHANGELOG.md','RELEASE_NOTES.md','CONTRIBUTING.md','CODE_OF_CONDUCT.md')]
    for folder_name, pattern in [('docs','*.md'),('docs/images','*.svg'),('examples','*.json'),('tests','*.py'),('scripts','*.py')]:
        required.extend(sorted((ROOT/folder_name).glob(pattern)))
    required.extend(source_files)
    with tarfile.open(sdist, 'r:gz') as t:
        members=t.getmembers(); safe_names([m.name for m in members]); prefix=stem+'/'
        if any(not (m.isfile() or m.isdir()) or not (m.name==stem or m.name.startswith(prefix)) for m in members):
            raise SystemExit('unexpected source member type or path')
        validate_meta(t.extractfile(prefix+'PKG-INFO').read(), version)
        for path in required:
            item=t.extractfile(prefix+path.relative_to(ROOT).as_posix())
            if item is None or item.read()!=path.read_bytes(): raise SystemExit('sdist source mismatch')
    (folder/'SHA256SUMS').write_text(''.join(f'{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n' for p in sorted((wheel,sdist))),encoding='utf-8',newline='\n')
    print('Distribution identity, source equivalence, contents and SHA-256 validated.')
if __name__=='__main__':main()
