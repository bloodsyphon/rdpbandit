#!/usr/bin/env python3
"""Build an RDP Bandit .deb on a native Debian or Ubuntu build host."""

import gzip
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
MAINTAINER = 'bloodsyphon <24559870+bloodsyphon@users.noreply.github.com>'
HOMEPAGE = 'https://github.com/bloodsyphon/rdpbandit'


def output(*args, cwd=ROOT):
    return subprocess.check_output(args, cwd=cwd, text=True).strip()


def put(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding='utf-8')
    path.chmod(0o644)


def copy(source, dest, mode=0o644):
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(source, dest)
    dest.chmod(mode)


def license_block(path):
    return '\n'.join(' ' + line if line.strip() else ' .' for line in
                     path.read_text(encoding='utf-8').rstrip().splitlines())


def main():
    host = next(line.split(': ', 1)[1] for line in output('rustc', '-vV').splitlines()
                if line.startswith('host: '))
    arch = output('dpkg', '--print-architecture')
    metadata = json.loads(output('cargo', 'metadata', '--locked', '--no-deps', '--format-version', '1'))
    package = next(p for p in metadata['packages'] if Path(p['manifest_path']) == ROOT / 'Cargo.toml')
    name, version = package['name'], package['version']
    dest = Path(metadata['target_directory'])
    subprocess.run(['cargo', 'build', '--locked', '--release', '--target', host], cwd=ROOT, check=True)
    tree = output('cargo', 'tree', '--locked', '--target', host, '--edges', 'normal',
                  '--prefix', 'none', '--format', '{p}')
    normal = set(re.findall(r'^(\S+) v(\S+)', tree, re.MULTILINE)) - {(name, version)}
    crates = json.loads(output('cargo', 'metadata', '--locked', '--filter-platform', host,
                               '--format-version', '1'))['packages']
    by_version = {(p['name'], p['version']): p for p in crates}

    with tempfile.TemporaryDirectory(prefix='deb-', dir=dest) as directory:
        work = Path(directory)
        stage = work / 'stage'
        binary = stage / 'usr/bin' / name
        copy(dest / host / 'release' / name, binary, 0o755)
        subprocess.run(['strip', '--strip-unneeded', binary], check=True)
        desktop = f'com.{name}.Manager'
        copy(ROOT / 'data' / f'{desktop}.desktop', stage / 'usr/share/applications' / f'{desktop}.desktop')
        icon = Path('icons/hicolor/256x256/apps') / f'{desktop}.png'
        copy(ROOT / 'data' / icon, stage / 'usr/share' / icon)

        doc = stage / 'usr/share/doc' / name
        inventory = ['Normal Cargo dependencies for this target (not a linker inventory).', '']
        for key in sorted(normal):
            crate = by_version[key]
            crate_root = Path(crate['manifest_path']).parent
            notices = {p for p in crate_root.iterdir() if p.is_file() and
                       p.name.upper().startswith(('COPYING', 'COPYRIGHT', 'LICENSE', 'LICENCE', 'NOTICE'))}
            if crate['license_file']:
                notices.add(crate_root / crate['license_file'])
            for notice in sorted(notices):
                copy(notice, doc / 'licenses' / ('-'.join(key)) / notice.name)
            license_name = crate['license'] or crate['license_file'] or 'not declared'
            inventory.append(f'{key[0]} {key[1]}: {license_name}')
            inventory.extend(f'  {author}' for author in crate['authors'])
        put(doc / 'THIRD-PARTY-LICENSES.txt', '\n'.join(inventory) + '\n')
        put(doc / 'copyright', f'''Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: {name}
Source: {HOMEPAGE}

Files: *
Copyright: 2026 bloodsyphon
License: MIT or Apache-2.0
Comment: See THIRD-PARTY-LICENSES.txt and licenses/ for dependency notices.

License: MIT
{license_block(ROOT / 'LICENSE-MIT')}

License: Apache-2.0
{license_block(ROOT / 'LICENSE-APACHE')}
''')
        changelog = (f'{name} ({version}) unstable; urgency=medium\n\n'
                     f'  * Package upstream release {version}.\n\n'
                     f' -- {MAINTAINER}  Sat, 28 Nov 2026 00:00:00 +0000\n')
        changelog_path = doc / 'changelog.Debian.gz'
        changelog_path.write_bytes(gzip.compress(changelog.encode(), mtime=0))
        changelog_path.chmod(0o644)

        put(work / 'debian/control', f'''Source: {name}
Maintainer: {MAINTAINER}

Package: {name}
Architecture: any
Description: native RDP session manager for Linux
''')
        deps = output('dpkg-shlibdeps', '-O', f'-e{binary}', cwd=work).removeprefix('shlibs:Depends=').split(', ')
        gtk = next((dep for dep in deps if dep.startswith('libgtk-4-1 (>= ')), None)
        if not gtk:
            raise SystemExit('dpkg-shlibdeps did not report a versioned GTK4 dependency')
        if subprocess.run(['dpkg', '--compare-versions', gtk.split()[-1][:-1], 'lt', '4.14.0']).returncode == 0:
            deps[deps.index(gtk)] = 'libgtk-4-1 (>= 4.14.0)'
        installed_kib = output('du', '-sk', str(stage)).split()[0]
        put(stage / 'DEBIAN/control', f'''Package: {name}
Version: {version}
Architecture: {arch}
Maintainer: {MAINTAINER}
Installed-Size: {installed_kib}
Depends: {', '.join(deps)}
Section: net
Priority: optional
Homepage: {HOMEPAGE}
Description: native RDP session manager for Linux
 Connect to multiple remote desktops and switch between them in one GTK4 app.
''')
        files = sorted(p for p in stage.rglob('*') if p.is_file() and 'DEBIAN' not in p.relative_to(stage).parts)
        put(stage / 'DEBIAN/md5sums', ''.join(
            f'{hashlib.md5(p.read_bytes(), usedforsecurity=False).hexdigest()}  {p.relative_to(stage)}\n' for p in files))
        for folder in [stage, *(p for p in stage.rglob('*') if p.is_dir())]:
            folder.chmod(0o755)
        artifact = dest / f'{name}_{version}_{arch}.deb'
        subprocess.run(['dpkg-deb', '--root-owner-group', '--build', stage, artifact], check=True)
        print(artifact)


if __name__ == '__main__':
    main()
