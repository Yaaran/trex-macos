#!/usr/bin/env python3
"""Build TRex's HostIf secondary using the worker's existing Meson build."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shlex
import subprocess
import tempfile


HERE = Path(__file__).resolve().parent
OUT = HERE / 'build'


def digest(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def build(sdk, tests=False):
    sdk = sdk.resolve()
    worker = sdk / 'app/dpdk-hostif'
    example = 'app/dpdk-hostif-app'
    worker_hash = digest(worker)
    db = json.loads((sdk / 'compile_commands.json').read_bytes())
    entry, = [e for e in db if e['file'].endswith('/hostif-app/main.c')]
    if Path(entry['directory']).resolve() != sdk:
        raise SystemExit('Use the original DPDK worker build directory')
    # Reuse the worker example's includes, CPU options, PMDs and static
    # link order. Neither configure nor rebuild the SDK used by the daemon.
    env = dict(os.environ, LC_ALL='C')

    def ninja(*args):
        return subprocess.check_output(['ninja', *args], cwd=sdk, env=env, text=True)

    def check():
        if 'no work to do.' not in ninja('-n', 'app/dpdk-hostif', example):
            raise SystemExit('Stale worker build; ask its owner for matching sources and objects')
        if digest(worker) != worker_hash:
            raise SystemExit('Worker changed during build')

    check()
    cc = shlex.split(entry['command'])
    cc = cc[:cc.index('-MD')]
    link = shlex.split(ninja('-t', 'commands', example).splitlines()[-1])
    primary = shlex.split(ninja('-t', 'commands', 'app/dpdk-hostif').splitlines()[-1])
    # Mempool ops are indexed in shared memory. Even the order of the
    # statically linked drivers must match between the two processes.
    drivers = [arg for arg in link if arg.startswith('drivers/')]
    if (link[1:4] != ['-o', example, entry['output']] or
            'drivers/librte_net_hostif.a' not in drivers or
            (tests and 'drivers/librte_net_ring.a' not in drivers) or
            drivers != [arg for arg in primary if arg.startswith('drivers/')]):
        raise SystemExit('Expected matching static HostIf drivers (tests also need net_ring)')
    OUT.mkdir(exist_ok=True)
    names = ['hostif_secondary'] + (['hostif_test_primary'] if tests else [])
    with tempfile.TemporaryDirectory(dir=OUT) as tmp:
        temp = Path(tmp)
        for name in names:
            obj = temp / (name + '.o')
            subprocess.run([*cc, '-Werror', '-c', HERE / (name + '.c'), '-o', obj],
                           cwd=sdk, check=True)
            subprocess.run([link[0], '-o', temp / name, obj, *link[4:]], cwd=sdk, check=True)
        check()
        manifest = {'worker': worker_hash, 'sdk': str(sdk), 'drivers': drivers,
                    'config': digest(sdk / 'rte_build_config.h'),
                    'secondary': digest(temp / 'hostif_secondary')}
        for name in names:
            (temp / name).replace(OUT / name)
        info = temp / 'hostif-build.json'
        info.write_text(json.dumps(manifest, indent=2) + '\n')
        info.replace(OUT / info.name)
    print('HostIf worker SHA-256:', worker_hash)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('sdk', type=Path, help='build directory used for the running dpdk-hostif')
    parser.add_argument('--tests', action='store_true', help='also build the PCI-disabled test peer')
    args = parser.parse_args()
    build(args.sdk, args.tests)
