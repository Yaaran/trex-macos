#!/usr/bin/env python3
"""Build the upstream TRex engine against an external Darwin DPDK build."""

import argparse
import ast
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import warnings

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'macos/build'
# Keep a dedicated worktree separate from a sibling checkout that may switch
# branches. A broken local pin must fail, not silently select another source.
LOCAL_DPDK = OUT / 'dpdk-source'
DPDK_SOURCE = Path(os.getenv('DPDK_SOURCE', LOCAL_DPDK if LOCAL_DPDK.is_symlink()
                             else ROOT.parent / 'dpdk-macos')).resolve()
DPDK = Path(os.getenv('DPDK_BUILD', DPDK_SOURCE / 'build-trex')).resolve()
MLX5_SOURCES = (ROOT.parent / 'realmlx5', ROOT.parent / 'MCDMA')
MLX5_ROOTS = (Path('/usr/local'), *MLX5_SOURCES, ROOT.parent)
MLX5_HEADER = 'realmlx5_devx_shim.h'


def mlx5_paths(root):
    """Keep the DevX shim header and both static libraries from one distribution."""
    if (root / 'include' / MLX5_HEADER).is_file() or (root / 'lib/librealmlx5devx.a').is_file():
        include, devx, dr = root / 'include', root / 'lib', root / 'lib'
    elif root in MLX5_SOURCES or (root / 'lib/devx/include' / MLX5_HEADER).is_file():
        # Recognize generated Meson flags even after the source directory was renamed.
        include, devx, dr = root / 'lib/devx/include', root / 'build', root / 'build'
    else:
        include = root / 'realmlx5-devx/include'
        devx, dr = root / 'realmlx5-devx/build', root / 'realmlx5-dr/build'
    return include, [devx / 'librealmlx5devx.a', dr / 'librealmlx5dr.a']


def mlx5_roots():
    if 'MLX5_ROOT' in os.environ:
        yield Path(os.environ['MLX5_ROOT']).resolve()
        return
    # The installed .pc files specify prefix, but no includedir or libdir.
    pkg = shutil.which('pkg-config')
    if pkg:
        names = ('realmlx5-devx', 'realmlx5-dr')
        versions = subprocess.run([pkg, '--modversion', *names], text=True, capture_output=True)
        if versions.returncode == 0:
            prefixes = {subprocess.check_output([pkg, '--variable=prefix', name], text=True).strip()
                        for name in names}
            if len(prefixes) != 1 or len(set(versions.stdout.splitlines())) != 1:
                raise SystemExit('Mismatched realmlx5 packages; set MLX5_ROOT to one complete SDK.')
            prefix = Path(prefixes.pop())
            if prefix.is_absolute():
                yield prefix.resolve()
    yield from MLX5_ROOTS


def mlx5_sdk():
    missing = []
    for root in dict.fromkeys(mlx5_roots()):
        include, libs = mlx5_paths(root)
        absent = [p for p in [include / MLX5_HEADER, *libs] if not p.is_file()]
        if not absent:
            return include, libs
        missing.extend(str(p) for p in absent)
    raise SystemExit('Set MLX5_ROOT to a complete realmlx5 SDK. See macos/README.md. Missing:\n' +
                     '\n'.join(missing))


def mlx5_options(include, libs):
    return (['-I' + str(include)], list(dict.fromkeys('-L' + str(lib.parent) for lib in libs)))


def check_mlx5_header(include):
    """Reject mixing a cached PMD built against another SDK with the selected libraries."""
    db = DPDK / 'compile_commands.json'
    expected = (include / MLX5_HEADER).resolve()
    rebuild = 'Use the matching MLX5_ROOT or rebuild with --build-dpdk in a fresh DPDK_BUILD.'
    unverified = f'Cannot verify the DPDK mlx5 build against {expected}. {rebuild}'
    if not db.is_file() or not (DPDK / '.ninja_deps').is_file():
        raise SystemExit(unverified)
    outputs = [e['output'] for e in json.loads(db.read_bytes())
               if Path(e['file']).parts[-2:] == ('darwin', 'mlx5_glue.c')]
    if not outputs:
        raise SystemExit(unverified)
    for obj in outputs:
        deps = subprocess.check_output(['ninja', '-t', 'deps', obj], cwd=DPDK, text=True)
        headers = {(DPDK / line.strip()).resolve() for line in deps.splitlines()
                   if Path(line.strip()).name == MLX5_HEADER}
        if headers and headers != {expected}:
            used = ', '.join(map(str, headers))
            raise SystemExit(f'DPDK used {used}, expected {expected}. {rebuild}')
        if (not headers or '(VALID)' not in deps or not (DPDK / obj).is_file() or
                (DPDK / obj).stat().st_mtime_ns < expected.stat().st_mtime_ns):
            raise SystemExit(unverified)


def dpdk_metadata():
    pc = DPDK / 'meson-uninstalled/libdpdk-uninstalled.pc'
    if not pc.is_file():
        raise SystemExit(f'Set DPDK_BUILD to the combined DPDK build directory (missing {pc})')
    lines = pc.read_text().splitlines()
    src = next(shlex.split(line.split('=', 1)[1])[0] for line in lines if line.startswith('srcdir='))
    if ('DPDK_SOURCE' in os.environ or 'DPDK_BUILD' not in os.environ) and Path(src).resolve() != DPDK_SOURCE:
        raise SystemExit(f'{DPDK} was configured from {src}, expected {DPDK_SOURCE}. Use a fresh DPDK_BUILD.')
    return src, lines


def build_dpdk(jobs, include, libs):
    """Configure a dedicated combined build, leaving other DPDK builds alone."""
    required = ['net/intel/e1000', 'net/pcap']
    c_args, link_args = mlx5_options(include, libs)
    sdk = ['-Dc_args=' + repr(c_args), '-Dc_link_args=' + repr(link_args)]
    cached = (DPDK / 'build.ninja').exists()
    if cached:
        dpdk_metadata()  # Reject a different checkout before reconfiguring or building it.
    if not cached:
        subprocess.run([
            'meson', 'setup', str(DPDK), str(DPDK_SOURCE), '--buildtype=release',
            '-Ddefault_library=static', '-Dplatform=generic', '-Ddeveloper_mode=disabled',
            '-Denable_apps=test-pmd,test', '-Dtests=true',
            '-Denable_drivers=bus/pci,bus/vdev,bus/auxiliary,mempool/ring,net/null,net/ring,'
            'common/mlx5,net/mlx5,net/thunderbolt,' + ','.join(required),
            *sdk,
        ], check=True)
    elif 'DPDK_BUILD' not in os.environ:
        # Preserve other drivers in an existing build. An empty list enables all.
        options = {o['name']: o['value'] for o in
                   json.loads((DPDK / 'meson-info/intro-buildoptions.json').read_text())}
        drivers = options['enable_drivers']
        changes = []
        missing = [name for name in required if name not in drivers.split(',')]
        if drivers and missing:
            changes.append('-Denable_drivers=' + ','.join([drivers, *missing]))
        # Migrate only flags generated by this script. Leave custom builds alone.
        old = options['c_args'], options['c_link_args']
        if old != (c_args, link_args) and old in [mlx5_options(*mlx5_paths(p)) for p in MLX5_ROOTS]:
            changes.extend(sdk)
        if changes:
            subprocess.run(['meson', 'configure', str(DPDK), *changes], check=True)
    subprocess.run(['ninja', '-C', str(DPDK), *jobs, 'app/dpdk-test', 'app/dpdk-testpmd'], check=True)


def sources(sim=False, groups=None):
    # Share the upstream source manifest without running Waf's Linux probes.
    groups = groups or {'main_src', 'cmn_src', 'net_src', 'tcp_src', 'yaml_src', 'json_src',
                        'md5_src', 'rpc_server_src', 'stx_src', 'stf_src', 'stateless_src',
                        'astf_batch_src', 'astf_src', 'bpf_src'}
    if sim:
        # The simulator's null BPF stub cannot compile the initial STL filter.
        yield from sources(groups={'bpf_src'})
        groups.remove('bpf_src')
        groups.update(('bp_sim_main', 'bp_sim_gtest', 'stubs'))
    manifest = ROOT / ('linux' if sim else 'linux_dpdk') / 'ws_main.py'
    # New Python versions warn about unrelated regex literals in Waf code.
    with warnings.catch_warnings():
        warnings.filterwarnings('ignore', 'invalid escape sequence', SyntaxWarning)
        tree = ast.parse(manifest.read_text(), filename=str(manifest))
    for item in tree.body:
        if not isinstance(item, ast.Assign) or not isinstance(item.targets[0], ast.Name):
            continue
        name = item.targets[0].id
        if name not in groups:
            continue
        groups.remove(name)
        group = {k.arg: ast.literal_eval(k.value) for k in item.value.keywords}
        for filename in group['src_list']:
            # Keep TRex's BPF API, with one libpcap implementation for both
            # filters and net/pcap. The vendored pcap_t has a different layout.
            if name == 'bpf_src' and filename != 'bpf_api.c':
                continue
            if filename.startswith('drivers/') and filename not in (
                    'drivers/trex_driver_base.cpp', 'drivers/trex_driver_virtual.cpp'):
                continue
            if filename in ('trex_stack_linux_based.cpp', 'dpdk_drv_filter.cpp', 'bpf_stub.c'):
                continue
            yield Path(group['dir'].lstrip('/')) / filename
    if groups:
        raise SystemExit(f'Upstream build groups missing: {groups}')


def dpdk_flags():
    src, lines = dpdk_metadata()
    flags = next(line for line in lines if line.startswith('Cflags:'))
    # Expand the variables *after* splitting: build paths can contain spaces.
    includes = [f.replace('${prefix}', str(DPDK)).replace('${srcdir}', src)
                for f in shlex.split(flags)[1:] if f.startswith('-I')]
    archives = []
    for subdir, libs in (
        ('drivers', 'bus_pci bus_vdev bus_auxiliary mempool_ring common_mlx5 net_mlx5 '
                    'net_thunderbolt net_e1000 net_pcap'),
        ('lib', 'ethdev net mbuf mempool ring hash rcu pci eal telemetry kvargs log argparse '
                'meter timer ip_frag cmdline'),
    ):
        for lib in libs.split():
            archive = DPDK / subdir / f'librte_{lib}.a'
            if not archive.is_file():
                raise SystemExit(f'Missing DPDK component: {archive}')
            archives.append(archive)
    # The source root has a VERSION file which shadows libc++ <version>
    # on a case-insensitive volume.
    return [i for i in dict.fromkeys(includes) if i != '-I' + src], archives


def write_if_changed(path, text):
    if not path.exists() or path.read_text() != text:
        path.write_text(text)


def build_sim(jobs, targets):
    """Build the upstream offline simulator with its own PAL, without EAL."""
    out = OUT / 'sim'
    out.mkdir(exist_ok=True)
    # The simulator uses zmq_stub.c. Use the bundled portable 4.x API header
    # matching those stubs; the aarch64 directory still has the 3.x header.
    inc = ('macos/include src/pal/linux src/pal/common src src/utils src/rpc-server '
           'src/hdrh src/stx src/stx/common src/stx/common/rx src/44bsd/netinet '
           'external_libs/json external_libs/md5 external_libs/zmq/x86_64/include '
           'external_libs/yaml-cpp/include external_libs/valijson/include')
    flags = ['-iquoteexternal_libs/bpf'] + ['-I' + d for d in inc.split()]
    flags += ['-DWIN_UCODE_SIM', '-DTREX_SIM', '-DGTEST_USE_OWN_TR1_TUPLE=1', '-D_BYTE_ORDER', '-D_LITTLE_ENDIAN',
              '-DLINUX', '-include', 'trex_darwin.h', '-g', '-fno-strict-aliasing',
              '-Wno-deprecated-declarations', '-Wno-missing-field-initializers']
    lines = ['builddir = macos/build/sim', 'flags = ' + shlex.join(flags),
             'rule compile', '  command = $cc $flags $opt -MMD -MF $out.d -c $in -o $out',
             '  depfile = $out.d', '  deps = gcc', '  description = CC $in',
             'rule link', '  command = clang++ $in -o $out -lz -lpcap',
             '  description = LINK $out']
    for suffix, opt in [('', '-O2'), ('-debug', '-O0 -DDEBUG -D_DEBUG -DSTILE_CPP_ASSERT -DSTILE_SHIM_ASSERT')]:
        objects = []
        for source in sources(sim=True):
            obj = f'macos/build/sim/obj{suffix}/{source}.o'
            objects.append(obj)
            cc = 'clang -std=gnu11' if source.suffix == '.c' else 'clang++ -std=gnu++14'
            lines += [f'build {obj}: compile {source}', f'  cc = {cc}', f'  opt = {opt}']
        lines += [f'build macos/build/bp-sim-64{suffix}: link ' + ' '.join(objects),
                  f'build bp-sim{suffix}: phony macos/build/bp-sim-64{suffix}']
    lines += ['default bp-sim bp-sim-debug']
    ninja = out / 'build.ninja'
    write_if_changed(ninja, '\n'.join(lines) + '\n')
    return subprocess.call(['ninja', '-f', ninja, *jobs, *targets])


def build_emu():
    """Build the upstream Go workspace and generate its revision metadata."""
    src = Path(os.getenv('TREX_EMU_SOURCE', ROOT.parent / 'trex-emu-macos')).resolve()
    go = os.getenv('GO') or shutil.which('go') or str(OUT / 'tools/go/bin/go')
    if not (src / 'go.work').is_file() or not shutil.which(go):
        raise SystemExit('Set TREX_EMU_SOURCE and install Go; see macos/README.md.')
    zmq = zmq_prefix()
    env = os.environ.copy()
    env['PKG_CONFIG_PATH'] = os.pathsep.join(filter(None, (
        str(zmq / 'lib/pkgconfig'), env.get('PKG_CONFIG_PATH'))))
    (src / 'src/emu/version').mkdir(exist_ok=True)
    subprocess.run(['bash', 'version', 'update'], cwd=src / 'scripts', check=True)
    return subprocess.call([go, 'build', '-ldflags', f'-r {zmq}/lib',
                            '-o', OUT / 'trex-emu', './src/cmd/trex-emu.go'], cwd=src, env=env)


def zmq_prefix():
    prefixes = [Path('/opt/homebrew/opt/zeromq'), Path('/opt/homebrew/anaconda3'), Path('/usr/local')]
    if 'ZMQ_PREFIX' in os.environ:
        prefixes = [Path(os.environ['ZMQ_PREFIX']).resolve()]
    for p in prefixes:
        if (p / 'lib/libzmq.dylib').is_file() and (p / 'include/zmq.h').is_file():
            return p
    raise SystemExit('Set ZMQ_PREFIX to a native libzmq installation.')


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False,
                                     epilog='Pass check for loopback tests. Other arguments go to Ninja.')
    parser.add_argument('--build-dpdk', action='store_true', help='configure and build the combined Darwin DPDK')
    target = parser.add_mutually_exclusive_group()
    target.add_argument('--sim', action='store_true', help='build offline bp-sim release and debug executables')
    target.add_argument('--emu', action='store_true', help='build the standalone Go EMU server')
    parser.add_argument('-j', type=int, help='parallel jobs for both builds')
    args, ninja_args = parser.parse_known_args()
    jobs = [] if args.j is None else [f'-j{args.j}']
    os.chdir(ROOT)
    OUT.mkdir(parents=True, exist_ok=True)
    if args.sim:
        if args.build_dpdk:
            parser.error('--sim builds only the offline simulators')
        return build_sim(jobs, ninja_args)
    if args.emu:
        if ninja_args or args.build_dpdk:
            parser.error('--emu builds the Go server only')
        return build_emu()
    include, libs = mlx5_sdk()
    if args.build_dpdk:
        build_dpdk(jobs, include, libs)
    flags, archives = dpdk_flags()
    check_mlx5_header(include)
    zmq = zmq_prefix()
    sha = subprocess.check_output(['git', 'rev-parse', 'HEAD'], text=True).strip()
    version = (ROOT / 'VERSION').read_text().strip()
    write_if_changed(OUT / 'trex_version.h', f'''#pragma once
#define VERSION_USER "macOS"
#define VERSION_GIT_SHA "{sha}"
#define VERSION_BUILD_NUM "{version}"
#define VERSION_UIID "{sha}"
static inline const char *get_build_date(void) {{ return __DATE__; }}
static inline const char *get_build_time(void) {{ return __TIME__; }}
''')
    inc = ('macos/build macos/include src src/drivers src/pal/common src/pal/linux_dpdk src/44bsd/netinet '
           'src/stx src/stx/common src/utils src/hdrh external_libs/yaml-cpp/include '
           'external_libs/json external_libs/md5 '
           'external_libs/valijson/include')
    flags += ['-iquoteexternal_libs/bpf'] + ['-I' + d for d in inc.split()]
    flags += ['-idirafter', str(zmq / 'include')]
    flags += ['-D' + d for d in ('WIN_UCODE_SIM', '_BYTE_ORDER', '_LITTLE_ENDIAN', 'LINUX',
                                 'RTE_DPDK', 'DPDK_NEW_MEMORY', 'ALLOW_INTERNAL_API',
                                 'ALLOW_EXPERIMENTAL_API')]
    flags += ['-include', 'trex_darwin.h', '-g', '-O1', '-Wno-deprecated-declarations', '-Wno-missing-field-initializers',
              '-Wno-unused-result', '-fno-strict-aliasing']
    ldflags = [f'-Wl,-force_load,{p}' for p in archives]
    # Avoid resolving libc++ or zlib from the ZeroMQ prefix.
    ldflags += [str(lib) for lib in libs]
    ldflags += ['-framework', 'IOKit', '-framework', 'CoreFoundation', '-lpcap', '-lz',
                f'-Wl,-rpath,{zmq}/lib', str(zmq / 'lib/libzmq.dylib')]
    lines = ['builddir = macos/build', 'flags = ' + shlex.join(flags),
             'rule compile', '  command = $cc $flags -MMD -MF $out.d -c $in -o $out',
             '  depfile = $out.d', '  deps = gcc', '  description = CC $in',
             'rule link', '  command = clang++ $in -o $out $extra_ldflags ' + shlex.join(ldflags),
             '  description = LINK $out']
    objects = []
    pcap = Path('macos/trex_darwin_pcap.cpp')
    for source in [*sources(), Path('macos/trex_darwin_routes.cpp'), pcap]:
        obj = f'macos/build/{source}.o'
        objects.append(obj)
        cc = 'clang++ -std=gnu++14' if source.suffix == '.cpp' else 'clang -std=gnu11'
        lines += [f'build {obj}: compile {source}', f'  cc = {cc}']
    deps = ' '.join(str(p).replace(' ', '$ ') for p in archives + libs + [zmq / 'lib/libzmq.dylib'])
    python = shlex.quote(os.getenv('TREX_PYTHON', '.venv/bin/python'))
    # Only the platform test needs the virtual RSS device.
    null_pmd = DPDK / 'drivers/librte_net_null.a'
    lines += ['build macos/build/t-rex-64: link ' + ' '.join(objects) + ' | ' + deps,
              'default macos/build/t-rex-64',
              'build macos/build/check_platform.o: compile macos/check_platform.cpp',
              '  cc = clang++ -std=gnu++14',
              'build macos/build/check_platform: link macos/build/check_platform.o '
              f'macos/build/{pcap}.o macos/build/src/pal/linux_dpdk/mbuf.cpp.o | '
              + deps + ' ' + str(null_pmd).replace(' ', '$ '),
              '  extra_ldflags = ' + shlex.quote(f'-Wl,-force_load,{null_pmd}'),
              'rule check',
              '  command = macos/build/check_platform && ' + python + ' macos/smoke.py',
              '  description = CHECK macOS platform, STL, STF and ASTF loopback',
              'build check: check macos/build/t-rex-64 macos/build/check_platform']
    write_if_changed(OUT / 'build.ninja', '\n'.join(lines) + '\n')
    return subprocess.call(['ninja', '-f', 'macos/build/build.ninja', *jobs, *ninja_args])


if __name__ == '__main__':
    sys.exit(main())
