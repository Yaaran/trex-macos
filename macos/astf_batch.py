"""Convert a batch profile with TRex's Python API, then exec the native engine."""

import os
from pathlib import Path
import sys
import tempfile


def main(argv):
    if '--astf' not in argv or argv.count('-f') != 1 or argv.count('-t') > 1 or argv[-1] in ('-t', '-f'):
        os.execv(argv[0], argv)  # let the engine diagnose malformed arguments
    index = argv.index('-f') + 1
    profile = Path(argv[index])
    if profile.suffix == '.json':
        if '-t' in argv:
            sys.exit('-t requires a Python ASTF profile')
        os.execv(argv[0], argv)
    if profile.suffix != '.py':
        sys.exit('Expected a .py or .json ASTF profile')

    from trex.astf.trex_astf_profile import ASTFProfile
    from trex.utils.parsing_opts import decode_tunables

    try:
        options = decode_tunables(argv[argv.index('-t') + 1]) if '-t' in argv else {}
        data = ASTFProfile.load(str(profile.resolve()), **options)
        if data is None:
            sys.exit('Invalid ASTF profile arguments')
        encoded = data.to_json_str()
    except Exception as exc:
        sys.exit(f'Cannot load ASTF profile {profile}: {exc}')

    # No shared /tmp name, cleanup trap or parent process. The descriptor
    # survives exec, and the file disappears when the engine closes it.
    with tempfile.TemporaryFile(mode='w+', encoding='utf-8') as stream:
        stream.write(encoded)
        stream.seek(0)
        os.set_inheritable(stream.fileno(), True)
        argv[index] = f'/dev/fd/{stream.fileno()}'
        print(f'Using ASTF profile {profile}', flush=True)
        os.execv(argv[0], argv)


if __name__ == '__main__':
    main(sys.argv[1:])
