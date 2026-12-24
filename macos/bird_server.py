"""Run TRex's PyBird RPC server next to the supervised Darwin BIRD daemon."""

from argparse import Namespace
import os
from pathlib import Path
import re
import signal
import sys

from trex.pybird_server.pybird import PyBird
from trex.pybird_server.pybird_zmq_server import BirdServer


class LocalBird(PyBird):
    def __init__(self):
        super().__init__(socket_file='bird.ctl', config_file='bird.conf')
        self.initial_config = self.get_config()

    def set_empty_config(self):
        return self.set_config(self.initial_config)

    def set_config(self, data):
        if isinstance(data, bytes):
            data = data.decode('utf-8')
        # BIRD runs in the host network stack. Keep the alpha self-contained:
        # no external configs, route exporters, additional control sockets or
        # file sinks. Conservatively reject reserved words even in comments.
        blocked = re.search(r'\b(include|kernel|vpp|cli|log|mrtdump|mrt)\b', data, re.I)
        if blocked:
            raise ValueError('Unsupported in local BIRD configurations: ' + blocked.group())
        if '\0' in data:
            raise ValueError('NUL in BIRD configuration')

        # ZMQ REP serializes updates. The candidate lives in the same private
        # directory as bird.conf; publish it only once BIRD accepts the change.
        candidate = Path('candidate.conf')
        try:
            candidate.write_text(data, encoding='utf-8')
            self.check_config(candidate.name)
            reply = self._socket_query('configure "%s"' % candidate.name)
            self._parse_configure(reply)
            candidate.replace(self.config_file)
        finally:
            candidate.unlink(missing_ok=True)
        return 'Configured successfully'


def main(port):
    if sys.platform != 'darwin' or os.geteuid() == 0 or Path.cwd().stat().st_mode & 0o077:
        sys.exit('PyBird requires an unprivileged macOS process in a private directory')
    os.umask(0o077)
    bird = LocalBird()
    status = bird.get_bird_status()
    if not status.get('router_id'):
        sys.exit('No router ID in BIRD status')
    server = BirdServer(Namespace(log=False, verbose=False), port, pybird=bird)
    # services.py owns shutdown of both processes.
    del server.connection_methods['shut_down']
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    print(f"BIRD {status['version']}: PyBird listening on 127.0.0.1:{port}", flush=True)
    server.start()


if __name__ == '__main__':
    main(int(sys.argv[1]))
