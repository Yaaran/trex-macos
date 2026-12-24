
import threading
import tempfile
import errno
import io
import select
import shutil
import shlex
import subprocess
import base64
import os
import sys
import time

import zmq
import socket

from scapy.layers.l2 import Ether

from ..common.trex_types import *
from ..common.trex_exceptions import TRexError, TRexConsoleNoAction

from ..utils import parsing_opts, text_tables
from ..utils.common import sec_split_usec, bitfield_to_str
from ..utils.text_opts import format_text, format_num

from scapy.all import RawPcapWriter

# defines a generic monitor writer
class CaptureMonitorWriter(object):

    def deinit(self):
        # by default - nothing to deinit
        pass
        
    def handle_pkts (self, pkts):
        raise NotImplementedError
        
    def periodic_check (self):
        # by default - nothing to check
        pass
        
   
# a stdout monitor
class CaptureMonitorWriterStdout(CaptureMonitorWriter):
    def __init__ (self, logger, is_brief, start_ts):
        self.logger      = logger
        self.is_brief    = is_brief
        self.start_ts    = start_ts
        
        # unicode arrows
        self.RX_ARROW = u'\u25c0\u2500\u2500'
        self.TX_ARROW = u'\u2500\u2500\u25b6'
        
        # decode issues with Python 2
        if sys.version_info < (3,0):
            self.RX_ARROW = self.RX_ARROW.encode('utf-8')
            self.TX_ARROW = self.TX_ARROW.encode('utf-8')


        self.logger.pre_cmd("Starting stdout capture monitor - verbose: '{0}'".format('low' if self.is_brief else 'high'))
        self.logger.post_cmd(RC_OK())
        
        self.logger.info(format_text("\n*** use 'capture monitor stop' to abort capturing... ***\n", 'bold')) 
        
 
        
    def get_scapy_name (self, pkt_scapy):
        layer = pkt_scapy
        while layer.payload and layer.payload.name not in('Padding', 'Raw'):
            layer = layer.payload
        
        return layer.name
        
                
    def format_origin (self, origin):
        if origin == 'RX':
            return '{0} {1}'.format(self.RX_ARROW, 'RX')
        elif origin == 'TX':
            return '{0} {1}'.format(self.TX_ARROW, 'TX')
        else:
            return '{0}'.format(origin)
            
        
    def __handle_pkt (self, pkt):
        pkt_bin = base64.b64decode(pkt['binary'])

        pkt_scapy = Ether(pkt_bin)
        self.logger.info(format_text('\n\n#{} Port: {} {}\n'.format(pkt['index'], pkt['port'], self.format_origin(pkt['origin'])), 'bold', ''))
        self.logger.info(format_text('    Type: {}, Size: {} B, TS: {:.2f} [sec]\n'.format(self.get_scapy_name(pkt_scapy), len(pkt_bin), pkt['ts'] - self.start_ts), 'bold'))

        if self.is_brief:
            self.logger.info('    {0}'.format(pkt_scapy.command()))
        else:
            pkt_scapy.show(label_lvl = '    ')
            self.logger.info('')

        return len(pkt_bin)


    def handle_pkts (self, pkts):
        try:
            byte_count = 0
            for pkt in pkts:
                byte_count += self.__handle_pkt(pkt)

            return byte_count

        finally:
            # make sure to restore the logger
            self.logger.prompt_redraw()

    
# a file monitor
class CaptureMonitorWriterFile(CaptureMonitorWriter):
    def __init__ (self, logger, filename, server, port):
        self.logger = logger
        self.filename = filename
        self.context = self.socket = self.fileout = None

        self.logger.pre_cmd("Starting file capture monitor - '{0}'".format(filename))

        try:
            # Ask the kernel for the source address toward this TRex server
            # without sending a datagram. Local engines stay on loopback.
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as route:
                route.connect((server, port))
                host_ip = route.getsockname()[0]

            self.context = zmq.Context()
            self.socket = self.context.socket(zmq.PAIR)
            self.socket.linger = 0
            self.socket.bind('tcp://%s:*' % host_ip)
            cap_fmt = 'pcapng' if filename.lower().endswith('.pcapng') else 'pcap'
            self.endpoint = self.socket.getsockopt_string(zmq.LAST_ENDPOINT) + '?' + cap_fmt

        except (OSError, zmq.ZMQError) as e:
            self.deinit()
            self.logger.post_cmd(RC_ERR(""))
            raise TRexError("failed to init file monitor {0}\n{1}".format(filename, str(e)))

    def open(self):
        # Don't truncate a file if the server rejects the filter or ports.
        try:
            self.fileout = open(self.filename, "wb")
        except OSError as e:
            self.logger.post_cmd(RC_ERR(""))
            raise TRexError("Could not open capture file: %s" % e)
        self.logger.post_cmd(RC_OK())
        self.logger.info(format_text("\n*** use 'capture monitor stop' to abort capturing... ***\n", 'bold'))


    def deinit (self):
        try:
            if self.fileout:
                self.fileout.close()
                self.fileout = None

        finally:
            if self.context is not None:
                self.context.destroy(linger=0)
                self.context = self.socket = None


    def fetch_pkts (self, limit = 100):
        pkts = []

        try:
            while len(pkts) < limit:
                pkt = self.socket.recv(zmq.NOBLOCK)
                pkts.append(pkt)

        except zmq.Again:
            pass

        return pkts

    def drain(self, received, expected):
        # The last block can arrive after the stop RPC on the other socket.
        # Older servers don't report the serialized size; wait for idle there.
        deadline = time.monotonic() + 2
        while expected is None or received < expected:
            if self.socket.poll(100, zmq.POLLIN):
                received += self.handle_pkts(self.fetch_pkts())
            elif expected is None:
                return
            if time.monotonic() >= deadline:
                break
        if received != expected:
            if expected is None:
                raise TRexError('Timed out draining the capture monitor')
            raise TRexError('Capture file received %d of %d bytes' % (received, expected))


    def handle_pkts (self, pkts):
        byte_count = 0

        try:
            for pkt in pkts:
                self.fileout.write(pkt)
                byte_count += len(pkt)

        except Exception as e:
            raise TRexError('fail to write packets to file: {}'.format(str(e)))

        return byte_count


class _CapturePipe(io.FileIO):
    """Scapy expects each write to complete, even on a nonblocking FIFO."""
    WRITE_TIMEOUT = 3.0

    def write(self, data):
        remaining = memoryview(data)
        deadline = time.monotonic() + self.WRITE_TIMEOUT
        while remaining:
            written = super().write(remaining)
            if written:
                remaining = remaining[written:]
                continue
            timeout = deadline - time.monotonic()
            if timeout <= 0:
                raise TimeoutError('Timed out writing to the Wireshark pipe')
            poll = select.poll()
            poll.register(self.fileno(), select.POLLOUT)
            poll.poll(max(1, int(timeout * 1000)))
        return len(data)


# a pipe based monitor
class CaptureMonitorWriterPipe(CaptureMonitorWriter):
    CONNECT_TIMEOUT = 30.0

    def __init__ (self, logger, start_ts):
        
        self.logger    = logger
        self.writer    = None
        self.start_ts  = start_ts

        self.pipe_dir = tempfile.TemporaryDirectory(prefix='trex-capture-')
        self.fifo_name = os.path.join(self.pipe_dir.name, 'monitor.pcap')
        
        self.wireshark_pid = None
        
        try:
            self.logger.pre_cmd('Starting pipe capture monitor')
            os.mkfifo(self.fifo_name, 0o600)
            self.logger.post_cmd(RC_OK())

            # try to locate wireshark on the machine
            self.wireshark_exe = self.locate_wireshark()
            
            # we found wireshark - try to launch a process
            if self.wireshark_exe:
                self.launch_wireshark()
            else:
                self.logger.info(format_text("*** Please manually run: wireshark -k -i {0} ***".format(
                    shlex.quote(self.fifo_name)), 'bold'))

            self.logger.pre_cmd("Waiting for Wireshark pipe connection")
            self.writer = RawPcapWriter(self._open_pipe(), linktype=1, sync=True)
            self.writer._write_header(None)
            self.logger.post_cmd(RC_OK())
            
            self.logger.info(format_text('\n*** Capture monitoring started ***\n', 'bold'))
            
            self.poll = select.poll()
            self.poll.register(self.writer.fileno(), select.POLLERR | select.POLLHUP)
            if self.wireshark_pid is not None:
                # Keep a connected GUI open for inspection after capture stops.
                threading.Thread(target=self.wireshark_pid.wait, daemon=True).start()

        except BaseException as e:
            self.deinit()
            child = self.wireshark_pid
            if child is not None and child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()
            self.logger.post_cmd(RC_ERR(""))
            if isinstance(e, KeyboardInterrupt):
                raise TRexError("Wireshark pipe monitor aborted")
            if isinstance(e, OSError):
                raise TRexError("Could not start Wireshark pipe: {0}".format(e))
            raise

    def _open_pipe(self):
        deadline = time.monotonic() + self.CONNECT_TIMEOUT
        while True:
            if self.wireshark_pid is not None:
                rc = self.wireshark_pid.poll()
                if rc is not None:
                    raise TRexError('Wireshark exited before connecting to the pipe (status %d)' % rc)
            try:
                return _CapturePipe(self.fifo_name, 'wb', opener=lambda path, flags:
                                    os.open(path, os.O_WRONLY | os.O_NONBLOCK))
            except OSError as e:
                if e.errno != errno.ENXIO:
                    raise
            if time.monotonic() >= deadline:
                raise TRexError('Timed out waiting for a Wireshark pipe reader')
            time.sleep(.05)

    def locate_wireshark (self):
        self.logger.pre_cmd('Trying to locate Wireshark')
        configured = os.environ.get('TREX_WIRESHARK')
        candidates = [configured] if configured else [shutil.which('wireshark')]
        if sys.platform == 'darwin' and not configured:
            candidates.extend(['/Applications/Wireshark.app', '~/Applications/Wireshark.app'])
        for path in candidates:
            if not path:
                continue
            path = os.path.realpath(os.path.expanduser(path))
            if path.endswith('.app'):
                path = os.path.join(path, 'Contents', 'MacOS', 'Wireshark')
            dumpcap = os.path.join(os.path.dirname(path), 'dumpcap')
            if all(os.path.isfile(p) and os.access(p, os.X_OK) for p in (path, dumpcap)):
                self.logger.post_cmd(RC_OK())
                return path
        if configured:
            raise TRexError('TREX_WIRESHARK must point to Wireshark.app or an executable beside dumpcap')
        self.logger.post_cmd(RC_ERR())
        return None

    def launch_wireshark (self):
        cmd = [self.wireshark_exe, '-k', '-i', self.fifo_name]
        self.logger.pre_cmd("Launching '{0}'".format(shlex.join(cmd)))
        self.wireshark_pid = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                             stdin=subprocess.DEVNULL, start_new_session=True)
        self.logger.post_cmd(RC_OK())
            
        
    def deinit (self):
        try:
            if self.writer:
                self.writer.close()
                self.writer = None
        except OSError:
            pass
        finally:
            self.pipe_dir.cleanup()
            

       
    def periodic_check (self):
        self.check_pipe()
        
        
    def check_pipe (self):
        if self.poll.poll(0):
            raise TRexError('pipe has been disconnected')
        if sys.platform == 'darwin':
            # macOS can keep reporting a disconnected FIFO as writable.
            # A zero-byte write reports EPIPE without changing the PCAP.
            try:
                os.write(self.writer.fileno(), b'')
            except BrokenPipeError:
                raise TRexError('pipe has been disconnected')
        
        
    def handle_pkts (self, pkts):
        # first check the pipe is alive
        self.check_pipe()

        return self.handle_pkts_internal(pkts)
            
        
    def handle_pkts_internal (self, pkts, decoded=False):
        
        byte_count = 0
        
        for pkt in pkts:
            pkt_bin = pkt['binary'] if decoded else base64.b64decode(pkt['binary'])
            ts_sec, ts_usec = sec_split_usec(pkt['ts'] - self.start_ts)
            
            try:
                self.writer._write_packet(pkt_bin, sec=ts_sec, usec=ts_usec, wirelen=pkt.get('wirelen'))
            except Exception as e:
                raise TRexError('fail to write packets to pipe: {}'.format(str(e)))
                
            byte_count += len(pkt_bin)
               
        return byte_count
        
        
# capture monitor - a live capture
class CaptureMonitor(object):
    def __init__ (self, client, cmd_lock, tx_port_list, rx_port_list, rate_pps, mon_type, bpf_filter, snaplen):
        self.client      = client
        self.logger      = client.logger
        self.cmd_lock    = cmd_lock
        
        self.t           = None
        self.writer      = None
        self.capture_id  = None
        self.endpoint    = None
        self.error       = None
        self.pkt_count   = 0
        self.byte_count  = 0
        
        self.tx_port_list = tx_port_list
        self.rx_port_list = rx_port_list
        self.rate_pps     = rate_pps
        self.mon_type     = mon_type
        self.bpf_filter   = bpf_filter
        self.snaplen      = snaplen
        
        # try to launch
        try:
            self.__start()
        except BaseException:
            # A writer can fail after the server has allocated a capture ID.
            self.__finish(flush=False)
            raise
            
            
    def __start (self):
        # 'file:' type will use ZMQ endpoint
        if self.mon_type.startswith('file:'):
            output_filename = self.mon_type[len('file:'):]
            self.writer = CaptureMonitorWriterFile(self.logger, output_filename,
                                                   self.client.ctx.server, self.client.ctx.sync_port)

            self.rate_pps = 0
            self.endpoint = self.writer.endpoint
            self.cmd_lock = None

        # create a capture on the server
        with self.logger.supress():
            data = self.client.start_capture(self.tx_port_list,
                                             self.rx_port_list,
                                             limit = self.rate_pps,
                                             mode = 'cyclic',
                                             endpoint = self.endpoint,
                                             snaplen = self.snaplen,
                                             bpf_filter = self.bpf_filter)

        self.capture_id = data['id']
        start_ts        = data['ts']
        

        # create a writer
        if self.writer:
            self.writer.open()
        elif self.mon_type == 'compact':
            self.writer = CaptureMonitorWriterStdout(self.logger, True, start_ts)
        elif self.mon_type == 'verbose':
            self.writer = CaptureMonitorWriterStdout(self.logger, False, start_ts)
        elif self.mon_type == 'pipe':
            self.writer = CaptureMonitorWriterPipe(self.logger, start_ts)
        else:
            raise TRexError('Internal error: unknown writer type')

        # start the fetching thread
        self.t = threading.Thread(target=self.__thread_cb, daemon=True)
        self.active = True
        self.t.start()
  
            
    def __finish(self, flush):
        try:
            if self.capture_id is not None:
                # The callback runs after the server stops accepting packets
                # and flushes its buffers, before the capture ID is removed.
                status = {}
                def on_flush(endpoint):
                    status.update(self.client.get_capture_status()[self.capture_id])

                streaming = flush and self.endpoint
                # On an orderly stop, collect any FIFO packets still waiting
                # for the next fetch. stop_capture returns decoded bytes.
                remaining = [] if flush and self.mon_type == 'pipe' and not self.active else None
                with self.logger.supress():
                    self.client.stop_capture(self.capture_id, output=remaining,
                                             endpoint_cb=on_flush if streaming else None)
                if streaming:
                    self.writer.drain(self.byte_count, status.get('stream_bytes'))
                elif remaining:
                    self.byte_count += self.writer.handle_pkts_internal(remaining, decoded=True)
                    self.pkt_count += len(remaining)
        finally:
            if self.writer:
                self.writer.deinit()
                self.writer = None

    # user call for stop (adds log)
    def stop (self):
        self.logger.pre_cmd("Stopping capture monitor")
        self.active = False
        self.t.join()
        self.logger.post_cmd(RC_ERR(self.error) if self.error else RC_OK())


    def get_mon_row (self, status):
            
        return [self.capture_id,
                format_text('ACTIVE' if self.t.is_alive() else 'DEAD', 'bold'),
                format_num(status['matched'], compact = False),
                status['fetched'] if self.endpoint else self.pkt_count,
                format_num(self.byte_count, suffix = 'B'),
                ', '.join([str(x) for x in self.tx_port_list] if self.tx_port_list else '-'),
                ', '.join([str(x) for x in self.rx_port_list] if self.rx_port_list else '-'),
                self.bpf_filter or '-',
                ]
        

    def is_active (self):
        return self.active


    def get_capture_id (self):
        return self.capture_id
        

    # sleeps with high freq checks for active
    def __sleep (self):
        for _ in range(1 if self.mon_type == 'pipe' else 5):
            if not self.active:
                return False
                
            time.sleep(0.1)
            
        return True
            
    def __lock (self):
        if not self.cmd_lock:
            return self.active

        while True:
            rc = self.cmd_lock.acquire(False)
            if rc:
                return True
                
            if not self.active:
                return False
            time.sleep(0.1)
        
    def __unlock (self):
        if not self.cmd_lock:
            return

        self.cmd_lock.release()
        
    
    def __thread_cb (self):
        try:
            try:
                self.__thread_main_loop()
            finally:
                self.__finish(flush=True)
        except Exception as e:
            self.error = e.brief() if isinstance(e, TRexError) else str(e)
            self.logger.error(format_text("\nCapture monitor stopped: %s\n" % self.error, 'bold'))
            self.logger.prompt_redraw()
        finally:
            self.active = False
            
            
    def __thread_main_loop (self):
        while self.active:
            
            # sleep - if interrupt by graceful shutdown - go out
            if not self.endpoint and not self.__sleep():
                return
            
            # check that the writer is ok
            self.writer.periodic_check()

            # try to lock - if interrupt by graceful shutdown - go out
            if not self.__lock():
                return
                
            try:
                if not self.client.is_connected():
                    raise TRexError('client has been disconnected')
                    
                if not self.endpoint:
                    # Keep stdout readable, but drain the whole cyclic buffer
                    # on each Wireshark poll to avoid dropping ordinary bursts.
                    limit = self.rate_pps if self.mon_type == 'pipe' else 10
                    rc = self.client._transmit("capture", params={'command': 'fetch', 'capture_id': self.capture_id,
                                                                  'pkt_limit': limit, 'snaplen': self.snaplen or 0})
                    if not rc:
                        raise TRexError(rc)

                    pkts = rc.data()['pkts']
                else:
                    pkts = self.writer.fetch_pkts()
                    if not pkts:
                        time.sleep(0.1)

            finally:
                self.__unlock()
                

            # no packets - skip
            if not pkts:
                continue
            
            byte_count = self.writer.handle_pkts(pkts)
            
            self.pkt_count  += len(pkts)
            self.byte_count += byte_count





# main class
class CaptureManager(object):
    def __init__ (self, client, cmd_lock):
        self.c          = client
        self.cmd_lock   = cmd_lock
        self.logger     = client.logger
        self.monitor    = None
        
        # install parsers
        
        self.parser = parsing_opts.gen_parser(client, "capture", self.parse_line_internal.__doc__)
        self.subparsers = self.parser.add_subparsers(title = "commands", dest="commands")

        self.install_record_parser()
        self.install_monitor_parser()
        
        # show
        self.show_parser = self.subparsers.add_parser('show', help = "show all active captures")
     
        # reset
        self.clear_parser = self.subparsers.add_parser('clear', help = "remove all active captures")
       
        # register handlers
        self.cmds = {'record': self.parse_record, 'monitor' : self.parse_monitor, 'clear': self.parse_clear, 'show' : self.parse_show} 
        
        
    def install_record_parser (self):
        # recording
        self.record_parser = self.subparsers.add_parser('record', help = "PCAP recording")
        record_sub = self.record_parser.add_subparsers(title = 'commands', dest = 'record_cmd')
        self.record_start_parser = record_sub.add_parser('start', help = "starts a new buffered capture")
        self.record_stop_parser  = record_sub.add_parser('stop', help = "stops an active buffered capture")

        # start
        self.record_start_parser.add_arg_list(parsing_opts.TX_PORT_LIST,
                                              parsing_opts.RX_PORT_LIST,
                                              parsing_opts.LIMIT,
                                              parsing_opts.BPF_FILTER,
                                              parsing_opts.SNAPLEN,
                                              parsing_opts.ENDPOINT)

        # stop
        self.record_stop_parser.add_arg_list(parsing_opts.CAPTURE_ID,
                                             parsing_opts.OUTPUT_FILENAME)

        
        
    def install_monitor_parser (self):
        # monitor
        self.monitor_parser = self.subparsers.add_parser('monitor', help = 'live monitoring')
        monitor_sub = self.monitor_parser.add_subparsers(title = 'commands', dest = 'mon_cmd')
        self.monitor_start_parser = monitor_sub.add_parser('start', help = 'starts a monitor')
        self.monitor_stop_parser  = monitor_sub.add_parser('stop', help = 'stops an active monitor')

        self.monitor_start_parser.add_arg_list(parsing_opts.TX_PORT_LIST,
                                               parsing_opts.RX_PORT_LIST,
                                               parsing_opts.MONITOR_TYPE,
                                               parsing_opts.BPF_FILTER,
                                               parsing_opts.SNAPLEN,
                                               parsing_opts.OUTPUT_FILENAME)

        
        
    def stop (self):
        if self.monitor:
            self.monitor.stop()
            error = self.monitor.error
            self.monitor = None
            return error

        
    # main entry point for parsing commands from console
    def parse_line (self, line):
        try:
            self.parse_line_internal(line)

        except TRexConsoleNoAction:
            return

        except TRexError as e:
            self.logger.error("\nAction has failed with the following error:\n\n" + format_text(e.brief() + "\n", 'bold'))
            return RC_ERR(e.brief())


    def parse_line_internal (self, line):
        '''Manage PCAP recorders'''

        # default
        if not line:
            line = "show"

        try:
            args = shlex.split(line)
        except ValueError as e:
            raise TRexError(str(e))
        opts = self.parser.parse_args(args)

        # call the handler
        self.cmds[opts.commands](opts)


    # record methods
    def parse_record (self, opts):
        if opts.record_cmd == 'start':
            self.parse_record_start(opts)
        elif opts.record_cmd == 'stop':
            self.parse_record_stop(opts)
        else:
            raise TRexError("Expected 'capture record start' or 'capture record stop'")
            
            
    def parse_record_start (self, opts):
        if not opts.tx_port_list and not opts.rx_port_list:
            raise TRexError('please provide either --tx or --rx')

        rc = self.c.start_capture(opts.tx_port_list, opts.rx_port_list, opts.limit, mode = 'fixed', bpf_filter = opts.filter, endpoint = opts.endpoint, snaplen = opts.snaplen)
        
        self.logger.info(format_text("*** Capturing ID is set to '{0}' ***".format(rc['id']), 'bold'))
        target = opts.endpoint.partition('?')[0]
        save = ' -o <output file>' if not target or target.endswith('/') else ''
        self.logger.info(format_text("*** Please call 'capture record stop --id {0}{1}' when done ***\n".format(rc['id'], save), 'bold'))

        
    def parse_record_stop (self, opts):
        captures = self.c.get_capture_status()
        
        if self.monitor and (opts.capture_id == self.monitor.get_capture_id()):
            raise TRexError("'{0}' is a monitor, please use 'capture monitor stop'".format(opts.capture_id))
            
        if opts.capture_id not in captures:
            raise TRexError("'{0}' is not an active capture ID".format(opts.capture_id))

        output = opts.output_filename
        endpoint = captures[opts.capture_id].get('endpoint')
        if output is not None and endpoint and not endpoint.startswith('file:///'):
            raise TRexError('The capture is streaming to a socket; omit -o when stopping it')
        if output is None and endpoint:
            output = []  # wait for the endpoint to finish writing
        self.c.stop_capture(opts.capture_id, output)

            
    # monitor methods
    def parse_monitor (self, opts):
        if opts.mon_cmd == 'start':
            self.parse_monitor_start(opts)
        elif opts.mon_cmd == 'stop':
            self.parse_monitor_stop(opts)
        else:
            raise TRexError("Expected 'capture monitor start' or 'capture monitor stop'")
            
            
    def parse_monitor_start (self, opts):
        mon_type = 'compact'
        
        if opts.verbose:
            mon_type = 'verbose'
        elif opts.pipe:
            mon_type = 'pipe'
        elif opts.output_filename:
            mon_type = 'file' + ':' + opts.output_filename
            
        if not opts.tx_port_list and not opts.rx_port_list:
            raise TRexError('please provide either --tx or --rx')
        
        if self.monitor:
            if self.monitor.is_active():
                self.logger.info(format_text('*** Stopping old monitor to open new one. ***', 'bold'))
            self.parse_monitor_stop(opts)
            
        self.monitor = CaptureMonitor(self.c, self.cmd_lock, opts.tx_port_list, opts.rx_port_list, 100, mon_type, opts.filter, opts.snaplen)
        
    
    def parse_monitor_stop (self, opts):
        error = self.stop()
        if error:
            raise TRexError(error)
            
        
    def parse_clear (self, opts):
        error = self.stop()
        self.c.remove_all_captures()
        if error:
            raise TRexError(error)
        
        
        
    def parse_show (self, opts):
        data = self.c.get_capture_status()

        # captures
        cap_table = text_tables.TRexTextTable()
        cap_table.set_cols_align(["c"] * 8)
        cap_table.set_cols_width([15] * 8)

        # monitor
        mon_table = text_tables.TRexTextTable()
        mon_table.set_cols_align(["c"] * 8)
        mon_table.set_cols_width([15] * 8)

        for capture_id, elem in data.items():

            if self.monitor and (self.monitor.get_capture_id() == capture_id):
                row = self.monitor.get_mon_row(elem)
                mon_table.add_rows([row], header=False)

            else:
                row = [capture_id,
                       format_text(elem['state'], 'bold'),
                       format_num(elem['matched'], compact = False),
                       '[{0}/{1}]'.format(elem['count'], elem['limit']),
                       format_num(elem['bytes'], suffix = 'B'),
                       bitfield_to_str(elem['filter']['tx']),
                       bitfield_to_str(elem['filter']['rx']),
                       elem['filter']['bpf'] or '-']

                cap_table.add_rows([row], header=False)

        cap_table.header(['ID', 'Status', 'Matched', 'Packets', 'Bytes', 'TX Ports', 'RX Ports', 'BPF Filter'])
        mon_table.header(['ID', 'Status', 'Matched', 'Packets Seen', 'Bytes Seen', 'TX Ports', 'RX Ports', 'BPF Filter'])

        if cap_table._rows:
            text_tables.print_table_with_header(cap_table, '\nActive Recorders')

        if mon_table._rows:
            text_tables.print_table_with_header(mon_table, '\nActive Monitor')


