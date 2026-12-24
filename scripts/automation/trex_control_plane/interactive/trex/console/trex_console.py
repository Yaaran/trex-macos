#!/usr/bin/env python
# -*- coding: utf-8 -*-

"""
Dan Klein, Itay Marom
Cisco Systems, Inc.

Copyright (c) 2015-2015 Cisco Systems, Inc.
Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at
    http://www.apache.org/licenses/LICENSE-2.0
Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
"""
from __future__ import print_function

import collections
import subprocess
import cmd
import json
import argparse
import random
import string
import os
import sys
import tty, termios
from threading import Lock
from functools import wraps, partial
import threading
import atexit
import tempfile
import traceback


try:
    import gnureadline as readline
except ImportError:
    import readline


if __package__ == None:
    print("TRex console must be launched as a module")
    sys.exit(1)

from ..stl.api import *
from ..astf.api import *

from ..common.trex_client import TRexClient

from ..utils.text_opts import *
from ..utils.common import user_input, get_current_user, set_window_always_on_top
from ..utils import parsing_opts

from .trex_capture import CaptureManager
from .plugins_mngr import PluginsManager

from . import trex_tui
from .trex_console_dummy_client import ConsoleDummyClient


__version__ = "3.0"

# readline.write_history_file can fail with IOError in Python2
def write_history_file(hist_file):
    hist_end   = readline.get_current_history_length()
    hist_start = max(0, hist_end - readline.get_history_length())
    with open(hist_file, 'w') as f:
        for i in range(hist_start, hist_end):
            f.write('%s\n' % readline.get_history_item(i + 1))

def read_history_file(hist_file):
    # TRex writes plain lines, while libedit's native reader expects a
    # _HiStOrY_V2_ header and rejects even an empty TRex history.
    if 'libedit' in (readline.__doc__ or ''):
        with open(hist_file, errors='replace') as f:
            for line in f:
                command = line.rstrip('\r\n')
                if command:
                    readline.add_history(command)
    else:
        readline.read_history_file(hist_file)

# console custom logger
class ConsoleLogger(Logger):
    def __init__ (self):
        Logger.__init__(self)
        self.prompt_redraw = lambda: None
        self.tid = threading.current_thread().ident

    def _write (self, msg, newline = True):

        # if printed from another thread - handle it specifcially
        if threading.current_thread().ident != self.tid:
            self._write_async(msg, newline)
        else:
            self._write_sync(msg, newline)


    def _write_sync (self, msg, newline):

        if newline:
            print(msg)
        else:
            print(msg, end=' ')


    def _write_async (self, msg, newline):
        print('\n')
        self._write_sync(msg, newline)
        self.prompt_redraw()
        self._flush()


    def _flush (self):
        sys.stdout.flush()


class TRexGeneralCmd(cmd.Cmd):
    def __init__(self, client_mode):
        cmd.Cmd.__init__(self)

        # configure history behaviour
        self._history_file_dir = "/tmp/trex/console/"
        if sys.platform == 'darwin':
            self._history_file_dir = os.path.expanduser('~/Library/Application Support/TRex/console/')
        self._history_file = self.get_history_file_full_path(client_mode)
        readline.set_history_length(100)
        if sys.platform == 'darwin' and not sys.stdin.isatty():
            return
        # load history, if any
        self.load_console_history()
        atexit.register(self.save_console_history)


    def get_history_file_full_path(self, client_mode):
        return "{dir}{filename}_{mode}.hist".format(dir=self._history_file_dir,
                                             filename=self.get_console_identifier(),
                                             mode=client_mode)

    def load_console_history(self):
        if os.path.exists(self._history_file):
            read_history_file(self._history_file)
        return

    def save_console_history(self):
        if sys.platform == 'darwin':
            if not sys.stdin.isatty():
                return
            os.makedirs(self._history_file_dir, mode=0o700, exist_ok=True)
        elif not os.path.exists(self._history_file_dir):
            # make the directory available for every user
            try:
                original_umask = os.umask(0)
                os.makedirs(self._history_file_dir, mode = 0o777)
            finally:
                os.umask(original_umask)

            
        # os.mknod(self._history_file)
        try:
            write_history_file(self._history_file)
        except BaseException as e:
            print(bold('\nCould not save history file: %s\nError: %s\n' % (self._history_file, e)))

    def print_history (self):
        
        length = readline.get_current_history_length()

        for i in range(1, length + 1):
            cmd = readline.get_history_item(i)
            print("{:<5}   {:}".format(i, cmd))

    def get_history_item (self, index):
        length = readline.get_current_history_length()
        if index > length:
            print(format_text("please select an index between {0} and {1}".format(0, length)))
            return None

        return readline.get_history_item(index)


    def emptyline(self):
        """Called when an empty line is entered in response to the prompt.

        This overriding is such that when empty line is passed, **nothing happens**.
        """
        return

    def completenames(self, text, *ignored):
        """
        This overriding is such that a space is added to name completion.
        """
        dotext = 'do_'+text
        return [a[3:]+' ' for a in self.get_names() if a.startswith(dotext)]



# main console object
class TRexConsole(TRexGeneralCmd):
    """Trex Console"""

    def __init__(self, client, verbose = False, dummy_client = False, readonly = False):

        # cmd lock is used to make sure background job
        # of the console is not done while the user excutes commands
        self.cmd_lock = Lock()

        self.client = client
        self.verbose = verbose
        self.dummy_client = dummy_client
        self.readonly = readonly

        TRexGeneralCmd.__init__(self, client.get_mode())

        self.plugins_mngr = PluginsManager(self)
        self.batch_commands = {'plugins': self.plugins_mngr.do_plugins}

        self.intro  = "\n-=TRex Console v{ver}=-\n".format(ver=__version__)
        self.intro += "\nType 'help' or '?' for supported actions\n"

        self.terminal = None

        self.tui = trex_tui.TrexTUI(self)
        self.cap_mngr = CaptureManager(client, self.cmd_lock)
        if not dummy_client:
            self.batch_commands['capture'] = self.cap_mngr.parse_line
        self._register_commands(client.get_console_methods())
        self.postcmd(False, "")


    ################### internal section ########################

    def verify_connected(f):
        @wraps(f)
        def wrap(*args):
            inst = args[0]
            func_name = f.__name__
            if func_name.startswith("do_"):
                func_name = func_name[3:]
                
            if not inst.client.is_connected():
                print(format_text("\n'{0}' cannot be executed on offline mode\n".format(func_name), 'bold'))
                return

            ret = f(*args)
            return ret

        return wrap


    def history_preserver(self, func, line):
        filename = self._push_history()
        try:
            func(line)
        finally:
            self._pop_history(filename)


    def get_names(self):
        # cmd.Cmd normally looks on the class. Bound client and plugin
        # methods belong to this console only, including help/completion.
        return dir(self)

    def _register_commands(self, methods, prefix=''):
        for name, func in methods.items():
            name = prefix + name
            self.batch_commands[name] = func
            setattr(self, 'help_' + name, partial(func, '-h'))
            if func.preserve_history:
                func = wraps(func)(partial(self.history_preserver, func))
            setattr(self, 'do_' + name, func)

    def load_client_plugin_functions (self, client, func_prefix):
        self._register_commands(client.get_plugin_methods(), func_prefix)
    
    def unload_client_plugin_functions (self, func_prefix):
        for cmd_name in list(self.batch_commands):
            if cmd_name.startswith(func_prefix):
                del self.batch_commands[cmd_name]
                delattr(self, 'do_' + cmd_name)
                delattr(self, 'help_' + cmd_name)

    def generate_prompt (self, prefix = 'trex'):
        if self.dummy_client:
            return "emu>"
        if not self.client.is_connected():
            return "{0}(offline)>".format(prefix)

        elif not self.client.get_acquired_ports():
            return "{0}(read-only)>".format(prefix)

        elif self.client.is_all_ports_acquired():
            
            p = prefix
            
            # HACK
            service_ports = self.client.get_service_enabled_ports()
            filtered_ports = self.client.get_service_filtered_ports()
            if (self.client.get_mode() == "STL" or self.client.get_mode() == "ASTF") and (service_ports or filtered_ports):
                if filtered_ports == self.client.get_acquired_ports():
                    p += '(service-filtered)'
                elif service_ports == self.client.get_acquired_ports():
                    p += '(service)'
                else:
                    p += '(service: {0})'.format(', '.join(map(str, service_ports)))
                
            return "{0}>".format(p)

        else:
            return "{0} (ports: {1})>".format(prefix, ', '.join(map(str, self.client.get_acquired_ports())))


    def prompt_redraw (self):
        self.postcmd(False, "")
        sys.stdout.write("\n" + self.prompt + readline.get_line_buffer())
        sys.stdout.flush()


    def get_console_identifier(self):
        conn = self.client.get_connection_info()
        return "%s_%s_%s_%s" % (get_current_user(), conn['server'], conn['sync_port'], conn['async_port'])

    def register_main_console_methods(self):
        main_names = set(self.trex_console.get_names()).difference(set(dir(self.__class__)))
        for name in main_names:
            for prefix in 'do_', 'help_', 'complete_':
                if name.startswith(prefix):
                    self.__dict__[name] = getattr(self.trex_console, name)

    def precmd(self, line):
        lines = line.split(';')
        try:
            self.cmd_lock.acquire()
            for line in lines:
                stop = self.onecmd(line)
                stop = self.postcmd(stop, line)
                if stop:
                    return "quit"
    
            return ""
        except KeyboardInterrupt:
            print(bold('Interrupted by a keyboard signal (probably ctrl + c)'))

        except TRexError as e:
            print(e)

        finally:
            self.cmd_lock.release()
        return ''



    def postcmd(self, stop, line):
        self.prompt = self.generate_prompt(prefix = 'trex')
        return stop


    def default(self, line):
        print("'{0}' is an unrecognized command. type 'help' or '?' for a list\n".format(line))

    @staticmethod
    def tree_autocomplete(text):
        dir = os.path.dirname(text)
        if dir:
            path = dir
        else:
            path = "."


        start_string = os.path.basename(text)
        
        targets = []

        for x in os.listdir(path):
            if x.startswith(start_string):
                y = os.path.join(path, x)
                if os.path.isfile(y):
                    targets.append(x + ' ')
                elif os.path.isdir(y):
                    targets.append(x + '/')

        return targets


    ####################### shell commands #######################

    # set verbose on / off
    def do_verbose(self, line):
        '''Shows or set verbose mode\n'''
        if line == "":
            print("\nverbose is " + ("on\n" if self.verbose else "off\n"))

        elif line == "on":
            self.verbose = True
            self.client.set_verbose("debug")
            print(format_text("\nverbose set to on\n", 'green', 'bold'))

        elif line == "off":
            self.verbose = False
            self.client.set_verbose("info")
            print(format_text("\nverbose set to off\n", 'green', 'bold'))

        else:
            print(format_text("\nplease specify 'on' or 'off'\n", 'bold'))

    # show history
    def help_history (self):
        self.do_history("-h")

    def do_shell (self, line):
        self.do_history(line)

    def help_plugins(self):
        self.do_plugins('-h')

    @verify_connected
    def do_capture (self, line):
        '''Manage PCAP captures'''
        if self.dummy_client:
            self.client.logger.error(format_text("\nThis operation is not permitted in this mode.\n", 'bold'))
            return
        self.cap_mngr.parse_line(line)

    def help_capture (self):
        self.do_capture("-h")

    # save current history to a temp file
    def _push_history(self):
        tmp_file = tempfile.NamedTemporaryFile()
        write_history_file(tmp_file.name)
        readline.clear_history()
        return tmp_file

    # restore history from a temp file
    def _pop_history(self, tmp_file):
        readline.clear_history()
        read_history_file(tmp_file.name)
        tmp_file.close()

    def do_debug(self, line):
        '''Internal debugger for development.
           Requires IPython module installed
        '''

        parser = parsing_opts.gen_parser(self.client,
                                         "debug",
                                         self.do_debug.__doc__)

        opts = parser.parse_args(line.split())

        try:
            from IPython.terminal.ipapp import load_default_config
            from IPython.terminal.embed import InteractiveShellEmbed
            from IPython import embed

        except ImportError:
            embed = None

        if not embed:
            try:
                import code
            except ImportError:
                self.client.logger.info(format_text("\n*** 'IPython' and 'code' library are not available ***\n", 'bold'))
                return

        auto_completer = readline.get_completer()
        console_history_file = self._push_history()
        client = self.client

        descr = 'IPython' if embed else "'code' library"
        self.client.logger.info(format_text("\n*** Starting Python shell (%s)... use 'client' as client object, Ctrl + D to exit ***\n" % descr, 'bold'))

        try:
            if embed:
                cfg = load_default_config()
                cfg['TerminalInteractiveShell']['confirm_exit'] = False
                embed(config = cfg, display_banner = False)
                #InteractiveShellEmbed.clear_instance()
            else:
                ns = {}
                ns.update(globals())
                ns.update(locals())
                code.InteractiveConsole(ns).interact('')

        finally:
            readline.set_completer(auto_completer)
            self._pop_history(console_history_file)

        self.client.logger.info(format_text("\n*** Leaving Python shell ***\n"))

    def do_history (self, line):
        '''Manage the command history\n'''

        item = parsing_opts.ArgumentPack(['item'],
                                         {"nargs": '?',
                                          'metavar': 'item',
                                          'type': parsing_opts.check_negative,
                                          'help': "an history item index",
                                          'default': 0})

        parser = parsing_opts.gen_parser(self.client,
                                         "history",
                                         self.do_history.__doc__,
                                         item)

        try:
            opts = parser.parse_args(line.split())
        except TRexError:
            return

        if opts.item == 0:
            self.print_history()
        else:
            cmd = self.get_history_item(opts.item)
            if cmd == None:
                return

            print("Executing '{0}'".format(cmd))

            return self.onecmd(cmd)


    def do_plugins(self, line):
        '''Show / load / use plugins\n'''
        self.plugins_mngr.do_plugins(line)


    def complete_plugins(self, text, line, start_index, end_index):
        return self.plugins_mngr.complete_plugins(text, line, start_index, end_index)

    def complete_emu_load_profile(self, text, line, start_index, end_index):
        return self.complete_start(text, line, start_index, end_index)

    ############### connect
    def do_connect (self, line):
        '''Connects to the server and acquire ports\n'''
        if self.dummy_client:
            # reload the plugin. it will reconnect
            self.do_plugins('load emu')
            return
        self.client.connect_line(line)

    def do_disconnect (self, line):
        '''Disconnect from the server\n'''
        self.plugins_mngr._unload_plugin()
        self.cap_mngr.stop()
        self.client.disconnect_line(line)


    ############### start

    def complete_start(self, text, line, begidx, endidx, parse_argument=parsing_opts.FILE_PATH):
        s = line.split()
        l = len(s)

        file_flags = parsing_opts.get_flags(parse_argument)

        if (l > 1) and (s[l - 1] in file_flags):
            return TRexConsole.tree_autocomplete("")

        if (l > 2) and (s[l - 2] in file_flags):
            return TRexConsole.tree_autocomplete(s[l - 1])

    complete_push = complete_start
    complete_hello = complete_start

    def complete_profile(self, text, line, begidx, endidx):
        return self.complete_start(text,line, begidx, endidx)

    # Tagged Packet Group
    def complete_tpg_enable(self, text, line, begidx, endidx):
        return self.complete_start(text, line, begidx, endidx, parsing_opts.TPG_TAGS_CONF)

    # tui
    @verify_connected
    def do_tui (self, line):
        '''Shows a graphical console\n'''
        parser = parsing_opts.gen_parser(self.client,
                                         "tui",
                                         self.do_tui.__doc__,
                                         parsing_opts.XTERM,
                                         parsing_opts.LOCKED)

        if self.dummy_client:
            self.client.logger.error(format_text("\nThis operation is not permitted in this mode.\n", 'bold'))
            return

        try:
            opts = parser.parse_args(line.split())
        except TRexError:
            return

        if opts.xterm:
            if sys.platform == 'darwin':
                info = self.client.get_connection_info()
                cmd = [sys.executable, '-m', 'trex.console.trex_console', '--xtui', '-q',
                       '-s', info['server'], '-p', str(info['sync_port']), '--async_port', str(info['async_port'])]
                self.terminal = subprocess.Popen(cmd, start_new_session=True, stdin=subprocess.DEVNULL)
                return
            if not os.path.exists('/usr/bin/xterm'):
                print(format_text("Cannot find /usr/bin/xterm. Use --tui in this terminal.", 'bold'))
                return False

            info = self.client.get_connection_info()

            exe = './trex-console --top -t -q -s {0} -p {1} --async_port {2}'.format(info['server'], info['sync_port'], info['async_port'])
            cmd = ['/usr/bin/xterm', '-geometry', '{0}x{1}'.format(self.tui.MIN_COLS, self.tui.MIN_ROWS), '-sl', '0', '-title', 'trex_tui', '-e', exe]

            # detach child
            self.terminal = subprocess.Popen(cmd, preexec_fn = os.setpgrp)

            return

        
        if not sys.stdin.isatty() or not sys.stdout.isatty():
            print(format_text("TUI requires an interactive terminal.", 'bold'))
            return False
        try:
            with self.client.logger.supress(verbose = 'none'):
                self.tui.show(self.client, self.save_console_history, locked = opts.locked)

        except self.tui.ScreenSizeException as e:
            print(format_text(str(e) + "\n", 'bold'))
            return False


    def help_tui (self):
        self.do_tui("-h")


    # quit function
    def do_quit(self, line):
        '''Exit the console\n'''
        return True

    
    def do_help (self, line):
         '''Shows This Help Screen\n'''
         if line:
             try:
                 func = getattr(self, 'help_' + line)
             except AttributeError:
                 try:
                     doc = getattr(self, 'do_' + line).__doc__
                     if doc:
                         self.stdout.write("%s\n"%str(doc))
                         return
                 except AttributeError:
                     pass
                 self.stdout.write("%s\n"%str(self.nohelp % (line,)))
                 return
             func()
             return

         cmds = [x[3:] for x in self.get_names() if x.startswith("do_")]
         hidden = ['EOF', 'q', 'exit', 'h', 'shell']

         if self.dummy_client:
             hidden.extend(['tui', 'capture'])

         categories = collections.defaultdict(list)

         for cmd in cmds:
             if cmd in hidden:
                 continue

             category = getattr(getattr(self, 'do_' + cmd), 'group', 'basic')
             categories[category].append(cmd)

         # basic commands
         if 'basic' in categories:
             self._help_cmds('Console Commands', categories['basic'])

         # common
         if 'common' in categories:
             self._help_cmds('Common Commands', categories['common'])

         if 'STL' in categories:
             self._help_cmds('Stateless Commands', categories['STL'])

         if 'ASTF' in categories:
             self._help_cmds('Advanced Stateful Commands', categories['ASTF'])
            
         if 'emu' in categories:
             self._help_cmds('Emulation Commands', categories['emu'])

    def _help_cmds (self, title, cmds):

        print(format_text("\n{0}:\n".format(title), 'bold', 'underline'))

        for cmd in cmds:
            try:
                doc = getattr(self, 'do_' + cmd).__doc__
                if doc:
                    help = str(doc)
                else:
                    help = "*** Undocumented Function ***\n"
            except AttributeError:
                help = "*** Undocumented Function ***\n"
          
            l=help.splitlines()
            print("{:<30} {:<30}".format(cmd + " - ",l[0] ))


             
    # a custorm cmdloop wrapper
    def start(self):
        try:
            while True:
                try:
                    self.cmdloop()
                    break
                except KeyboardInterrupt as e:
                    if not readline.get_line_buffer():
                        raise KeyboardInterrupt
                    else:
                        print("")
                        self.intro = None
                        continue
    
        finally:
            self.plugins_mngr._unload_plugin()
            monitor_error = self.cap_mngr.stop()

        if self.terminal:
            self.terminal.kill()
        return not monitor_error

    # aliases
    do_exit = do_EOF = do_q = do_quit
    do_h = do_history


# run a script of commands
def run_script_file(filename, client, console=None):

    client.logger.info(format_text("\nRunning script file '{0}'...".format(filename), 'bold'))

    try:
        with open(filename) as f:
            script_lines = f.readlines()
    except (OSError, UnicodeError) as e:
        client.logger.error("Cannot read %s: %s" % (filename, e))
        return False

    # Plugin load/unload can change the command table between lines.
    cmd_table = console.batch_commands if console is not None else client.get_console_methods()
    cmd_lock = console.cmd_lock if console is not None else Lock()

    for index, line in enumerate(script_lines, start = 1):
        line = line.strip()
        if line == "":
            continue
        if line.startswith("#"):
            continue

        sp = line.split(None, 1)
        cmd = sp[0]
        if len(sp) == 2:
            args = sp[1]
        else:
            args = ""

        client.logger.info(format_text("Executing line {0} : '{1}'\n".format(index, line)))

        handler = cmd_table.get(cmd)
        if handler is None:
            available = '\n'.join(sorted(cmd_table))
            client.logger.error(format_text("%s:%d: Unknown command '%s', available commands are:\n%s" %
                                            (filename, index, cmd, available), 'bold'))
            return False

        try:
            # Serialize with live capture fetches, as at the interactive prompt.
            with cmd_lock:
                rc = handler(args)
        except Exception as e:
            client.logger.debug(traceback.format_exc())
            client.logger.error(format_text("%s:%d: '%s' failed: %s" % (filename, index, cmd, e), 'bold'))
            return False
        if isinstance(rc, RC) and not rc:
            client.logger.error(format_text("%s:%d: '%s' failed" % (filename, index, cmd), 'bold'))
            return False

    client.logger.info(format_text("\n[Done]", 'bold'))

    return True


#
def is_valid_file(filename):
    if not os.path.isfile(filename):
        raise argparse.ArgumentTypeError("The file '%s' does not exist" % filename)

    return filename



def setParserOptions():
    parser = argparse.ArgumentParser(prog="trex_console.py")

    parser.add_argument("-s", "--server", help = "TRex Server [default is localhost]",
                        default = "localhost",
                        type = str)

    parser.add_argument("-p", "--port", help = "TRex Server Port  [default is 4501]\n",
                        default = 4501,
                        type = int)

    parser.add_argument("--async_port", help = "TRex ASync Publisher Port [default is 4500]\n",
                        default = 4500,
                        dest='pub',
                        type = int)

    parser.add_argument("-u", "--user", help = "User Name  [default is currently logged in user]\n",
                        default = get_current_user(),
                        type = str)

    parser.add_argument("-v", "--verbose", dest="verbose",
                        action="store_true", help="Switch ON verbose option. Default is: OFF.",
                        default = False)

    parser.add_argument( "--timeout", 
                        dest="timeout",
                        help="timeout for ZMQ connection, the default is 3 sec, higher value will make it more resilient to Firewalls",
                        default = None, type = int)


    group = parser.add_mutually_exclusive_group()

    group.add_argument("-a", "--acquire", dest="acquire",
                       nargs = '+',
                       type = int,
                       help="Acquire ports on connect. default is all available ports",
                       default = None)

    group.add_argument("-r", "--readonly", dest="readonly",
                       action="store_true",
                       help="Starts console in a read only mode",
                       default = False)
    
    parser.add_argument("--emu", action="store_true",
                        help="Run emulation client on startup",
                        default = False)

    parser.add_argument("--emu-server",
                        help="Emulation client server, default is TRex server address")

    parser.add_argument("--emu-server-port", 
                        help = "Emu server port [default is 4510]\n",
                        default = 4510,
                        type = int)

    parser.add_argument("--emu-only-server",
                        nargs = "?",
                        const = "localhost",
                        type = str,
                        help = "EMU-only mode with proxy server address. No TRex instance running is required. [default is localhost]")

    parser.add_argument("-f", "--force", dest="force",
                        action="store_true",
                        help="Force acquire the requested ports",
                        default = False)

    parser.add_argument("--batch", dest="batch",
                        nargs = 1,
                        type = is_valid_file,
                        help = "Run client, capture and plugin commands from a file, stopping on error. On success, continue reading stdin.",
                        default = None)

    parser.add_argument("-t", "--tui", dest="tui",
                        action="store_true", help="Starts with TUI mode",
                        default = False)

    parser.add_argument("-x", "--xtui", dest="xtui",
                        action="store_true", help="Open the dashboard in a separate window (Tk on macOS)",
                        default = False)

    parser.add_argument("--top", dest="top",
                        action="store_true", help="Keep the dashboard window on top (implies --xtui on macOS)",
                        default = False)

    parser.add_argument("-q", "--quiet", dest="quiet",
                        action="store_true", help="Starts with all outputs suppressed",
                        default = False)

    return parser

# a simple info printed on log on
def show_intro (logger, c):

    modes = {'STL': 'Stateless', 'ASTF': 'Advanced Stateful', 'Dummy': 'Dummy Mode'}

    x    = c.get_server_system_info()
    ver  = c.get_server_version().get('version', 'N/A')
    mode = c.get_server_version().get('mode', 'N/A')

    # find out which NICs the server has
    port_types = {}
    for port in x['ports']:
        if 'supp_speeds' in port and port['supp_speeds']:
            speed = max(port['supp_speeds']) / 1000.0
        else:
            speed = c.ports[port['index']].get_speed_gbps()
        key = (speed, port.get('description', port['driver']))
        if key not in port_types:
            port_types[key] = 0
        port_types[key] += 1

    port_line = ''
    for k, v in port_types.items():
        port_line += "{0} x {1}Gbps @ {2}\t".format(v, k[0], k[1])

    logger.info(format_text("\nServer Info:\n", 'underline'))
    logger.info("Server version:   {:>}".format(format_text(ver + ' @ ' + mode, 'bold')))
    logger.info("Server mode:      {:>}".format(format_text(modes.get(mode, 'N/A'), 'bold')))
    logger.info("Server CPU:       {:>}".format(format_text("{:>} x {:>}".format(x.get('dp_core_count'), x.get('core_type')), 'bold')))
    logger.info("Ports count:      {:>}".format(format_text(port_line, 'bold')))




def probe_server_mode (options):
    if options.emu_only_server:
        return "Dummy"
    # We create a 'abstract' client and probe the server
    client = TRexClient(username = options.user,
                        server = options.server,
                        sync_port = options.port,
                        async_port = options.pub,
                        sync_timeout = options.timeout,
                        logger = ConsoleLogger(),
                        verbose_level = 'error')

    return client.probe_server()['mode']

def run_console(client, logger, options):
    console = None
    try:
        show_intro(logger, client)

        console = TRexConsole(client=client, verbose=options.verbose,
                              dummy_client=options.emu_only_server is not None,
                              readonly=options.readonly or options.tui)
        console.server = options.server # set server in console so plugins can use it

        # run emu if needed
        console.emu_server = options.emu_server
        console.emu_server_port = options.emu_server_port
        if options.emu and not console.plugins_mngr.do_plugins('load emu'):
            return 1

        if options.batch and not run_script_file(options.batch[0], client, console):
            return 1

        console.postcmd(False, "")
        logger.prompt_redraw = console.prompt_redraw

        # TUI
        if options.tui:
            if options.xtui and sys.platform == 'darwin':
                if console.dummy_client:
                    logger.error('The dashboard requires a TRex engine')
                    return 1
                try:
                    console.tui.show_window(top=options.top)
                except TRexError as exc:
                    logger.error(exc.brief())
                    return 1
                return 0
            if console.do_tui("-x" if options.xtui else "-l") is False:
                return 1

        elif not console.start():
            return 1
            
    except KeyboardInterrupt as e:
        print("\n\n*** Caught Ctrl + C... Exiting...\n\n")
        if options.batch:
            return 130

    finally:
        # Batch failures and --tui can bypass TRexConsole.start() entirely.
        if console is not None:
            console.cap_mngr.stop()
            if console.plugins_mngr.loaded_plugins:
                console.plugins_mngr._unload_plugin()
        with client.logger.supress():
            client.disconnect(stop_traffic = False)


def main():
    parser = setParserOptions()
    options = parser.parse_args()
    if options.timeout is not None and not 0 < options.timeout * 1000 < 2**31:
        parser.error("--timeout must be positive and fit in a signed 32-bit millisecond timeout")
    for name, port in (('--port', options.port), ('--async_port', options.pub),
                       ('--emu-server-port', options.emu_server_port)):
        if not 1 <= port <= 65535:
            parser.error("%s must be between 1 and 65535" % name)

    if options.emu_only_server:
        options.emu = True
        options.emu_server = options.emu_only_server

    if options.emu_server is None:
        options.emu_server = options.server

    if options.top and sys.platform == 'darwin':
        options.xtui = True
    if options.xtui:
        options.tui = True

    # always on top
    if options.top and sys.platform != 'darwin':
        set_window_always_on_top('trex_tui')


    # verbose
    if options.quiet:
        verbose_level = "none"

    elif options.verbose:
        verbose_level = "debug"

    else:
        verbose_level = "info"


    sync_timeout = None
    async_timeout = None

    if options.timeout:
        sync_timeout = options.timeout
        async_timeout = options.timeout


    logger = ConsoleLogger()

    # determine server mode
    try:
        mode = probe_server_mode(options)
    except TRexError as e:
        logger.error("Log:\n" + format_text(e.brief() + "\n", 'bold'))
        return 1

    acquire_options = {'force': options.force}
    if mode == 'STL':
        acquire_options['ports'] = options.acquire
        client = STLClient(username = options.user,
                           server = options.server,
                           sync_port = options.port,
                           async_port = options.pub,
                           logger = logger,
                           verbose_level = verbose_level,
                           sync_timeout = sync_timeout,
                           async_timeout = async_timeout)
    elif mode == 'ASTF':
        if options.acquire:
            logger.critical('Acquire option is not available in ASTF. Must acquire all ports.')
            return 1

        client = ASTFClient(username = options.user,
                            server = options.server,
                            sync_port = options.port,
                            async_port = options.pub,
                            logger = logger,
                            verbose_level = verbose_level,
                            sync_timeout = sync_timeout,
                            async_timeout = async_timeout)

    elif mode == 'Dummy':
        client = ConsoleDummyClient(username = options.user,
                             server = options.server,
                             logger = logger,
                             verbose_level = verbose_level)
    else:
        logger.critical("Unknown server mode: '{0}'".format(mode))
        return 1


    try:
        client.connect()
    except TRexError as e:
        logger.error("Log:\n" + format_text(e.brief() + "\n", 'bold'))
        return 1

    # TUI or no acquire will give us READ ONLY mode
    if not options.tui and not options.readonly:
        try:
            # acquire ports
            client.acquire(**acquire_options)
        except TRexError as e:
            logger.error("Log:\n" + format_text(e.brief() + "\n", 'bold'))
            logger.error("\n*** Failed to acquire all required ports ***\n")
            with client.logger.supress():
                client.disconnect(stop_traffic=False, release_ports=False)
            return 1

    if options.readonly:
        logger.info(format_text("\nRead only mode - only few commands will be available", 'bold'))

    return run_console(client, logger, options)


if __name__ == '__main__':
    sys.exit(main())

