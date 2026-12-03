#!/usr/bin/env python3
"""Private credential-checked OpenSSH syslog normalizer. Never parse mixed stdout."""
import ipaddress
import re

# -E in the shipped OpenSSH image emits bare lines, without PID/timestamp.
# Correlate only records carrying the validated (peer IP, peer port) tuple.
START = re.compile(r'^Connection from (\S+) port ([0-9]+) on \S+ port [0-9]+ rdomain ""$')
KEY = re.compile(r'^(Failed|Accepted) publickey for (?:invalid user )?[^\s]+ from (\S+) port ([0-9]+) ssh2: [A-Z0-9_-]+ SHA256:[A-Za-z0-9+/=]+(?: \[preauth\])?$')
CLOSE = re.compile(r'^Connection closed by (?:authenticating user |invalid user )?[^\s]+ (\S+) port ([0-9]+) \[preauth\]$')

class Classifier:
    def __init__(self, sessions=None, limit=4096, ttl=600):
        self.sessions = sessions or {}
        self.limit, self.ttl = limit, ttl

    def feed(self, line, now):
        self.sessions = {k:v for k,v in self.sessions.items() if 0 <= now-v['at'] <= self.ttl}
        if len(line) > 2048 or any(ord(c) < 32 or ord(c) > 126 for c in line):
            return None
        match = START.fullmatch(line)
        keymatch = KEY.fullmatch(line)
        close = CLOSE.fullmatch(line)
        if not (match or keymatch or close):
            return None
        ip, port = (keymatch[2], keymatch[3]) if keymatch else (match or close).groups()
        try:
            ip = str(ipaddress.ip_address(ip))
            if not 1 <= int(port) <= 65535:
                return None
        except ValueError:
            return None
        key = ip + '/' + port
        if match:
            # Capacity exhaustion loses detection, never invents a failed login.
            if key not in self.sessions and len(self.sessions) >= self.limit:
                return None
            self.sessions[key] = {'at': now, 'failed': False}
        elif keymatch:
            if keymatch[1] == 'Accepted':
                self.sessions.pop(key, None)
            elif key in self.sessions:
                self.sessions[key]['failed'] = True
        else:
            session = self.sessions.pop(key, None)
            if session and session['failed']:
                return ip
        return None


import datetime
import fcntl
import json
import os
from pathlib import Path
import stat
import sys
import time
import uuid


def checked(fd, directory=False):
    info = os.fstat(fd)
    expected = stat.S_ISDIR if directory else stat.S_ISREG
    if not expected(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != (0o700 if directory else 0o600):
        raise ValueError('unsafe SSH audit owner/type/mode')
    if not directory and info.st_nlink != 1:
        raise ValueError('hardlinked SSH audit file')
    return info


def open_private(directory, name, flags):
    truncate = bool(flags & os.O_TRUNC)
    fd = os.open(name, (flags & ~os.O_TRUNC) | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600, dir_fd=directory)
    try:
        checked(fd)
        if truncate:
            os.ftruncate(fd, 0)
        return fd
    except BaseException:
        os.close(fd)
        raise


def mcs_level(uid):
    """Stable per-module SELinux level (two distinct categories, s0:cA,cB)."""
    first = uid % 1000
    second = (uid * 7919 + 17) % 1000
    if second == first:
        second = (second + 1) % 1000
    low, high = sorted((first, second))
    return 's0:c%d,c%d' % (low, high)


def selinux_enabled():
    return os.path.exists('/sys/fs/selinux/enforce') and os.path.exists('/proc/self/attr/sockcreate')


def prepare(folder):
    folder = Path(folder)
    folder.mkdir(mode=0o700, exist_ok=True)
    fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    lock = None
    try:
        checked(fd, True)
        lock = open_private(fd, 'prepare.lock', os.O_CREAT | os.O_RDWR)
        fcntl.flock(lock, fcntl.LOCK_EX)
        log = open_private(fd, 'sshd.log', os.O_CREAT | os.O_RDWR)
        os.close(log)
        # Stage the packaged s6 override here: no assumption about Core's bin path.
        wrapper = os.open('sshd-run.tmp', os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW | os.O_NONBLOCK, 0o700, dir_fd=fd)
        try:
            info = os.fstat(wrapper)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o700:
                raise ValueError('unsafe SSH audit wrapper')
            os.ftruncate(wrapper, 0)
            with os.fdopen(os.dup(wrapper), 'wb') as output:
                output.write(Path(__file__).with_name('gitea-sshd-run').read_bytes())
                output.flush()
                os.fsync(output.fileno())
        finally:
            os.close(wrapper)
        os.rename('sshd-run.tmp', 'sshd-run', src_dir_fd=fd, dst_dir_fd=fd)
        # The container gets this fixed level (--security-opt label=level:) and the
        # receiver socket is created with the same one, so SELinux lets the
        # container's sshd send to it across container restarts. Harmless without SELinux.
        env = os.open('selinux.env.tmp', os.O_CREAT | os.O_WRONLY | os.O_TRUNC | os.O_NOFOLLOW, 0o600, dir_fd=fd)
        try:
            os.write(env, ('SSH_AUDIT_MCS=%s\n' % mcs_level(os.getuid())).encode())
            os.fsync(env)
        finally:
            os.close(env)
        os.rename('selinux.env.tmp', 'selinux.env', src_dir_fd=fd, dst_dir_fd=fd)
        os.fsync(fd)
    finally:
        if lock is not None:
            os.close(lock)
        os.close(fd)


class Collector:
    def __init__(self, folder, max_bytes=8*1024*1024):
        self.folder, self.max_bytes = Path(folder), max_bytes

    def poll(self):
        directory = os.open(self.folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        log = lock = None
        try:
            checked(directory, True)
            lock = open_private(directory, 'collector.lock', os.O_CREAT | os.O_RDWR)
            fcntl.flock(lock, fcntl.LOCK_EX)
            log = open_private(directory, 'sshd.log', os.O_RDWR)
            info = os.fstat(log)
            state = {}
            try:
                checkpoint = open_private(directory, 'checkpoint.json', os.O_RDONLY)
                try:
                    if os.fstat(checkpoint).st_size <= 1024*1024:
                        state = json.loads(os.read(checkpoint, 1024*1024))
                finally:
                    os.close(checkpoint)
            except (FileNotFoundError, ValueError):
                state = {}
            identity = [info.st_dev, info.st_ino]
            if (not isinstance(state, dict) or state.get('inode') != identity or
                    not isinstance(state.get('offset'), int) or not 0 <= state['offset'] <= info.st_size):
                state = {'inode': identity, 'offset': 0, 'epoch': str(uuid.uuid4()), 'sessions': {}}
            sessions = state.get('sessions', {})
            if not isinstance(sessions, dict) or len(sessions) > 4096:
                sessions = {}
            sessions = {k:v for k,v in sessions.items() if isinstance(k,str) and len(k)<64 and
                        isinstance(v,dict) and isinstance(v.get('at'),(int,float)) and isinstance(v.get('failed'),bool)}
            classifier = Classifier(sessions)
            os.lseek(log, state['offset'], os.SEEK_SET)
            # A bounded batch; never buffer an attacker-controlled unterminated line.
            data = os.read(log, 256*1024)
            consumed = 0
            events = []
            now = time.time()
            for raw in data.splitlines(keepends=True):
                if not raw.endswith(b'\n'):
                    if len(raw) > 2048:
                        consumed += len(raw)
                        classifier.sessions.clear()
                    break
                consumed += len(raw)
                try:
                    envelope = json.loads(raw)
                    line = envelope['message']
                    received_at = envelope['received_at']
                    if not isinstance(line, str) or not isinstance(received_at, (int, float)) or not now-600 <= received_at <= now+60:
                        continue
                except (ValueError, KeyError, TypeError):
                    continue
                ip = classifier.feed(line, received_at)
                if ip:
                    events.append({'schema': 'ns8.gitea.ssh.v1', 'source_ip': ip,
                                   'id': str(uuid.uuid5(uuid.NAMESPACE_URL, state['epoch'] + ':' + str(state['offset']+consumed))),
                                   'occurred_at': datetime.datetime.fromtimestamp(received_at, datetime.timezone.utc).isoformat()})
            state['offset'] += consumed
            if info.st_size >= self.max_bytes:
                # Drop any excess unread backlog at the hard per-poll budget too.
                # Overload loses detections, never carries partial sessions forward.
                os.ftruncate(log, 0)
                os.fsync(log)
                state['offset'] = 0
                state['epoch'] = str(uuid.uuid4())
                classifier.sessions.clear()
            state['sessions'] = classifier.sessions
            tmp = open_private(directory, 'checkpoint.tmp', os.O_CREAT | os.O_WRONLY | os.O_TRUNC)
            try:
                payload = json.dumps(state, separators=(',', ':')).encode()
                with os.fdopen(tmp, 'wb') as output:
                    output.write(payload)
                    output.flush()
                    os.fsync(output.fileno())
                os.rename('checkpoint.tmp', 'checkpoint.json', src_dir_fd=directory, dst_dir_fd=directory)
                os.fsync(directory)
            except BaseException:
                # fdopen owns tmp, including on exceptions.
                raise
            # Commit before journal output: avoid replay bans at the cost of a small
            # crash-loss window. Journald is not an exactly-once acknowledged transport.
            return events
        finally:
            for fd in (log, lock, directory):
                if fd is not None:
                    os.close(fd)


import socket
import struct

SYSLOG = re.compile(rb'^<[0-9]{1,3}>(?:[A-Z][a-z]{2} [ 0-9][0-9] [0-9:]{8} )?(?:sshd|sshd-session|sshd-auth)\[[0-9]+\]: (.*)$', re.DOTALL)


class Receiver:
    """Credential-checked AF_UNIX datagrams; JSON escaping preserves record framing.

    This is essential: the image's sshd -E emits literal username newlines.
    A private file alone does not make that byte stream safe to parse.
    """
    def __init__(self, folder):
        self.folder = Path(folder)
        prepare(self.folder)
        label = selinux_enabled()
        if label:
            # sid of the socket = container's fixed domain/level, set BEFORE socket();
            # otherwise SELinux denies container_t sendto an unconfined_t socket (Rocky 9).
            with open('/proc/self/attr/sockcreate', 'w') as attr:
                attr.write('system_u:system_r:container_t:' + mcs_level(os.getuid()))
        try:
            self.socket = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        finally:
            if label:
                with open('/proc/self/attr/sockcreate', 'w') as attr:
                    attr.write('')
        self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
        self.socket.setblocking(False)
        address = self.folder/'dev-log'
        if address.exists():
            info = address.lstat()
            if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.getuid():
                raise ValueError('unsafe audit socket')
            address.unlink()
        directory = os.open(self.folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            checked(directory, True)
            self.socket.bind('/proc/self/fd/%d/dev-log' % directory)
            os.chmod('dev-log', 0o600, dir_fd=directory, follow_symlinks=False)
        finally:
            os.close(directory)

    def drain(self):
        directory = os.open(self.folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        log = None
        try:
            checked(directory, True)
            log = open_private(directory, 'sshd.log', os.O_WRONLY | os.O_APPEND)
            for _ in range(256):
                try:
                    data, ancillary, flags, _ = self.socket.recvmsg(8192, socket.CMSG_SPACE(struct.calcsize('3i')))
                except BlockingIOError:
                    break
                credentials = [struct.unpack('3i', value) for level, kind, value in ancillary
                               if level == socket.SOL_SOCKET and kind == socket.SCM_CREDENTIALS]
                if flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC) or len(credentials) != 1 or credentials[0][1] != os.getuid():
                    continue
                match = SYSLOG.fullmatch(data.rstrip(b'\x00'))
                if not match:
                    continue
                # The shipped sshd appends one LF even to syslog datagrams.
                # Remove that terminator only; embedded newlines stay in ONE JSON
                # envelope and are rejected by Classifier, not split into records.
                message = match[1].removesuffix(b'\n').decode('utf-8', errors='replace')
                payload = (json.dumps({'message':message, 'received_at':time.time()}, ensure_ascii=True) + '\n').encode()
                if os.write(log, payload) != len(payload):
                    raise OSError('short SSH audit write')
            os.fsync(log)
        finally:
            if log is not None:
                os.close(log)
            os.close(directory)

    def close(self):
        self.socket.close()


def main():
    os.umask(0o077)
    folder = Path(os.environ.get('SSH_AUDIT_DIR', Path.home()/'.config/state/ssh-audit'))
    if '--prepare' in sys.argv:
        prepare(folder)
        return
    if '--wait' in sys.argv:
        for _ in range(100):
            try:
                info = (folder/'dev-log').lstat()
                if stat.S_ISSOCK(info.st_mode) and info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == 0o600:
                    directory = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                    try:
                        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as probe:
                            probe.connect('/proc/self/fd/%d/dev-log' % directory)
                        return
                    finally:
                        os.close(directory)
            except (FileNotFoundError, ConnectionRefusedError):
                pass
            time.sleep(.1)
        raise RuntimeError('private SSH audit socket unavailable')
    # Hold a lifetime lock: a second receiver must never unlink an active socket.
    prepare(folder)
    lifetime = os.open(folder/'receiver.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    checked(lifetime)
    fcntl.flock(lifetime, fcntl.LOCK_EX | fcntl.LOCK_NB)
    receiver = Receiver(folder)
    collector = Collector(folder)
    try:
        while True:
            receiver.drain()
            for event in collector.poll():
                print(json.dumps(event, separators=(',', ':')), flush=True)
            time.sleep(.2)
    finally:
        receiver.close()
        os.close(lifetime)


if __name__ == '__main__':
    main()
