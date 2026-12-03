import importlib.util
import re
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]

def load():
    path = ROOT / 'imageroot/bin/gitea_ssh_audit.py'
    if not path.exists():
        return None
    spec = importlib.util.spec_from_file_location('ssh_audit', path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

class SessionTests(unittest.TestCase):
    def test_completed_failed_session_emits_once_without_username(self):
        mod = load()
        self.assertIsNotNone(mod, 'protected SSH session classifier is missing')
        classifier = mod.Classifier()
        self.assertIsNone(classifier.feed('Connection from 2001:db8::1 port 1234 on ::1 port 22 rdomain ""', 1))
        self.assertIsNone(classifier.feed('Failed publickey for git from 2001:db8::1 port 1234 ssh2: ED25519 SHA256:abc', 2))
        event = classifier.feed('Connection closed by authenticating user git 2001:db8::1 port 1234 [preauth]', 3)
        self.assertEqual(event, '2001:db8::1')
        self.assertIsNone(classifier.feed('Connection closed by authenticating user git 2001:db8::1 port 1234 [preauth]', 4))

class SafetyTests(unittest.TestCase):
    def test_session_negative_controls_and_bounded_state(self):
        mod = load()
        c = mod.Classifier(limit=2, ttl=10)
        start = 'Connection from 198.51.100.8 port 1234 on 127.0.0.1 port 22 rdomain ""'
        failed = 'Failed publickey for git from 198.51.100.8 port 1234 ssh2: ED25519 SHA256:abc'
        close = 'Connection closed by authenticating user git 198.51.100.8 port 1234 [preauth]'
        c.feed(start, 1)
        self.assertIsNone(c.feed(close, 2))  # plain TCP/no key
        c.feed(start, 3)
        c.feed(failed, 4)
        c.feed(failed, 5)  # multiple offered bad keys still ONE session
        c.feed('Accepted publickey for git from 198.51.100.8 port 1234 ssh2: ED25519 SHA256:def', 6)
        self.assertIsNone(c.feed(close, 7))  # failed key then valid key + command denied
        c.feed(start, 8)
        self.assertIsNone(c.feed(failed + '\n' + close, 9))
        self.assertIsNone(c.feed(close, 10))  # newline injection did not mark failure
        c.feed(start, 11)
        c.feed('Invalid user evil from 198.51.100.8 port 1234', 12)
        self.assertIsNone(c.feed('Connection closed by invalid user evil 198.51.100.8 port 1234 [preauth]', 13))
        # Packaged VERBOSE sshd emits no Failed publickey for invalid users:
        # this cannot safely distinguish a key offer from SSH none, so abstain.
        for port in range(1000, 1100):
            c.feed(start.replace('1234', str(port)), 14)
        self.assertLessEqual(len(c.sessions), 2)
        c.feed('unrelated', 30)
        self.assertEqual(c.sessions, {})
        c.feed(failed, 31)  # never correlate without a fresh connection start
        self.assertIsNone(c.feed(close, 32))

class CollectorTests(unittest.TestCase):
    def test_unframed_E_file_is_not_a_trusted_record_stream(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            folder = Path(td)/'audit'
            mod = load()
            mod.prepare(folder)
            (folder/'sshd.log').write_text('Connection from 198.51.100.8 port 1234 on 127.0.0.1 port 22 rdomain ""\nFailed publickey for git from 198.51.100.8 port 1234 ssh2: ED25519 SHA256:abc\nConnection closed by authenticating user git 198.51.100.8 port 1234 [preauth]\n')
            self.assertEqual(mod.Collector(folder).poll(), [], '-E permits username newline injection; only framed syslog is trusted')

    def test_private_durable_tail_and_truncation(self):
        import tempfile
        import os
        import json
        with tempfile.TemporaryDirectory() as td:
            folder = Path(td) / 'ssh-audit'
            mod = load()
            self.assertTrue(hasattr(mod, 'Collector'), 'durable private SSH collector is missing')
            mod.prepare(folder)
            log = folder / 'sshd.log'
            lines = ['Connection from 198.51.100.8 port 1234 on 127.0.0.1 port 22 rdomain ""',
                     'Failed publickey for git from 198.51.100.8 port 1234 ssh2: ED25519 SHA256:abc',
                     'Connection closed by authenticating user git 198.51.100.8 port 1234 [preauth]']
            import time
            import datetime
            received_at = time.time() - 3
            lines = [json.dumps({'message':line, 'received_at':received_at}) for line in lines]
            log.write_text('\n'.join(lines[:2]) + '\n')
            os.chmod(log, 0o600)
            self.assertEqual(mod.Collector(folder).poll(), [])
            with log.open('a') as f:
                f.write(lines[2] + '\n')
            events = mod.Collector(folder).poll()
            self.assertEqual(len(events), 1)
            self.assertEqual(events[0]['source_ip'], '198.51.100.8')
            self.assertEqual(events[0]['occurred_at'], datetime.datetime.fromtimestamp(received_at, datetime.timezone.utc).isoformat())
            self.assertEqual(set(events[0]), {'schema', 'source_ip', 'id', 'occurred_at'})
            self.assertEqual(mod.Collector(folder).poll(), [])
            # Rotation performed by collector after draining; offsets and sessions reset.
            collector = mod.Collector(folder, max_bytes=1)
            self.assertEqual(collector.poll(), [])
            self.assertEqual(log.stat().st_size, 0)
            with log.open('a') as f:
                f.write('\n'.join(lines) + '\n')
            self.assertEqual(len(mod.Collector(folder).poll()), 1)
            log.unlink()
            log.symlink_to(folder / 'checkpoint.json')
            with self.assertRaises((ValueError, OSError)):
                mod.Collector(folder).poll()
            log.unlink()
            log.write_text('')
            os.chmod(log, 0o666)
            with self.assertRaises(ValueError):
                mod.Collector(folder).poll()

class ReceiverTests(unittest.TestCase):
    def test_datagrams_preserve_multiline_boundaries_and_socket_permissions(self):
        import tempfile
        import socket
        import os
        import json
        with tempfile.TemporaryDirectory() as td:
            folder = Path(td)/'audit'
            mod = load()
            self.assertTrue(hasattr(mod, 'Receiver'))
            receiver = mod.Receiver(folder)
            client = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
            try:
                directory = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    client.connect('/proc/self/fd/%d/dev-log' % directory)
                finally:
                    os.close(directory)
                self.assertEqual((folder/'dev-log').stat().st_mode & 0o777, 0o600)
                client.send(b'<38>Dec  2 01:00:00 sshd[42]: Invalid user evil\nConnection from 198.51.100.8 port 1234 on 127.0.0.1 port 22 rdomain ""\n')
                receiver.drain()
                envelopes = [json.loads(row) for row in (folder/'sshd.log').read_text().splitlines()]
                self.assertEqual(len(envelopes), 1)
                self.assertIn('\nConnection from', envelopes[0]['message'])
                self.assertEqual(mod.Collector(folder).poll(), [])
                self.assertEqual(mod.Classifier().sessions, {})
            finally:
                client.close()
                receiver.close()

class SELinuxTests(unittest.TestCase):
    def test_level_is_stable_distinct_and_valid(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location('ssh_audit_mod', ROOT / 'imageroot/bin/gitea_ssh_audit.py')
        mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
        seen = set()
        for uid in range(1000, 1300):
            level = mod.mcs_level(uid)
            self.assertEqual(level, mod.mcs_level(uid))
            m = re.fullmatch(r's0:c([0-9]+),c([0-9]+)', level)
            self.assertTrue(m and int(m[1]) < int(m[2]) < 1024, level)
            seen.add(level)
        self.assertGreater(len(seen), 250, 'levels must separate modules')

    def test_prepare_writes_level_and_pod_uses_it(self):
        import importlib.util, os, tempfile
        spec = importlib.util.spec_from_file_location('ssh_audit_mod2', ROOT / 'imageroot/bin/gitea_ssh_audit.py')
        mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
        with tempfile.TemporaryDirectory() as td:
            folder = Path(td) / 'ssh-audit'
            mod.prepare(folder)
            env = (folder / 'selinux.env').read_text()
            self.assertEqual(env, 'SSH_AUDIT_MCS=%s\n' % mod.mcs_level(os.getuid()))
            self.assertEqual((folder / 'selinux.env').stat().st_mode & 0o777, 0o600)
        pod = (ROOT / 'imageroot/systemd/user/gitea.service').read_text()
        self.assertIn('--security-opt=label=level:${SSH_AUDIT_MCS}', pod)
        self.assertIn('EnvironmentFile=-%E/state/ssh-audit/selinux.env', pod)
        self.assertLess(pod.index('gitea_ssh_audit.py --prepare'), pod.index('pod create'))

class PackagingTests(unittest.TestCase):
    def test_existing_pod_ports_and_service_use_private_audit(self):
        pod = (ROOT / 'imageroot/systemd/user/gitea.service').read_text()
        self.assertIn('--network=slirp4netns:allow_host_loopback=true,port_handler=slirp4netns', pod)
        self.assertIn('--publish 127.0.0.1:${TCP_PORT}:3000', pod)
        self.assertIn('--publish ${SSH_TCP_PORT}:22', pod)
        app = (ROOT / 'imageroot/systemd/user/gitea-app.service').read_text()
        self.assertIn('--volume=%E/state/ssh-audit:/var/log/gitea-ssh:Z', app)
        self.assertIn('ssh-audit/sshd-run:/etc/s6/openssh/run:ro,Z', app)
        self.assertIn('gitea_ssh_audit.py --prepare', app)
        self.assertIn('gitea-ssh-audit.service', pod)
        wrapper = (ROOT / 'imageroot/bin/gitea-sshd-run').read_text()
        self.assertIn('source ./setup', wrapper)
        self.assertIn('ln -sf /var/log/gitea-ssh/dev-log /dev/log', wrapper)
        self.assertNotIn('sshd -D -E', wrapper)
        self.assertIn('sshd -D -o LogLevel=VERBOSE', wrapper)
        service = (ROOT / 'imageroot/systemd/user/gitea-ssh-audit.service').read_text()
        self.assertIn('StandardOutput=journal', service)
        self.assertIn('gitea_ssh_audit.py', service)

if __name__ == '__main__':
    unittest.main()
