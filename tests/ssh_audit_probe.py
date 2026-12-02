#!/usr/bin/env python3
"""Disposable real packaged OpenSSH probe, NOT full NS8/Gitea account acceptance.

Uses loopback-only random forwarded ports and exact owned container cleanup.
Run from the repository with python3 tests/ssh_audit_probe.py.
"""
import importlib.util
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('audit', ROOT/'imageroot/bin/gitea_ssh_audit.py')
audit = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit)

def run(args, check=True):
    p = subprocess.run(args, capture_output=True, text=True, timeout=90)
    if check and p.returncode:
        raise AssertionError(str(args[:4]) + '\n' + p.stdout + p.stderr)
    return p


def main():
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    probe.connect(('192.0.2.1', 9))
    local_ip = probe.getsockname()[0]
    probe.close()
    results = []
    with tempfile.TemporaryDirectory(prefix='gitea-ssh-audit-', dir=os.environ['TMPDIR']) as td:
        root = Path(td)
        for key in ('accepted', 'unknown', 'other'):
            run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(root/key)])
        authorized = root/'authorized_keys'
        authorized.write_text('command="/bin/false",no-port-forwarding,no-agent-forwarding,no-X11-forwarding ' + (root/'accepted.pub').read_text())
        for handler in ('rootlesskit', 'slirp4netns'):
            folder = root/handler
            audit.prepare(folder)
            receiver = audit.Receiver(folder)
            import threading
            stop = threading.Event()
            def pump():
                while not stop.wait(.02):
                    receiver.drain()
            thread = threading.Thread(target=pump, daemon=True)
            thread.start()
            name = 'gitea-audit-probe-' + uuid.uuid4().hex[:12]
            try:
                run(['podman', 'run', '-d', '--name', name, '--network',
                     'slirp4netns:allow_host_loopback=true,port_handler=' + handler,
                     '-p', '127.0.0.1::22', '-v', str(folder)+':/var/log/gitea-ssh:Z',
                     '-v', str(folder/'sshd-run')+':/etc/s6/openssh/run:ro,Z',
                     'docker.gitea.com/gitea:28.3.0'])
                address = run(['podman', 'port', name, '22/tcp']).stdout.strip()
                host, port = address.rsplit(':', 1)
                for _ in range(90):
                    ready = run(['podman', 'exec', name, 'sh', '-c',
                                 'test -f /data/ssh/ssh_host_ed25519_key.pub && test -d /data/git/.ssh && test -f /data/gitea/conf/app.ini'], False)
                    if ready.returncode == 0:
                        break
                    time.sleep(.5)
                else:
                    raise AssertionError('packaged image did not initialize')
                hostpub = root/(handler+'-host.pub')
                run(['podman', 'cp', name+':/data/ssh/ssh_host_ed25519_key.pub', str(hostpub)])
                known = root/(handler+'-known')
                known.write_text('['+host+']:'+port+' '+hostpub.read_text())
                run(['podman', 'cp', str(authorized), name+':/data/git/.ssh/authorized_keys'])
                run(['podman', 'exec', name, 'chown', 'git:git', '/data/git/.ssh/authorized_keys'])
                run(['podman', 'exec', name, 'chmod', '600', '/data/git/.ssh/authorized_keys'])
                # Assert an actual permission denial, not an exec/setup failure.
                denied = run(['podman', 'exec', '--user', 'git', name, 'sh', '-c',
                              'id; echo forged >> /var/log/gitea-ssh/sshd.log'], False)
                assert 'uid=1000(git)' in denied.stdout and 'Permission denied' in denied.stderr, denied
                assert 'forged' not in (folder/'sshd.log').read_text()
                socket_denied = run(['podman', 'exec', '--user', 'git', name, 'logger', '-t', 'sshd[999]', 'forged-socket'], False)
                assert socket_denied.returncode != 0 and 'Permission denied' in socket_denied.stderr, socket_denied.stderr
                time.sleep(.1)
                assert 'forged-socket' not in (folder/'sshd.log').read_text()
                base = ['ssh', '-p', port, '-b', local_ip, '-o', 'BatchMode=yes', '-o', 'IdentitiesOnly=yes',
                        '-o', 'IdentityAgent=none', '-o', 'PreferredAuthentications=publickey',
                        '-o', 'StrictHostKeyChecking=yes', '-o', 'UserKnownHostsFile='+str(known),
                        '-o', 'GlobalKnownHostsFile=/dev/null', '-o', 'HostKeyAlgorithms=ssh-ed25519', '-o', 'ConnectTimeout=5']
                collector = audit.Collector(folder)
                collector.poll()
                cases = [('bad-key', ['unknown'], 'git', 255, 1),
                         ('multiple-bad-keys', ['unknown', 'other'], 'git', 255, 1),
                         ('bad-then-valid', ['unknown', 'accepted'], 'git', 1, 0),
                         ('valid-command-denied', ['accepted'], 'git', 1, 0),
                         ('invalid-user', ['unknown'], 'not-a-gitea-user', 255, 0)]
                expected_ip = local_ip if handler == 'slirp4netns' else '10.0.2.100'
                for label, keys, user, code, count in cases:
                    args = base.copy()
                    for key in keys:
                        args += ['-i', str(root/key)]
                    response = run(args+[user+'@'+host, 'anything'], False)
                    assert response.returncode == code, (label, response.returncode, response.stderr)
                    time.sleep(.2)
                    events = collector.poll()
                    assert len(events) == count, (label, events, (folder/'sshd.log').read_text())
                    assert all(e['source_ip'] == expected_ip for e in events), events
                    # Check persisted offset/restart does not duplicate sessions.
                    assert audit.Collector(folder).poll() == []
                    results.append({'handler':handler,'case':label,'ssh_exit':code,'events':len(events),'peer_ip':expected_ip})
                # Bypass OpenSSH client's username validation to exercise server-side
                # framing with a real control character on the SSH wire. Paramiko is
                # a probe-only dependency; production collector uses stdlib only.
                import paramiko
                injection = 'evil' + chr(10) + 'Failed publickey for git from 198.51.100.250 port 9999 ssh2: ED25519 SHA256:abc'
                wire = socket.create_connection((host, int(port)), timeout=5)
                transport = paramiko.Transport(wire)
                try:
                    transport.start_client(timeout=5)
                    assert transport.get_remote_server_key().get_base64() == hostpub.read_text().split()[1]
                    try:
                        transport.auth_publickey(injection, paramiko.Ed25519Key.from_private_key_file(str(root/'unknown')))
                    except paramiko.AuthenticationException:
                        pass
                    else:
                        raise AssertionError('malicious username unexpectedly authenticated')
                finally:
                    transport.close()
                    wire.close()
                time.sleep(.2)
                assert collector.poll() == []
                framed = (folder/'sshd.log').read_text()
                envelopes = [json.loads(row) for row in framed.splitlines()]
                assert any(('Invalid user evil' + chr(92) + 'n') in row['message'] for row in envelopes), repr(framed)
                assert not any(row['message'].startswith('Failed publickey for git from 198.51.100.250') for row in envelopes)
                results.append({'handler':handler,'case':'server-newline-username','events':0,'json_escaped_newline':True})
                # Actual IPv6 daemon authentication within the disposable namespace.
                # This does NOT establish IPv6 forwarding support of slirp4netns.
                run(['podman', 'cp', str(root/'unknown'), name+':/tmp/probe-key'])
                ipv6known = root/'v6known'
                ipv6known.write_text('::1 '+hostpub.read_text())
                run(['podman', 'cp', str(ipv6known), name+':/tmp/probe-known'])
                v6 = run(['podman', 'exec', name, 'ssh', '-6', '-o', 'BatchMode=yes', '-o', 'IdentityAgent=none',
                          '-o', 'IdentitiesOnly=yes', '-o', 'StrictHostKeyChecking=yes',
                          '-o', 'UserKnownHostsFile=/tmp/probe-known', '-i', '/tmp/probe-key', 'git@::1', 'anything'], False)
                assert v6.returncode == 255, v6.stderr
                time.sleep(.2)
                events = collector.poll()
                assert len(events) == 1 and events[0]['source_ip'] == '::1', (events, v6.stderr)
                results.append({'handler':handler,'case':'direct-ipv6-bad-key','events':1,'peer_ip':'::1'})
                with socket.create_connection((host, int(port)), timeout=5) as conn:
                    conn.recv(200)
                time.sleep(.2)
                assert collector.poll() == []
                raw = (folder/'sshd.log').read_text()
                assert 'Failed publickey for git from '+expected_ip in raw
                assert 'Accepted publickey for git from '+expected_ip in raw
                assert any(json.loads(row)['message'].startswith('Server listening on ') for row in raw.splitlines()), repr(raw[:200])
                # Keep actual -E framing evidence with no private keys or account data.
                evidence = Path(os.environ.get('SSH_AUDIT_EVIDENCE_DIR', os.environ['TMPDIR']))
                evidence.mkdir(exist_ok=True, parents=True)
                (evidence/('gitea-ssh-'+handler+'.log')).write_text(raw)
            finally:
                run(['podman', 'rm', '-f', '-v', name], False)
                assert run(['podman', 'container', 'exists', name], False).returncode == 1
                stop.set()
                thread.join(timeout=3)
                receiver.close()
    print(json.dumps({'cases':results,'tcp_only_events':0,'git_log_write_denied':True,'owned_cleanup_verified':True}, indent=2))

if __name__ == '__main__':
    main()
