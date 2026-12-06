"""Startup ordering regression, not a native NS8/systemd acceptance test.

Real production main/reconcile/prestart, OS flock, separate processes and HTTP
health probe. Only NS8 envfile and post-health Gitea/IdP mutations are adapters.
The parent models systemd: listener becomes healthy only after ExecStartPre.
"""
import http.server
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
# Override only for replay against an extracted immutable published payload.
BIN = Path(os.environ.get('GITEA_STARTUP_TEST_BIN', ROOT / 'imageroot/bin'))

RECONCILER = '''
import fcntl
import pathlib
from unittest import mock
import gitea_auth as auth
original_wait = auth.wait_for_gitea

def wait():
    pathlib.Path('waiting').touch()
    return original_wait(timeout=3)

def mutation(*args):
    # Every post-health auth mutation must still own the real exclusive lock.
    with open(auth.LOCK_FILE, 'r+') as other:
        try:
            fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            pass
        else:
            raise AssertionError('authentication mutation was not serialized')
    pathlib.Path('mutated').touch()

with (mock.patch.object(auth, 'wait_for_gitea', side_effect=wait),
      mock.patch.object(auth, 'ensure_recovery_admin', side_effect=mutation),
      mock.patch.object(auth, 'reconcile_ad', side_effect=mutation),
      mock.patch.object(auth, 'reconcile_sso', side_effect=mutation)):
    raise SystemExit(auth.main(['--strict-sso']))
'''


class StartupLockTests(unittest.TestCase):
    def test_configure_wait_does_not_block_prestart_and_mutations_stay_locked(self):
        self.run_startup(becomes_healthy=True)

    def test_unhealthy_listener_still_aborts_without_authentication_mutations(self):
        self.run_startup(becomes_healthy=False)

    def run_startup(self, *, becomes_healthy):
        with tempfile.TemporaryDirectory() as temporary:
            state = Path(temporary)
            # Native agent package is unavailable: adapt envfile reads only.
            adapter = state / 'pypkg'
            adapter.mkdir()
            (adapter / 'agent.py').write_text(
                'import json\nfrom pathlib import Path\n'
                'def read_envfile(path):\n'
                '    return json.loads(Path(path).read_text())\n')
            (state / 'gitea-setup.env').write_text(
                '{"GITEA_SETUP_MODE":"managed","GITEA_CENTRAL_AUTH":"legacy"}')
            # These are genuine absent/default-off AD and SSO configurations.
            for filename in ('gitea-auth.env', 'gitea-sso.env'):
                (state / filename).write_text('{}')
            healthy = threading.Event()

            class Health(http.server.BaseHTTPRequestHandler):
                def do_GET(self):
                    self.send_response(200 if healthy.is_set() else 503)
                    self.end_headers()

                def log_message(self, format, *args):
                    pass

            server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Health)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            self.addCleanup(server.server_close)
            self.addCleanup(server.shutdown)
            environment = {k: v for k, v in os.environ.items() if not k.startswith('PYTHON')}
            environment.update(PYTHONPATH=os.pathsep.join((str(adapter), str(BIN))),
                               TCP_PORT=str(server.server_port), HOME=str(state))
            processes = []
            try:
                reconcile = subprocess.Popen([sys.executable, '-c', RECONCILER],
                                             cwd=state, env=environment,
                                             stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                             text=True)
                processes.append(reconcile)
                deadline = time.monotonic() + 3
                while not (state / 'waiting').exists() and time.monotonic() < deadline:
                    if reconcile.poll() is not None:
                        break
                    time.sleep(.01)
                self.assertTrue((state / 'waiting').exists(), 'reconciler never reached readiness')
                prestart = subprocess.Popen([sys.executable, str(BIN / 'gitea-central-auth'), '--prestart'],
                                            cwd=state, env=environment,
                                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                processes.append(prestart)
                try:
                    _, error = prestart.communicate(timeout=1)
                except subprocess.TimeoutExpired:
                    self.fail('ExecStartPre is blocked by reconciliation holding the auth lock while waiting for health')
                self.assertEqual(prestart.returncode, 0, error)
                if becomes_healthy:
                    healthy.set()  # systemd can now start the application listener.
                _, error = reconcile.communicate(timeout=6)
                if becomes_healthy:
                    self.assertEqual(reconcile.returncode, 0, error)
                    self.assertTrue((state / 'mutated').exists())
                else:
                    self.assertEqual(reconcile.returncode, 1, error)
                    self.assertIn('Gitea did not become healthy within 3 seconds', error)
                    self.assertFalse((state / 'mutated').exists())
            finally:
                for process in processes:
                    if process.poll() is None:
                        process.kill()
                    process.communicate()


if __name__ == '__main__':
    unittest.main()
