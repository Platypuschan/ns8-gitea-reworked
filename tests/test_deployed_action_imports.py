"""Deployed-layout subprocess regression, NOT native NS8 acceptance.

Execute unchanged production scripts with their action directory as sys.path[0].
Only agent transport/envfile I/O is a local adapter; central/auth modules are real.
No inherited PYTHONPATH or repository bin search path. The explicit pypkg path
matches node/add-module's agent.env; agent.service sets AGENT_INSTALL_DIR=%E.
"""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
AGENT_ADAPTER = '''
import atexit
import json
import os
from pathlib import Path
import sys

def read_envfile(path):
    return json.loads(Path(path).read_text())

def write_envfile(path, values):
    Path(path).write_text(json.dumps(values))

def assert_exp(condition, message):
    if not condition:
        raise AssertionError(message)

def bind_user_domains(domains, check):
    assert domains == []

def redis_connect(**kwargs):
    return None

def get_smarthost_settings(connection):
    return {"enabled": False}

@atexit.register
def audit_imports():
    Path("imports.json").write_text(json.dumps({
        "initial_path": INITIAL_PATH,
        "modules": {name: module.__file__ for name, module in sys.modules.items()
                    if name in {"gitea_central", "gitea_auth"}},
    }))

INITIAL_PATH = list(sys.path)
'''


class DeployedActionImportTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.home = Path(self.temporary.name) / 'home/gitea1'
        # NS8 rootless agent.service sets AGENT_INSTALL_DIR=%E (~/.config).
        # node/add-module extracts the entire imageroot there, not ~/.local.
        self.install = self.home / '.config'
        shutil.copytree(ROOT / 'imageroot', self.install)
        self.pypkg = self.install / 'pypkg'
        self.pypkg.mkdir(exist_ok=True)
        (self.pypkg / 'agent.py').write_text(AGENT_ADAPTER)
        self.state = self.install / 'state'
        self.state.mkdir(parents=True)
        self.environment = {key: value for key, value in os.environ.items()
                            if not key.startswith('PYTHON')}
        self.environment.update(HOME=str(self.home), AGENT_INSTALL_DIR=str(self.install),
                                PYTHONPATH=str(self.pypkg),
                                SSH_TCP_PORT='2222', TRAEFIK_HOST='gitea.test')

    def setup_mode(self, mode, central='legacy'):
        self.write_env('gitea-setup.env', {'GITEA_SETUP_MODE': mode,
                                         'GITEA_CENTRAL_AUTH': central})

    def write_env(self, path, values):
        (self.state / path).write_text(json.dumps(values))

    def execute(self, relative, data=None, arguments=()):
        script = self.home / relative
        # NS8's agent package is unavailable here; pypkg contains an adapter.
        result = subprocess.run([sys.executable, '-s', str(script), *arguments], cwd=self.state,
                                env=self.environment, input=json.dumps(data or {}),
                                text=True, capture_output=True, timeout=15)
        self.audit = json.loads((self.state / 'imports.json').read_text())
        self.assertEqual(self.audit['initial_path'][0], str(script.parent))
        self.assertIn(str(self.pypkg), self.audit['initial_path'])
        if script.is_relative_to(self.install / 'actions'):
            self.assertNotIn(str(self.install / 'bin'), self.audit['initial_path'])
        self.assertFalse(any(str(ROOT) in path for path in self.audit['initial_path']))
        return result

    def assert_central_imported(self):
        self.assertEqual(self.audit['modules']['gitea_central'],
                         str(self.install / 'bin/gitea_central.py'))

    def assert_auth_imported(self):
        self.assert_central_imported()
        self.assertEqual(self.audit['modules']['gitea_auth'],
                         str(self.install / 'bin/gitea_auth.py'))

    def test_central_readback_imports_auth_and_remains_blocked_without_verified_state(self):
        self.setup_mode('managed', 'idp_mfa')
        result = self.execute('.config/actions/get-configuration/20read')
        self.assertEqual(result.returncode, 0, result.stderr)
        configuration = json.loads(result.stdout)
        self.assertEqual(configuration['central_auth'], 'idp_mfa')
        self.assertEqual(configuration['central_auth_status']['state'], 'blocked')
        self.assertTrue(configuration['central_auth_status']['issues'])
        self.assert_auth_imported()

    def test_actions_follow_agent_install_dir_outside_home(self):
        # A non-default installation must follow the agent contract, not HOME.
        relocated = Path(self.temporary.name) / 'custom-agent-root'
        self.install.rename(relocated)
        self.install = relocated
        self.state = self.install / 'state'
        self.pypkg = self.install / 'pypkg'
        self.environment.update(AGENT_INSTALL_DIR=str(self.install),
                                PYTHONPATH=str(self.pypkg))
        self.setup_mode('pending')
        result = self.execute(str(self.install / 'actions/configure-module/10configure_environment_vars'),
                              {'host': 'gitea.test', 'setup_mode': 'managed'})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assert_central_imported()
        result = self.execute(str(self.install / 'actions/get-configuration/20read'))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)['central_auth'], 'legacy')
        self.assert_central_imported()

    def test_central_removal_imports_auth_and_rejects_before_persistence(self):
        self.setup_mode('managed', 'idp_mfa')
        before = (self.state / 'gitea-setup.env').read_bytes()
        result = self.execute('.config/actions/configure-module/10configure_environment_vars',
                              {'host': 'gitea.test', 'central_auth': 'legacy'})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('no password fallback', result.stderr)
        self.assertEqual((self.state / 'gitea-setup.env').read_bytes(), before)
        self.assertFalse((self.state / 'gitea.env').exists())
        self.assert_auth_imported()

    def test_bin_entrypoint_resolves_both_modules_for_prestart_and_restore(self):
        for argument in ('--prestart', '--restored'):
            with self.subTest(argument=argument):
                self.setup_mode('managed')
                result = self.execute('.config/bin/gitea-central-auth', arguments=(argument,))
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assert_auth_imported()
        self.setup_mode('managed', 'idp_mfa')
        result = self.execute('.config/bin/gitea-central-auth', arguments=('--restored',))
        self.assertEqual(result.returncode, 0, result.stderr)
        restored = json.loads((self.state / 'gitea-central-state.json').read_text())
        self.assertFalse(restored['cutover_done'])
        self.assertEqual(restored['status']['state'], 'blocked')
        self.assert_auth_imported()

    def test_restore_hook_runs_real_bin_entrypoint_before_mocked_services(self):
        self.setup_mode('managed', 'idp_mfa')

        # Service management is deliberately mocked: no host/NS8 services touched.
        service = self.install / 'bin/systemctl'
        service.write_text('#!/bin/sh\nprintf "%s\\n" "$*" >> service-calls.log\n')
        service.chmod(0o700)
        environment = self.environment | {'PATH': str(self.install / 'bin') + os.pathsep + os.defpath}
        result = subprocess.run(['/bin/bash', str(self.home / '.config/actions/restore-module/80start_services')],
                                cwd=self.state, env=environment, capture_output=True,
                                text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.audit = json.loads((self.state / 'imports.json').read_text())
        self.assert_auth_imported()
        restored = json.loads((self.state / 'gitea-central-state.json').read_text())
        self.assertFalse(restored['cutover_done'])
        self.assertEqual(restored['status']['state'], 'blocked')
        self.assertEqual((self.state / 'service-calls.log').read_text().splitlines(),
                         ['--user enable gitea.service', '--user restart gitea.service',
                          '--user enable --now gitea-sso-revoke.timer'])

    def test_prestart_preserves_fail_closed_for_invalid_persisted_policy(self):
        self.setup_mode('managed', 'invalid')
        result = self.execute('.config/bin/gitea-central-auth', arguments=('--prestart',))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Central authentication blocked startup: RuntimeError', result.stderr)
        self.assert_auth_imported()

    def test_configure_from_deployed_action_path(self):
        for mode in ('managed', 'manual'):
            with self.subTest(setup_mode=mode):
                self.setup_mode('pending')
                result = self.execute('.config/actions/configure-module/10configure_environment_vars',
                                      {'host': 'gitea.test', 'setup_mode': mode})
                self.assertEqual(result.returncode, 0, result.stderr)
                stored = json.loads((self.state / 'gitea-setup.env').read_text())
                self.assertEqual(stored['GITEA_SETUP_MODE'], mode)
                self.assertEqual(stored['GITEA_CENTRAL_AUTH'], 'legacy')
                self.assert_central_imported()

    def test_get_configuration_from_deployed_action_path(self):
        for mode in ('managed', 'manual'):
            with self.subTest(setup_mode=mode):
                self.setup_mode(mode)
                result = self.execute('.config/actions/get-configuration/20read')
                self.assertEqual(result.returncode, 0, result.stderr)
                configuration = json.loads(result.stdout)
                self.assertEqual(configuration['host'], 'gitea.test')
                self.assertEqual(configuration['setup_mode'], mode)
                self.assertEqual(configuration['central_auth_status'],
                                 {'state': 'legacy', 'issues': []})
                self.assert_central_imported()
