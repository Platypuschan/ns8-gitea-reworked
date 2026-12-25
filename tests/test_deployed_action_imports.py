"""Deployed-layout subprocess regression, NOT native NS8 acceptance.

Execute unchanged production scripts with their action directory as sys.path[0].
Only agent transport/envfile I/O is a local adapter; auth modules are real.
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
                    if name in {"gitea_auth"}},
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

    def setup_mode(self, mode):
        self.write_env('gitea-setup.env', {'GITEA_SETUP_MODE': mode})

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
        result = self.execute(str(self.install / 'actions/get-configuration/20read'))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn('central_auth', json.loads(result.stdout))

    def test_configure_from_deployed_action_path(self):
        for mode in ('managed', 'manual'):
            with self.subTest(setup_mode=mode):
                self.setup_mode('pending')
                result = self.execute('.config/actions/configure-module/10configure_environment_vars',
                                      {'host': 'gitea.test', 'setup_mode': mode})
                self.assertEqual(result.returncode, 0, result.stderr)
                stored = json.loads((self.state / 'gitea-setup.env').read_text())
                self.assertEqual(stored['GITEA_SETUP_MODE'], mode)
                self.assertNotIn('GITEA_CENTRAL_AUTH', stored)

    def test_get_configuration_from_deployed_action_path(self):
        for mode in ('managed', 'manual'):
            with self.subTest(setup_mode=mode):
                self.setup_mode(mode)
                result = self.execute('.config/actions/get-configuration/20read')
                self.assertEqual(result.returncode, 0, result.stderr)
                configuration = json.loads(result.stdout)
                self.assertEqual(configuration['host'], 'gitea.test')
                self.assertEqual(configuration['setup_mode'], mode)
                self.assertNotIn('central_auth_status', configuration)
