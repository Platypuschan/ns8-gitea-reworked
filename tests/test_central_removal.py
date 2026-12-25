"""The removed central IdP MFA mode must leave nothing behind (releases up to 0.4.30)."""
import importlib.util
import json
import os
import sys
import tempfile
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOKEN = 'ns8-private-automation-0123456789abcdef'


def load():
    agent = types.ModuleType('agent')
    def read(path):
        return json.loads(Path(path).read_text())
    def write(path, values):
        Path(path).write_text(json.dumps(values))
    agent.read_envfile, agent.write_envfile = read, write
    sys.modules['agent'] = agent
    spec = importlib.util.spec_from_file_location('gitea_central_removal', ROOT / 'imageroot/bin/gitea_central_removal.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class Removal(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cwd = os.getcwd()
        os.chdir(self.tmp.name)
        self.addCleanup(os.chdir, self.cwd)
        self.write('gitea-setup.env', {'GITEA_SETUP_MODE': 'managed', 'GITEA_CENTRAL_AUTH': 'idp_mfa', 'GITEA_MAILER_FROM': ''})
        self.write('gitea.env', {
            'GITEA__server__DOMAIN': 'gitea.test',
            'GITEA__service__ENABLE_PASSWORD_SIGNIN_FORM': 'false', 'GITEA__service__ENABLE_BASIC_AUTHENTICATION': 'false',
            'GITEA__service__ENABLE_PASSKEY_AUTHENTICATION': 'false',
            'GITEA__service__ENABLE_REVERSE_PROXY_AUTHENTICATION': 'false',
            'GITEA__service__ENABLE_REVERSE_PROXY_AUTHENTICATION_API': 'false',
            'GITEA__session__PROVIDER': 'file', 'GITEA__session__PROVIDER_CONFIG': '/data/gitea/sessions',
            'GITEA__oauth2_client__ACCOUNT_LINKING': 'disabled'})
        self.write('gitea-sso.env', {'GITEA_SSO_ENABLED': 'true', 'GITEA_SSO_APPLIED': 'abc'})
        self.write('gitea-central-state.json', {'recovery_uid': 1})
        self.write('gitea-automation.json', {'uid': 1, 'name': TOKEN, 'token': 'a' * 40})
        self.removal = load()

    def write(self, name, values):
        Path(name).write_text(json.dumps(values))

    def read(self, name):
        return json.loads(Path(name).read_text())

    def test_settings_return_to_the_managed_configuration(self):
        self.assertTrue(self.removal.remove_settings())
        self.assertEqual(self.read('gitea-setup.env'), {'GITEA_SETUP_MODE': 'managed', 'GITEA_MAILER_FROM': ''})
        env = self.read('gitea.env')
        self.assertEqual(env['GITEA__service__ENABLE_PASSWORD_SIGNIN_FORM'], 'true')
        self.assertEqual(env['GITEA__service__ENABLE_BASIC_AUTHENTICATION'], 'true')
        self.assertEqual(env['GITEA__service__ENABLE_PASSKEY_AUTHENTICATION'], 'true')
        self.assertEqual(env['GITEA__service__ENABLE_REVERSE_PROXY_AUTHENTICATION'], 'false')
        self.assertEqual(env['GITEA__oauth2_client__ACCOUNT_LINKING'], 'auto')
        self.assertNotIn('GITEA__session__PROVIDER', env)
        self.assertEqual(env['GITEA__server__DOMAIN'], 'gitea.test')
        self.assertEqual(self.read('gitea-sso.env')['GITEA_SSO_APPLIED'], '')
        self.assertFalse(Path('gitea-central-state.json').exists())

    def test_second_run_changes_nothing(self):
        self.removal.remove_settings()
        before = {n: Path(n).read_text() for n in ('gitea-setup.env', 'gitea.env', 'gitea-sso.env')}
        self.assertFalse(self.removal.remove_settings())
        self.assertEqual(before, {n: Path(n).read_text() for n in before})

    def test_instance_that_never_used_it_is_not_touched(self):
        for n in ('gitea-central-state.json',):
            Path(n).unlink()
        self.write('gitea-setup.env', {'GITEA_SETUP_MODE': 'managed'})
        before = Path('gitea.env').read_text()
        self.assertFalse(self.removal.remove_settings())
        self.assertEqual(Path('gitea.env').read_text(), before)

    def test_manual_mode_keeps_account_linking_unmanaged(self):
        self.write('gitea-setup.env', {'GITEA_SETUP_MODE': 'manual', 'GITEA_CENTRAL_AUTH': 'idp_mfa'})
        self.removal.remove_settings()
        self.assertEqual(self.read('gitea.env')['GITEA__oauth2_client__ACCOUNT_LINKING'], 'disabled')


class TokenRevocation(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cwd = os.getcwd()
        os.chdir(self.tmp.name)
        self.addCleanup(os.chdir, self.cwd)
        self.removal = load()
        self.sql = []

    def run_sql(self, remaining='0'):
        def run(sql):
            self.sql.append(sql)
            return remaining if sql.startswith('SELECT') else ''
        return run

    def test_token_is_deleted_verified_and_the_file_removed(self):
        Path('gitea-automation.json').write_text(json.dumps({'name': TOKEN}))
        self.assertTrue(self.removal.revoke_automation_token(self.run_sql()))
        self.assertIn(f"DELETE FROM access_token WHERE name = '{TOKEN}';", self.sql)
        self.assertFalse(Path('gitea-automation.json').exists())

    def test_file_stays_when_the_deletion_cannot_be_verified(self):
        Path('gitea-automation.json').write_text(json.dumps({'name': TOKEN}))
        with self.assertRaises(RuntimeError):
            self.removal.revoke_automation_token(self.run_sql('1'))
        self.assertTrue(Path('gitea-automation.json').exists())

    def test_hostile_name_never_reaches_sql(self):
        Path('gitea-automation.json').write_text(json.dumps({'name': "x'; DROP TABLE access_token;--"}))
        with self.assertRaises(RuntimeError):
            self.removal.revoke_automation_token(self.run_sql())
        self.assertEqual(self.sql, [])

    def test_nothing_to_do_without_a_token_file(self):
        self.assertFalse(self.removal.revoke_automation_token(self.run_sql()))
        self.assertEqual(self.sql, [])


class Wiring(unittest.TestCase):
    def test_nothing_of_the_central_mode_remains(self):
        for path in ('imageroot/bin/gitea_central.py', 'imageroot/bin/gitea-central-auth', 'docs/CENTRAL-MFA.md'):
            self.assertFalse((ROOT / path).exists(), path)
        for path in ('imageroot/bin/gitea_auth.py', 'imageroot/systemd/user/gitea-app.service',
                     'imageroot/actions/configure-module/10configure_environment_vars',
                     'imageroot/actions/get-configuration/20read', 'ui/src/views/Settings.vue'):
            text = (ROOT / path).read_text()
            for word in ('gitea_central import', 'gitea-central-auth', 'central_auth', 'idp_mfa'):
                self.assertNotIn(word, text, path)

    def test_update_and_restore_run_the_removal(self):
        self.assertIn('gitea-remove-central', (ROOT / 'imageroot/update-module.d/10remove-central').read_text())
        self.assertIn('gitea-remove-central', (ROOT / 'imageroot/actions/restore-module/80start_services').read_text())

    def test_source_is_written_without_skip_local_2fa(self):
        self.assertIn('"--skip-local-2fa=false"', (ROOT / 'imageroot/bin/gitea_auth.py').read_text())


if __name__ == '__main__':
    unittest.main()
