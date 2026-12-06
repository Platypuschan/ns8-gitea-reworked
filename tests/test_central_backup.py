"""Real Restic selection/restore with SQLite and CLI/NS8 transport adapters.

This is not a native NS8/PostgreSQL lifecycle acceptance test. Set RESTIC_BINARY
(or install restic) to exercise the actual production --files-from selection.
All credentials are generated inside disposable fixtures, never source-controlled.
"""
import contextlib
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'imageroot/bin'))
import gitea_central as central

RESTIC = os.environ.get('RESTIC_BINARY') or shutil.which('restic')


@unittest.skipUnless(RESTIC, 'real backup fixture requires restic or RESTIC_BINARY')
class CentralBackupTests(unittest.TestCase):
    def test_selected_private_state_restores_preflight_and_verified_pat_without_adoption(self):
        with tempfile.TemporaryDirectory() as directory, contextlib.ExitStack() as stack:
            base = Path(directory)
            origin = base / 'origin'
            state = origin / 'state'
            state.mkdir(parents=True)
            volume = origin / 'volumes/gitea-app/gitea/conf'
            volume.mkdir(parents=True)
            (volume / 'app.ini').write_text('[server]\nAPP_DATA_PATH=/data/gitea\n')
            envs = {
                'database.env': {'POSTGRES_DB':'gitea'},
                'gitea-db.env': {'GITEA__database__DB_TYPE':'postgres'},
                'gitea.env': central.denial_environment(),
                'gitea-auth.env': {'GITEA_AUTH_ENABLED':'false'},
                'gitea-setup.env': {'GITEA_SETUP_MODE':'managed','GITEA_CENTRAL_AUTH':'idp_mfa'},
                'gitea-sso.env': {'GITEA_SSO_ENABLED':'true','GITEA_SSO_IDP_MODULE':'idp1',
                                  'GITEA_SSO_DOMAIN':'ad.test'},
                'gitea-recovery.env': {'GITEA_RECOVERY_USERNAME':'ns8-recovery-admin',
                                       'GITEA_RECOVERY_PASSWORD':secrets.token_urlsafe(36)},
            }
            for name, values in envs.items():
                path = state / name
                path.write_text(''.join(f'{key}={value}\n' for key, value in values.items()))
                path.chmod(0o600)
            pin = {'id':4, 'client_id':'registered-client',
                   'discovery':'https://idp.invalid/realms/test/.well-known/openid-configuration'}
            policy = {'binding':{'idp_module':'idp1','domain':'ad.test'}, 'source':pin,
                      'recovery_uid':7, 'cutover_done':True}
            central.private_json(state / 'gitea-central-state.json', policy)
            # Native 28.3.0 hash format, verified by real production verifier below;
            # generated fixture credential, NOT evidence of a native CLI mint.
            token = secrets.token_hex(20)
            salt = secrets.token_hex(10)
            pat = {'uid':7,'name':'fixture-private-automation','scope':'write:admin','token':token}
            central.private_json(state / 'gitea-automation.json', pat)
            (state / 'unselected-secret.env').write_text(secrets.token_hex(32))
            db = sqlite3.connect(state / 'gitea.pg_dump')
            db.executescript('''
                CREATE TABLE "user" (id INTEGER, name TEXT, email TEXT, login_type INTEGER,
                    login_source INTEGER, login_name TEXT, type INTEGER, is_admin BOOLEAN,
                    is_active BOOLEAN, prohibit_login BOOLEAN);
                INSERT INTO "user" VALUES
                    (7,'ns8-recovery-admin','ns8-recovery-admin@localhost.invalid',0,0,'',0,1,1,0),
                    (8,'primary','primary@example.test',6,4,'immutable-subject',0,0,1,0);
                CREATE TABLE external_login_user (user_id INTEGER, login_source_id INTEGER, external_id TEXT);
                CREATE TABLE login_source (id INTEGER, type INTEGER, name TEXT,
                    is_active BOOLEAN, two_factor_policy TEXT, cfg TEXT);
                CREATE TABLE access_token (uid INTEGER, name TEXT, scope TEXT, token_hash TEXT, token_salt TEXT);
            ''')
            db.execute('INSERT INTO login_source VALUES (4,6,?,1,?,?)', ('ns8-sso','skip',json.dumps({
                'Provider':'openidConnect','ClientID':pin['client_id'],
                'OpenIDConnectAutoDiscoveryURL':pin['discovery']})))
            db.execute('INSERT INTO access_token VALUES (?,?,?,?,?)', (7,pat['name'],'write:admin',
                hashlib.pbkdf2_hmac('sha256',token.encode(),salt.encode(),10000,50).hex(),salt))
            db.commit()
            db.close()
            (state / 'gitea.pg_dump').chmod(0o600)

            def restic(*args, cwd=None):
                result = subprocess.run([RESTIC, '--repo', str(base / 'repository'),
                    '--no-cache', *args], cwd=cwd, env=os.environ | {
                    'RESTIC_PASSWORD':password}, capture_output=True, text=True, timeout=90)
                self.assertEqual(result.returncode, 0, result.stderr)
                return result.stdout

            password = secrets.token_urlsafe(32)
            restic('init')
            restic('backup', '--files-from', str(ROOT / 'imageroot/etc/state-include.conf'), cwd=origin)
            fresh = base / 'fresh'
            fresh.mkdir()
            restic('restore', 'latest', '--target', str(fresh))
            restored = fresh / 'state'
            self.assertFalse((restored / 'unselected-secret.env').exists())
            self.assertTrue((fresh / 'volumes/gitea-app/gitea/conf/app.ini').is_file())
            for name in envs.keys() | {'gitea-central-state.json','gitea-automation.json','gitea.pg_dump'}:
                self.assertTrue((restored / name).is_file(), f'Backup selection omitted {name}')
                self.assertEqual((restored / name).stat().st_mode & 0o777, 0o600)
            cwd = Path.cwd()
            os.chdir(restored)
            stack.callback(os.chdir, cwd)
            restored_db = sqlite3.connect('gitea.pg_dump')
            restored_db.row_factory = sqlite3.Row
            stack.callback(restored_db.close)

            def rows(table, fields):
                result = [dict(row) for row in restored_db.execute(f'SELECT {fields} FROM {table}')]
                for row in result:
                    for field in ('is_admin','is_active','prohibit_login'):
                        if field in row:
                            row[field] = bool(row[field])
                return result

            def envfile(path):
                return dict(line.split('=',1) for line in Path(path).read_text().splitlines() if line)

            def cli(args, **kwargs):
                if args == ['--version']:
                    return 'gitea version 28.3.0 built with fixture transport'
                if args[:3] == ['admin','auth','list']:
                    return '4 | ns8-sso | OAuth2 | true\n'
                self.fail('Restore must not mint a replacement PAT or mutate source identity')

            stack.enter_context(mock.patch.dict(sys.modules, {'agent':types.SimpleNamespace(read_envfile=envfile)}))
            stack.enter_context(mock.patch.object(central, 'rows', side_effect=rows))
            stack.enter_context(mock.patch.object(central, 'offline_command', side_effect=cli))
            stack.enter_context(mock.patch.object(central, 'read_ini', side_effect=lambda **kw:
                (fresh / 'volumes/gitea-app/gitea/conf/app.ini').read_text()))
            self.assertTrue(central.desired())
            try:
                restored_preflight = central.preflight(offline=True)
            except RuntimeError as exc:
                self.fail(f'Backup-selected fresh state cannot pass restore preflight: {exc}')
            self.assertEqual(restored_preflight, (7, '/data/gitea/sessions'))
            self.assertEqual(central.recovery_uid(), 7)
            self.assertEqual(central.automation_credentials(7, cli=cli)['token'], token)
            self.assertEqual(central.main(['--restored']), 0)
            self.assertFalse(central.read_state()['cutover_done'])
            self.assertEqual(central.read_state()['binding'], policy['binding'])
            self.assertEqual(central.read_state()['source'], pin)
            self.assertEqual(central.preflight(offline=True), (7, '/data/gitea/sessions'))

            for change in ({'token':secrets.token_hex(20)}, {'uid':8}, {'name':'unowned'}):
                with self.subTest(private_pat_change=tuple(change)):
                    central.private_json(Path('gitea-automation.json'), pat | change)
                    with self.assertRaises(RuntimeError):
                        central.automation_credentials(7, cli=cli)
            central.private_json(Path('gitea-automation.json'), pat)
            for sql in (
                'DELETE FROM access_token',
                "UPDATE access_token SET scope='all'",
                'UPDATE access_token SET uid=8',
            ):
                with self.subTest(database_pat_change=sql):
                    restored_db.execute('SAVEPOINT tamper')
                    restored_db.execute(sql)
                    with self.assertRaises(RuntimeError):
                        central.automation_credentials(7, cli=cli)
                    restored_db.execute('ROLLBACK TO tamper')
                    restored_db.execute('RELEASE tamper')
            for change in ({'recovery_uid':8}, {'binding':{'idp_module':'other','domain':'ad.test'}},
                           {'source':pin | {'id':99}}, {'source':pin | {'client_id':'other'}}):
                with self.subTest(binding_change=tuple(change)):
                    central.private_json(Path('gitea-central-state.json'), policy | change)
                    with self.assertRaises(RuntimeError):
                        central.preflight(offline=True)
            central.private_json(Path('gitea-central-state.json'), policy)
            self.assertEqual(central.automation_credentials(7, cli=cli)['token'], token)
            self.assertEqual(central.preflight(offline=True), (7, '/data/gitea/sessions'))
