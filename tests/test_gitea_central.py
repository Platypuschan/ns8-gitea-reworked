import importlib.util
import json
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'imageroot/bin'))
import gitea_central as central


class OfflinePodTransportTests(unittest.TestCase):
    def test_one_shot_joins_module_pod_without_network_override(self):
        import subprocess
        calls = []

        def run(command, **kwargs):
            calls.append(command)
            if command[:2] == ['podman', 'run']:
                # Native Podman rejects a non-pod container depending on a pod
                # member; --version fails before the Gitea binary even starts.
                if '--pod' not in command:
                    return subprocess.CompletedProcess(command, 125, '',
                        'container dependency is part of a pod, but container is not: invalid argument')
                return subprocess.CompletedProcess(command, 0, 'gitea version 28.3.0', '')
            return subprocess.CompletedProcess(command,
                1 if command[1:3] == ['container', 'exists'] else 0, '', '')

        with mock.patch.dict(central.os.environ, {'GITEA_IMAGE':'fixture-image'}), \
             mock.patch.object(central.subprocess, 'run', side_effect=run):
            self.assertEqual(central.offline_command(['--version']), 'gitea version 28.3.0')
        command = calls[0]
        self.assertEqual(command[command.index('--pod')+1], 'gitea')
        self.assertFalse(any(arg == '--network' or arg.startswith('--network=') for arg in command))
        self.assertEqual(command[command.index('--user')+1], 'git')
        self.assertIn('gitea-app:/data:Z', command)
        self.assertEqual(command.count('--env-file'), 2)
        self.assertIn('ns8.gitea.central-cli=true', command)
        name = command[command.index('--name')+1]
        self.assertRegex(name, r'^gitea-central-cli-[0-9a-f]{16}$')
        self.assertEqual(calls[1], ['podman','rm','-f','--ignore',name])
        self.assertEqual(calls[2], ['podman','container','exists',name])
        self.assertNotIn('-p', command)
        self.assertNotIn('--publish', command)


class PrimaryRevocationTests(unittest.TestCase):
    def test_sqlite_primary_and_linked_users_revoke_and_only_owned_locks_return(self):
        """Real production SQL; LDAP and administration API are fixture seams."""
        import contextlib
        import os
        import sqlite3
        import subprocess
        import tempfile
        import gitea_auth as auth

        with tempfile.TemporaryDirectory() as directory, contextlib.ExitStack() as stack:
            cwd = os.getcwd()
            os.chdir(directory)
            stack.callback(os.chdir, cwd)
            db = sqlite3.connect(':memory:')
            stack.callback(db.close)
            db.executescript('''
                CREATE TABLE login_source (id INTEGER, name TEXT);
                INSERT INTO login_source VALUES (4, 'ns8-sso'), (5, 'other');
                CREATE TABLE "user" (id INTEGER, name TEXT, login_type INTEGER,
                    login_source INTEGER, login_name TEXT, prohibit_login BOOLEAN);
                INSERT INTO "user" VALUES
                    (1, 'primary', 6, 4, 'immutable-sub', 0),
                    (2, 'linked', 0, 0, '', 0),
                    (3, 'admin-locked', 6, 4, 'locked-sub', 1),
                    (4, 'immutable-sub', 0, 0, '', 0),
                    (5, 'wrong-source', 6, 5, 'other-sub', 0),
                    (6, 'wrong-type', 2, 4, 'ldap-name', 0),
                    (7, 'empty-sub', 6, 4, '', 0),
                    (8, 'ns8-recovery-admin', 0, 0, '', 0),
                    (9, 'double-linked', 6, 4, 'double-sub', 0);
                CREATE TABLE external_login_user (user_id INTEGER,
                    login_source_id INTEGER, external_id TEXT);
                INSERT INTO external_login_user VALUES
                    (2, 4, 'linked-sub'), (5, 5, 'other-sub'),
                    (9, 4, 'double-sub'), (9, 4, 'another-sub');
            ''')
            members = set()
            edits = []

            def run(args, **kwargs):
                if args[0] == 'systemctl':
                    return subprocess.CompletedProcess(args, 0)
                self.assertEqual(args[:4], ['podman', 'exec', '-i', 'postgresql-app'])
                names = db.execute(kwargs['input']).fetchall()
                return subprocess.CompletedProcess(args, 0, '\n'.join(r[0] for r in names), '')

            class FixtureApi:
                def __init__(self, credentials):
                    pass

                def users(self):
                    return {name: {'login': name, 'login_name': subject,
                        'source_id': sid, 'prohibit_login': bool(blocked)}
                        for name, subject, sid, blocked in db.execute(
                            'SELECT name, login_name, login_source, prohibit_login FROM "user"')}

                def set_prohibit_login(self, user, value):
                    edits.append((user['login'], value, user['login_name'], user['source_id']))
                    db.execute('UPDATE "user" SET prohibit_login=? WHERE name=?',
                               (value, user['login']))

            for patcher in (
                mock.patch.object(auth, 'read_setup_mode', return_value='managed'),
                mock.patch.object(auth, 'read_sso_config', return_value=auth.SsoConfig(True, 'idp1', 'ad.test', '')),
                mock.patch.object(auth, 'read_recovery_credentials', return_value={'username':'ns8-recovery-admin','password':'fixture'}),
                mock.patch.object(auth, 'idp_access_group', return_value='services_gitea'),
                mock.patch.object(auth, 'ldap_group_members', side_effect=lambda *a: members),
                mock.patch.object(auth, 'GiteaApi', FixtureApi),
                mock.patch.object(auth.subprocess, 'run', side_effect=run),
            ):
                stack.enter_context(patcher)
            report = auth.revoke_sso_access()
            self.assertEqual(report['blocked'], ['double-linked', 'linked', 'primary'])
            self.assertEqual(auth.linked_sso_users(), ['admin-locked', 'double-linked', 'linked', 'primary'])
            self.assertEqual(auth.read_revoke_locks(), {'double-linked', 'linked', 'primary'})
            self.assertEqual(dict(db.execute('SELECT name, prohibit_login FROM "user"')), {
                'primary':1, 'linked':1, 'admin-locked':1, 'immutable-sub':0,
                'wrong-source':0, 'wrong-type':0, 'empty-sub':0, 'ns8-recovery-admin':0,
                'double-linked':1})
            self.assertIn(('primary', True, 'immutable-sub', 4), edits)
            self.assertEqual(auth.revoke_sso_access()['blocked'], [])
            members.update(name.casefold() for (name,) in db.execute('SELECT name FROM "user"'))
            report = auth.revoke_sso_access()
            self.assertEqual(report['unblocked'], ['double-linked', 'linked', 'primary'])
            self.assertEqual(auth.read_revoke_locks(), set())
            self.assertEqual(db.execute('SELECT prohibit_login FROM "user" WHERE name="admin-locked"').fetchone()[0], 1)
            self.assertEqual(len(edits), 6)


class AutomationTests(unittest.TestCase):
    def test_existing_pat_must_match_native_hash_uid_name_and_minimal_scope(self):
        import hashlib
        token = 'a'*40
        state = {'uid':7, 'name':'owned', 'token':token, 'scope':'write:admin'}
        record = {'uid':7,'name':'owned','scope':'write:admin','token_salt':'salt',
                  'token_hash':hashlib.pbkdf2_hmac('sha256',token.encode(),b'salt',10000,50).hex()}
        with mock.patch.object(central, 'rows', return_value=[record]):
            central.verify_automation(state)
        for change in [{'uid':8},{'name':'other'},{'scope':'all'},{'token_hash':'bad'}]:
            with mock.patch.object(central, 'rows', return_value=[record | change]), self.assertRaises(RuntimeError):
                central.verify_automation(state)

    def test_legacy_api_keeps_password_basic_without_pat_provisioning(self):
        import gitea_auth, base64
        with mock.patch.dict('os.environ', {'TCP_PORT':'3000'}), mock.patch.object(central, 'desired', return_value=False), mock.patch.object(central, 'automation_credentials') as pat:
            api = gitea_auth.GiteaApi({'username':'local','password':'legacy'})
        self.assertEqual(api.headers['Authorization'], 'Basic '+base64.b64encode(b'local:legacy').decode())
        pat.assert_not_called()

    def test_cli_pat_is_private_minimal_and_bound_to_recovery_uid(self):
        import tempfile, os
        with tempfile.TemporaryDirectory() as directory, mock.patch.object(central, 'verify_automation') as verify:
            path = Path(directory) / 'automation.json'
            calls = []
            def cli(args, **kwargs):
                calls.append((args, kwargs))
                return 'a'*40+'\n'
            creds = central.automation_credentials(7, cli=cli, path=path)
            self.assertEqual(creds, {'username':'ns8-recovery-admin','token':'a'*40})
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            args, kw = calls[0]
            self.assertEqual(args[args.index('--scopes')+1], 'write:admin')
            self.assertTrue(kw['sensitive_stdout'])
            self.assertEqual(central.automation_credentials(7, cli=cli, path=path), creds)
            self.assertEqual(len(calls), 1)
            with self.assertRaises(RuntimeError): central.automation_credentials(8, cli=cli, path=path)

    def test_api_uses_token_not_password_even_with_enrolled_local_2fa(self):
        import gitea_auth
        with mock.patch.object(central, 'desired', return_value=True), mock.patch.dict('os.environ', {'TCP_PORT':'3000'}), mock.patch.object(central, 'automation_credentials', return_value={'username':'ns8-recovery-admin','token':'private-pat'}), mock.patch.object(central, 'recovery_uid', return_value=7):
            api = gitea_auth.GiteaApi({'username':'ns8-recovery-admin','password':'must-not-send'})
        self.assertEqual(api.headers['Authorization'], 'token private-pat')


class LifecycleTests(unittest.TestCase):
    def test_denial_readback_failure_cannot_start_or_claim_ready(self):
        with mock.patch.object(central,'desired',return_value=True), mock.patch.object(central,'preflight',return_value=(7,'/data/gitea/sessions')), mock.patch.object(central,'automation_credentials'), mock.patch.object(central,'persist_denial'), mock.patch.object(central,'installed_guard',return_value=False), mock.patch.object(central,'invalidate_browser_state') as clear, mock.patch.object(central,'install_source') as source, mock.patch.object(central,'read_state',return_value={}), mock.patch.object(central,'save_state'):
            with self.assertRaises(RuntimeError): central.prestart()
            clear.assert_not_called(); source.assert_not_called()

    def test_interrupted_private_state_write_does_not_prevent_recovery(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'state.json'
            path.with_suffix('.json.tmp').write_text('interrupted')
            central.private_json(path, {'cutover_done':False})
            self.assertEqual(json.loads(path.read_text()), {'cutover_done':False})
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_prestart_orders_preflight_pat_denial_cutover_then_guard(self):
        events=[]
        with mock.patch.object(central, 'desired', return_value=True), mock.patch.object(central, 'preflight', side_effect=lambda **kw: events.append('preflight') or (7, '/data/gitea/sessions')), mock.patch.object(central, 'automation_credentials', side_effect=lambda *a, **k: events.append('pat')), mock.patch.object(central, 'persist_denial', side_effect=lambda: events.append('deny')), mock.patch.object(central,'installed_guard',return_value=True), mock.patch.object(central, 'invalidate_browser_state', side_effect=lambda *a: events.append('sessions')), mock.patch.object(central, 'install_source', side_effect=lambda **kw: events.append('guard')), mock.patch.object(central, 'read_state', return_value={}), mock.patch.object(central, 'save_state'):
            central.prestart()
        self.assertEqual(events, ['preflight','pat','deny','sessions','guard'])

    def test_unsupported_preflight_has_no_mutation(self):
        with mock.patch.object(central, 'desired', return_value=True), mock.patch.object(central, 'preflight', side_effect=RuntimeError('unsupported provider')), mock.patch.object(central, 'persist_denial') as mutate, mock.patch.object(central, 'automation_credentials') as pat:
            with self.assertRaises(RuntimeError): central.prestart()
            mutate.assert_not_called(); pat.assert_not_called()

    def test_repeat_boot_preserves_existing_central_sessions(self):
        with mock.patch.object(central, 'desired', return_value=True), mock.patch.object(central, 'preflight', return_value=(7,'/data/gitea/sessions')), mock.patch.object(central, 'automation_credentials'), mock.patch.object(central, 'persist_denial'), mock.patch.object(central,'installed_guard',return_value=True), mock.patch.object(central, 'invalidate_browser_state') as clear, mock.patch.object(central, 'install_source'), mock.patch.object(central, 'read_state', return_value={'cutover_done':True}), mock.patch.object(central, 'save_state'):
            central.prestart()
            clear.assert_not_called()


class SourceGuardTests(unittest.TestCase):
    def test_trusted_source_pins_provider_id_issuer_and_client_without_adoption(self):
        registration={'client_id':'owned','issuer':'https://idp.invalid/realms/test'}
        source={'id':4,'name':'ns8-sso','type':6,'is_active':True,
                'cfg':json.dumps({'Provider':'openidConnect','ClientID':'owned',
                    'OpenIDConnectAutoDiscoveryURL':'https://idp.invalid/realms/test/.well-known/openid-configuration'})}
        with mock.patch.object(central, 'source_rows', return_value=[source]):
            pin=central.trusted_source(registration=registration)
            self.assertEqual(pin['id'],4)
            central.trusted_source(pinned=pin)
            with self.assertRaises(RuntimeError): central.trusted_source(pinned=pin | {'id':9})
            with self.assertRaises(RuntimeError): central.trusted_source(registration=registration | {'client_id':'collision'})
        with mock.patch.object(central, 'source_rows', return_value=[source | {'cfg':'{"Provider":"github"}'}]):
            with self.assertRaises(RuntimeError): central.trusted_source(pinned=pin)

    def test_exact_source_gets_epoch_claim_and_explicit_skip_only_after_guard(self):
        import gitea_auth
        good={'mode':'password_totp','operational':True,'epoch':'e1','claim_name':'ns8_mfa','claim_value':'password_totp:e1','issues':[]}
        source={'id':4,'name':'ns8-sso','type':6,'is_active':True,'two_factor_policy':'','cfg':json.dumps({'Provider':'openidConnect','ClientID':'client','OpenIDConnectAutoDiscoveryURL':'https://idp.invalid/realms/test/.well-known/openid-configuration'})}
        for meta, installed, expected in [(good,True,True),(None,True,False),(good,False,False)]:
            stored=[source.copy()]
            calls=[]
            def cli(args, **kw):
                calls.append(args)
                stored[0]['cfg']=json.dumps({field:args[args.index(flag)+1] for field,flag in [('RequiredClaimName','--required-claim-name'),('RequiredClaimValue','--required-claim-value'),('ClientID','--key'),('ClientSecret','--secret'),('OpenIDConnectAutoDiscoveryURL','--auto-discover-url')]})
                stored[0]['two_factor_policy']='skip' if '--skip-local-2fa=true' in args else ''
                return ''
            with mock.patch.object(central, 'source_rows', side_effect=lambda: stored), mock.patch.object(central, 'source_registration', return_value={'client_id':'client','client_secret':'secret','issuer':'https://idp.invalid/realms/test'}), mock.patch.object(central, 'mfa_metadata', return_value=meta), mock.patch.object(central, 'installed_guard', return_value=installed), mock.patch.object(central, 'offline_command', side_effect=cli), mock.patch.object(central, 'save_state') as state, mock.patch.object(central, 'read_state', return_value={}):
                central.reconcile_source(offline=True)
            self.assertIn('--skip-local-2fa='+str(expected).lower(), calls[0])
            self.assertEqual(stored[0]['two_factor_policy']=='skip', expected)
            self.assertEqual(json.loads(stored[0]['cfg'])['RequiredClaimName'], 'ns8_mfa' if expected else 'ns8-central-blocked')
            self.assertEqual(state.call_args.kwargs['status']['state'], 'ready' if expected else 'blocked')

    def test_outage_installs_block_instead_of_password_fallback(self):
        with mock.patch.object(central, 'source_rows', return_value=[{'id':4,'name':'ns8-sso','type':6,'is_active':True,'cfg':'{}','two_factor_policy':''}]), mock.patch.object(central, 'source_registration', return_value={'client_id':'client','client_secret':'secret','issuer':'https://idp.invalid/realms/test'}), mock.patch.object(central, 'mfa_metadata', side_effect=RuntimeError('outage')), mock.patch.object(central, 'installed_guard', return_value=True), mock.patch.object(central, 'offline_command') as cli, mock.patch.object(central, 'verify_source'), mock.patch.object(central, 'save_state'), mock.patch.object(central, 'read_state', return_value={}):
            central.reconcile_source(offline=True)
        self.assertIn('--skip-local-2fa=false',cli.call_args.args[0])
        self.assertIn('ns8-central-blocked',cli.call_args.args[0])


class EpochDriftTests(unittest.TestCase):
    """The IdP rotates its MFA epoch (restore, policy change); Gitea must follow without a manual configure."""

    GOOD = {'mode':'password_totp','operational':True,'epoch':'e2','claim_name':'ns8_mfa','claim_value':'password_totp:e2','issues':[]}

    def run_heal(self, meta, *, verify_error=None, desired=True, installed=True):
        verify = mock.Mock(side_effect=verify_error)
        with mock.patch.object(central, 'desired', return_value=desired), mock.patch.object(central, 'preflight'), \
                mock.patch.object(central, 'mfa_metadata', **({'side_effect':meta} if isinstance(meta, Exception) else {'return_value':meta})), \
                mock.patch.object(central, 'installed_guard', return_value=installed), \
                mock.patch.object(central, 'verify_source', verify), \
                mock.patch.object(central, 'reconcile_source') as reconcile:
            result = central.heal_epoch_drift()
        return result, reconcile, verify

    def test_stale_epoch_in_source_is_reconciled(self):
        result, reconcile, verify = self.run_heal(self.GOOD, verify_error=RuntimeError('SSO required-claim/2FA guard readback failed.'))
        self.assertTrue(result)
        reconcile.assert_called_once_with()
        verify.assert_called_once_with('ns8_mfa', 'password_totp:e2', True)

    def test_matching_source_is_left_alone_so_gitea_is_not_restarted_every_run(self):
        result, reconcile, _ = self.run_heal(self.GOOD)
        self.assertFalse(result)
        reconcile.assert_not_called()

    def test_idp_outage_or_weak_metadata_never_triggers_a_restart_loop(self):
        for meta in (RuntimeError('outage'), None, self.GOOD | {'operational':False}):
            result, reconcile, _ = self.run_heal(meta, verify_error=RuntimeError('drift'))
            self.assertFalse(result)
            reconcile.assert_not_called()

    def test_legacy_mode_and_missing_native_guard_do_nothing(self):
        for kw in ({'desired':False}, {'installed':False}):
            result, reconcile, _ = self.run_heal(self.GOOD, verify_error=RuntimeError('drift'), **kw)
            self.assertFalse(result)
            reconcile.assert_not_called()


class ConfigurationTests(unittest.TestCase):
    def test_configure_persists_opt_in_denial_and_preserves_omitted_mode(self):
        import runpy
        from test_port_allocation import FakeAgent, isolated_state, CONFIGURE_SCRIPT
        agent = FakeAgent()
        agent.files={'gitea-setup.env':{'GITEA_SETUP_MODE':'managed'},'gitea-sso.env':{'GITEA_SSO_ENABLED':'true','GITEA_SSO_IDP_MODULE':'idp-reworked1','GITEA_SSO_DOMAIN':'ad.test'}}
        request={'host':'git.test','http2https':True,'lets_encrypt':False,'central_auth':'idp_mfa'}
        with isolated_state(agent, {'SSH_TCP_PORT':'25000'}, json.dumps(request)), mock.patch.object(central, 'prepare_configuration') as prep:
            runpy.run_path(str(CONFIGURE_SCRIPT), run_name='__main__')
            self.assertEqual(agent.files['gitea-setup.env']['GITEA_CENTRAL_AUTH'],'idp_mfa')
            self.assertEqual(agent.files['gitea.env'] | central.denial_environment(), agent.files['gitea.env'])
            prep.assert_called_once()
        request.pop('central_auth')
        with isolated_state(agent, {'SSH_TCP_PORT':'25000'}, json.dumps(request)), mock.patch.object(central, 'prepare_configuration'):
            runpy.run_path(str(CONFIGURE_SCRIPT), run_name='__main__')
            self.assertEqual(agent.files['gitea-setup.env']['GITEA_CENTRAL_AUTH'],'idp_mfa')
            self.assertEqual(agent.files['gitea.env']['GITEA__oauth2_client__ACCOUNT_LINKING'],'disabled')

    def test_prestart_hook_is_mandatory_and_restore_marks_cutover(self):
        service=(ROOT/'imageroot/systemd/user/gitea-app.service').read_text()
        self.assertIn('ExecStartPre=runagent gitea-central-auth --prestart', service)
        self.assertIn('gitea-central-auth --restored', (ROOT/'imageroot/actions/restore-module/80start_services').read_text())

    def test_get_configuration_reports_legacy_or_fresh_blocked_status(self):
        import io, runpy, contextlib
        from test_port_allocation import FakeAgent, isolated_state
        agent=FakeAgent(); agent.files={'gitea-setup.env':{'GITEA_SETUP_MODE':'managed'}}
        with isolated_state(agent, {}, ''), contextlib.redirect_stdout(io.StringIO()) as output:
            runpy.run_path(str(ROOT/'imageroot/actions/get-configuration/20read'),run_name='__main__')
        config=json.loads(output.getvalue())
        self.assertEqual(config['central_auth'],'legacy')
        self.assertEqual(config['central_auth_status'],{'state':'legacy','issues':[]})


class IntegrationTests(unittest.TestCase):
    def test_central_recovery_is_pinned_and_never_recreated_or_adopted(self):
        import gitea_auth
        with mock.patch.object(central,'desired',return_value=True), mock.patch.object(central,'recovery_uid',side_effect=RuntimeError('identity drift')), mock.patch.object(gitea_auth,'recovery_admin_user',return_value={'username':'ns8-recovery-admin'}), mock.patch.object(gitea_auth,'run_gitea') as cli:
            with self.assertRaises(RuntimeError): gitea_auth.ensure_recovery_admin()
        cli.assert_not_called()

    def test_enforced_reconcile_never_runs_legacy_source_logic(self):
        import gitea_auth
        with mock.patch.object(central, 'desired', return_value=True), mock.patch.object(central, 'preflight'), mock.patch.object(central, 'reconcile_source') as guarded, mock.patch.object(gitea_auth, 'register_sso_client') as legacy:
            gitea_auth.reconcile_sso()
        guarded.assert_called_once_with()
        legacy.assert_not_called()

    def test_enforced_ambiguous_password_reset_never_sends_basic(self):
        import gitea_auth
        with mock.patch.object(central, 'desired', return_value=True), mock.patch.dict('os.environ',{'TCP_PORT':'3000'}), mock.patch('urllib.request.urlopen') as http:
            self.assertFalse(gitea_auth.recovery_password_is_active('secret'))
        http.assert_not_called()

    def test_schemas_expose_mode_and_status(self):
        inp=json.loads((ROOT/'imageroot/actions/configure-module/validate-input.json').read_text())
        out=json.loads((ROOT/'imageroot/actions/get-configuration/validate-output.json').read_text())
        self.assertEqual(inp['properties']['central_auth']['enum'], ['legacy','idp_mfa'])
        self.assertEqual(out['properties']['central_auth_status']['properties']['state']['enum'], ['legacy','blocked','ready'])


class PolicyTests(unittest.TestCase):
    def test_trusted_subject_collision_between_primary_and_linked_accounts_blocks(self):
        recovery={'id':7,'name':'ns8-recovery-admin','email':'ns8-recovery-admin@localhost.invalid',
                  'login_type':0,'login_source':0,'type':0,'is_admin':True,'is_active':True}
        primary={'id':8,'name':'alice','login_type':6,'login_source':4,'login_name':'same-subject','type':0}
        linked={'id':9,'name':'bob','login_type':0,'login_source':0,'type':0}
        source={'id':'4','name':'ns8-sso','type':'OAuth2','enabled':'true'}
        with self.assertRaisesRegex(RuntimeError,'collision'):
            central.preflight_inventory([recovery,primary,linked],
                [{'user_id':9,'login_source_id':4,'external_id':'same-subject'}],[source],None)

    def test_exact_native_version_boundary_rejects_similar_or_newer_versions(self):
        central.verify_version('gitea version 28.3.0 built with go')
        for version in ('28.3.01','28.3.1','28.3.0-rc1','29.0.0'):
            with self.assertRaises(RuntimeError): central.verify_version('gitea version '+version+' built with go')

    def test_native_oauth_primary_subject_is_already_trusted_without_external_row(self):
        recovery={'id':7,'name':'ns8-recovery-admin','email':'ns8-recovery-admin@localhost.invalid',
                  'login_type':0,'login_source':0,'type':0,'is_admin':True,'is_active':True}
        human={'id':8,'name':'alice','login_type':6,'login_source':4,'login_name':'subject',
               'type':0,'is_admin':False,'is_active':True}
        source={'id':'4','name':'ns8-sso','type':'OAuth2','enabled':'true'}
        self.assertEqual(central.preflight_inventory([recovery,human],[],[source],None),7)
        with self.assertRaises(RuntimeError):
            central.preflight_inventory([recovery,human | {'login_name':''}],[],[source],None)

    def test_reserved_recovery_email_and_active_ad_cannot_be_adopted(self):
        recovery={'id':7,'name':'ns8-recovery-admin','email':'ns8-recovery-admin@localhost.invalid',
                  'login_type':0,'login_source':0,'type':0,'is_admin':True,'is_active':True}
        source={'id':'4','name':'ns8-sso','type':'OAuth2','enabled':'true'}
        with self.assertRaises(RuntimeError):
            central.preflight_inventory([recovery | {'email':'other@example.test'}],[],[source],None)
        with self.assertRaises(RuntimeError):
            central.preflight_inventory([recovery],[],[source,{'id':'3','name':'NS8 Active Directory','type':'LDAP','enabled':'true'}],None)

    def test_inventory_pins_local_recovery_and_requires_existing_explicit_links(self):
        recovery = {'id':7,'name':'ns8-recovery-admin','email':'ns8-recovery-admin@localhost.invalid','login_type':0,'login_source':0,'is_admin':True,'is_active':True,'type':0}
        human = {'id':8,'name':'alice','login_type':2,'login_source':3,'is_admin':False,'is_active':True,'type':0}
        source = {'id':'4','name':'ns8-sso','type':'OAuth2','enabled':'true'}
        links = [{'user_id':8,'login_source_id':4,'external_id':'immutable-subject'}]
        self.assertEqual(central.preflight_inventory([recovery,human], links, [source], None), 7)
        for users, linked, pinned in [([recovery,human],[],None),([recovery|{'login_source':4},human],links,None),([recovery,human],links,9),([recovery,human],links+[{'user_id':7,'login_source_id':4,'external_id':'bad'}],None)]:
            with self.assertRaises(RuntimeError): central.preflight_inventory(users, linked, [source], pinned)
        with self.assertRaisesRegex(RuntimeError,'unmanaged'):
            central.preflight_inventory([recovery,human],links,[source,{'id':'6','name':'other','type':'OAuth2','enabled':'true'}],None)

    def test_implicit_custom_app_data_session_namespace_is_not_assumed_safe(self):
        with self.assertRaises(RuntimeError):
            central.session_path('APP_NAME=Native root keys\n[server]\nAPP_DATA_PATH=/other-instance\n[session]\nPROVIDER=file\n')
        self.assertEqual(central.session_path('APP_NAME=Native root keys\n[server]\nAPP_DATA_PATH=/data/gitea\n'),'/data/gitea/sessions')

    def test_session_provider_and_global_local_2fa_preflight(self):
        self.assertEqual(central.session_path('[session]\nPROVIDER = file\nPROVIDER_CONFIG = /data/gitea/sessions\n'), '/data/gitea/sessions')
        for ini in ['[session]\nPROVIDER=redis\n', '[session]\nPROVIDER=file\nPROVIDER_CONFIG=/shared\n', '[security]\nTWO_FACTOR_AUTH=enforced\n']:
            with self.assertRaises(RuntimeError): central.session_path(ini)

    def test_native_denial_and_strong_callback_are_independent_of_readiness(self):
        flags = central.denial_environment()
        for name in ['ENABLE_PASSWORD_SIGNIN_FORM', 'ENABLE_BASIC_AUTHENTICATION', 'ENABLE_PASSKEY_AUTHENTICATION', 'ENABLE_REVERSE_PROXY_AUTHENTICATION', 'ENABLE_REVERSE_PROXY_AUTHENTICATION_API']:
            self.assertEqual(flags['GITEA__service__'+name], 'false')
        self.assertEqual(flags['GITEA__openid__ENABLE_OPENID_SIGNIN'], 'false')
        self.assertEqual(flags['GITEA__openid__ENABLE_OPENID_SIGNUP'], 'false')
        self.assertEqual(flags['GITEA__oauth2_client__ACCOUNT_LINKING'], 'disabled')
        good = {'mode':'password_totp','operational':True,'epoch':'epoch-1','claim_name':'ns8_mfa','claim_value':'password_totp:epoch-1','issues':[]}
        self.assertEqual(central.callback_guard(good, installed=True), ('ns8_mfa', 'password_totp:epoch-1', True, []))
        for meta in [None, {}, good | {'mode':'off'}, good | {'operational':False}, good | {'epoch':''}, good | {'claim_value':'mfa'}, good | {'issues':['broken']}]:
            name, value, skip, issues = central.callback_guard(meta, installed=True)
            self.assertEqual(name, 'ns8-central-blocked')
            self.assertFalse(skip)
            self.assertTrue(issues)
        self.assertFalse(central.callback_guard(good, installed=False)[2])

    def test_explicit_opt_in_and_prerequisites(self):
        self.assertEqual(central.validate_mode({}, 'managed', True, False), 'legacy')
        self.assertEqual(central.validate_mode({'GITEA_CENTRAL_AUTH':'idp_mfa'}, 'managed', True, False), 'idp_mfa')
        for mode, sso, ad in [('manual',True,False),('managed',False,False),('managed',True,True)]:
            with self.assertRaises(RuntimeError):
                central.validate_mode({'GITEA_CENTRAL_AUTH':'idp_mfa'}, mode, sso, ad)
        with self.assertRaises(RuntimeError):
            central.validate_mode({'GITEA_CENTRAL_AUTH':'invalid'}, 'managed', True, False)
