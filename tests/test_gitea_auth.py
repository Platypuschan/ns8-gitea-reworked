import contextlib
import json
import importlib.util
import os
import stat
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
MODULE_PATH = ROOT / "imageroot/bin/gitea_auth.py"
SPEC = importlib.util.spec_from_file_location("gitea_auth_under_test", MODULE_PATH)
gitea_auth = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = gitea_auth
SPEC.loader.exec_module(gitea_auth)


class FilterTests(unittest.TestCase):
    def test_direct_group_filters_enforce_access_and_admin_groups(self):
        hidden = "(!(|(sAMAccountName=Guest)(sAMAccountName=krbtgt)))"
        user_filter = gitea_auth.build_user_filter(
            "CN=gitea-user,CN=Users,DC=ad,DC=example,DC=test",
            nested=False,
            hidden_users_clause=hidden,
        )
        admin_filter = gitea_auth.build_admin_filter(
            "CN=gitea-admin,CN=Users,DC=ad,DC=example,DC=test",
            nested=False,
        )

        self.assertIn("(sAMAccountName=%[1]s)", user_filter)
        self.assertIn(
            "(memberOf=CN=gitea-user,CN=Users,DC=ad,DC=example,DC=test)",
            user_filter,
        )
        self.assertIn("userAccountControl:1.2.840.113556.1.4.803:=2", user_filter)
        self.assertIn(hidden, user_filter)
        self.assertEqual(
            admin_filter,
            "(memberOf=CN=gitea-admin,CN=Users,DC=ad,DC=example,DC=test)",
        )

    def test_nested_filter_uses_ad_matching_rule_and_escapes_literals(self):
        result = gitea_auth.membership_filter(
            "CN=100% (Gitea)*,DC=example,DC=test", nested=True
        )
        self.assertEqual(
            result,
            "(memberOf:1.2.840.113556.1.4.1941:="
            r"CN=100%% \28Gitea\29\2a,DC=example,DC=test)",
        )

    def test_managed_source_uses_local_proxy_and_safe_sync_policy(self):
        arguments = gitea_auth.ldap_source_arguments(
            {
                "port": 20001,
                "user_base": "CN=Users,DC=example,DC=test",
                "user_filter": "(sAMAccountName=%[1]s)",
                "admin_filter": "(memberOf=CN=admins,DC=example,DC=test)",
                "bind_dn": "CN=service,DC=example,DC=test",
                "bind_password": "secret",
            }
        )
        self.assertEqual(arguments[arguments.index("--host") + 1], "10.0.2.2")
        self.assertIn("--synchronize-users", arguments)
        self.assertIn("--allow-deactivate-all=false", arguments)
        self.assertNotIn("--allow-deactivate-all", arguments)


class ParsingTests(unittest.TestCase):
    def test_legacy_configuration_does_not_claim_a_source(self):
        config = gitea_auth.config_from_environment({})
        self.assertFalse(config.enabled)
        self.assertFalse(config.managed)

    def test_auth_source_table(self):
        output = (
            "ID | Name                 | Type               | Enabled\n"
            "1  | NS8 Active Directory | LDAP (via BindDN) | true\n"
            "2  | OAuth | Internal      | OAuth2             | true\n"
        )
        sources = gitea_auth.parse_auth_sources(output)
        self.assertEqual(sources[0]["id"], "1")
        self.assertEqual(sources[0]["name"], "NS8 Active Directory")
        self.assertEqual(sources[0]["type"], "LDAP (via BindDN)")
        self.assertEqual(sources[0]["enabled"], "true")
        self.assertEqual(sources[1]["name"], "OAuth|Internal")

    def test_user_table(self):
        output = (
            "ID Username Email IsActive IsAdmin 2FA\n"
            "1 ns8-recovery-admin ns8@localhost.invalid true true false\n"
        )
        users = gitea_auth.parse_users(output)
        self.assertEqual(users[0]["username"], "ns8-recovery-admin")
        self.assertEqual(users[0]["admin"], "true")

    def test_unmanaged_ldap_source_is_not_silently_overwritten(self):
        sources = [
            {
                "id": "4",
                "name": "Existing LDAP",
                "type": "LDAP (via BindDN)",
                "enabled": "true",
            }
        ]
        with self.assertRaisesRegex(
            gitea_auth.ReconcileError, "unmanaged LDAP authentication source"
        ):
            gitea_auth.managed_source(sources, allow_other_ldap=False)

    def test_disable_does_not_touch_incompatible_name_collision(self):
        sources = [
            {
                "id": "5",
                "name": "NS8 Active Directory",
                "type": "OAuth2",
                "enabled": "true",
            }
        ]
        with mock.patch.object(gitea_auth, "run_gitea") as run:
            gitea_auth.disable_managed_source(sources)
        run.assert_not_called()


class RecoveryAccountTests(unittest.TestCase):
    def test_existing_active_admin_is_preserved(self):
        output = (
            "ID Username Email IsActive IsAdmin 2FA\n"
            "1 ns8-recovery-admin ns8@localhost.invalid true true false\n"
        )
        with mock.patch.object(gitea_auth, "run_gitea", return_value=output) as run:
            gitea_auth.ensure_recovery_admin()
        run.assert_called_once_with(["admin", "user", "list"])

    def test_existing_non_admin_is_not_taken_over(self):
        output = (
            "ID Username Email IsActive IsAdmin 2FA\n"
            "1 ns8-recovery-admin ns8@localhost.invalid true false false\n"
        )
        with mock.patch.object(gitea_auth, "run_gitea", return_value=output):
            with self.assertRaisesRegex(gitea_auth.ReconcileError, "not an active"):
                gitea_auth.ensure_recovery_admin()

    def test_new_account_uses_generated_password_and_commits_credentials(self):
        staged = mock.Mock()
        password = "generated-recovery-password-with-enough-entropy"
        with (
            mock.patch.object(gitea_auth, "recovery_admin_user", return_value=None),
            mock.patch.object(gitea_auth, "read_recovery_credentials", return_value=None),
            mock.patch.object(
                gitea_auth, "generate_recovery_password", return_value=password
            ),
            mock.patch.object(
                gitea_auth, "stage_recovery_credentials", return_value=staged
            ) as stage,
            mock.patch.object(gitea_auth, "commit_recovery_credentials") as commit,
            mock.patch.object(gitea_auth, "run_gitea") as run,
        ):
            gitea_auth.ensure_recovery_admin()

        stage.assert_called_once_with(password)
        commit.assert_called_once_with(staged)
        staged.unlink.assert_called_once_with(missing_ok=True)
        run.assert_called_once_with(
            [
                "admin",
                "user",
                "create",
                "--username",
                "ns8-recovery-admin",
                "--email",
                "ns8-recovery-admin@localhost.invalid",
                "--password",
                password,
                "--admin",
                "--must-change-password=false",
            ],
            secrets=(password,),
            redact_stdout=True,
        )

    def test_existing_stored_password_is_used_when_account_must_be_recreated(self):
        password = "stored-recovery-password-with-enough-entropy"
        with (
            mock.patch.object(gitea_auth, "recovery_admin_user", return_value=None),
            mock.patch.object(
                gitea_auth,
                "read_recovery_credentials",
                return_value={
                    "username": gitea_auth.RECOVERY_USERNAME,
                    "password": password,
                },
            ),
            mock.patch.object(gitea_auth, "stage_recovery_credentials") as stage,
            mock.patch.object(gitea_auth, "run_gitea") as run,
        ):
            gitea_auth.ensure_recovery_admin()

        stage.assert_not_called()
        self.assertEqual(run.call_args.kwargs["secrets"], (password,))
        self.assertIn(password, run.call_args.args[0])

    def test_reset_rotates_password_and_commits_only_after_gitea_accepts_it(self):
        staged = mock.Mock()
        password = "new-recovery-password-with-enough-entropy"
        with (
            mock.patch.object(gitea_auth, "read_setup_mode", return_value="managed"),
            mock.patch.object(gitea_auth, "wait_for_gitea") as wait,
            mock.patch.object(gitea_auth, "ensure_recovery_admin") as ensure,
            mock.patch.object(
                gitea_auth, "generate_recovery_password", return_value=password
            ),
            mock.patch.object(
                gitea_auth, "stage_recovery_credentials", return_value=staged
            ),
            mock.patch.object(gitea_auth, "commit_recovery_credentials") as commit,
            mock.patch.object(gitea_auth, "run_gitea") as run,
        ):
            gitea_auth.reset_recovery_password()

        wait.assert_called_once_with()
        ensure.assert_called_once_with()
        run.assert_called_once_with(
            [
                "admin",
                "user",
                "change-password",
                "--username",
                "ns8-recovery-admin",
                "--password",
                password,
                "--must-change-password=false",
            ],
            secrets=(password,),
            redact_stdout=True,
        )
        commit.assert_called_once_with(staged)
        staged.unlink.assert_called_once_with(missing_ok=True)

    def test_reset_is_rejected_outside_managed_mode(self):
        with (
            mock.patch.object(gitea_auth, "read_setup_mode", return_value="manual"),
            mock.patch.object(gitea_auth, "wait_for_gitea") as wait,
            self.assertRaisesRegex(gitea_auth.ReconcileError, "managed setup mode"),
        ):
            gitea_auth.reset_recovery_password()
        wait.assert_not_called()

    def test_failed_reset_does_not_publish_the_new_password(self):
        staged = mock.Mock()
        with (
            mock.patch.object(gitea_auth, "read_setup_mode", return_value="managed"),
            mock.patch.object(gitea_auth, "wait_for_gitea"),
            mock.patch.object(gitea_auth, "ensure_recovery_admin"),
            mock.patch.object(
                gitea_auth,
                "generate_recovery_password",
                return_value="new-recovery-password-with-enough-entropy",
            ),
            mock.patch.object(
                gitea_auth, "stage_recovery_credentials", return_value=staged
            ),
            mock.patch.object(
                gitea_auth,
                "run_gitea",
                side_effect=gitea_auth.ReconcileError("command failed"),
            ),
            mock.patch.object(gitea_auth, "commit_recovery_credentials") as commit,
            self.assertRaisesRegex(gitea_auth.ReconcileError, "command failed"),
        ):
            gitea_auth.reset_recovery_password()

        commit.assert_not_called()
        staged.unlink.assert_called_once_with(missing_ok=True)

    def test_ambiguous_timeout_commits_password_if_gitea_accepts_it(self):
        staged = mock.Mock()
        password = "new-recovery-password-with-enough-entropy"
        with (
            mock.patch.object(gitea_auth, "read_setup_mode", return_value="managed"),
            mock.patch.object(gitea_auth, "wait_for_gitea"),
            mock.patch.object(gitea_auth, "ensure_recovery_admin"),
            mock.patch.object(gitea_auth, "generate_recovery_password", return_value=password),
            mock.patch.object(gitea_auth, "stage_recovery_credentials", return_value=staged),
            mock.patch.object(gitea_auth, "run_gitea", side_effect=gitea_auth.ReconcileError("timed out")),
            mock.patch.object(gitea_auth, "recovery_password_is_active", return_value=True) as verify,
            mock.patch.object(gitea_auth, "commit_recovery_credentials") as commit,
        ):
            gitea_auth.reset_recovery_password()
        verify.assert_called_once_with(password)
        commit.assert_called_once_with(staged)
        staged.unlink.assert_called_once_with(missing_ok=True)

    def test_credentials_file_is_atomic_and_owner_only(self):
        class FakeAgent(types.ModuleType):
            @staticmethod
            def write_envfile(path, values):
                Path(path).write_text(
                    "".join(f"{key}={value}\n" for key, value in values.items()),
                    encoding="utf-8",
                )

            @staticmethod
            def read_envfile(path):
                values = {}
                for line in Path(path).read_text(encoding="utf-8").splitlines():
                    key, value = line.split("=", 1)
                    values[key] = value
                return values

        previous_directory = os.getcwd()
        with tempfile.TemporaryDirectory() as directory:
            os.chdir(directory)
            try:
                with mock.patch.dict(sys.modules, {"agent": FakeAgent("agent")}):
                    password = "secure-recovery-password-with-enough-entropy"
                    staged = gitea_auth.stage_recovery_credentials(password)
                    self.assertEqual(stat.S_IMODE(staged.stat().st_mode), 0o600)
                    gitea_auth.commit_recovery_credentials(staged)
                    self.assertEqual(
                        stat.S_IMODE(Path("gitea-recovery.env").stat().st_mode),
                        0o600,
                    )
                    self.assertEqual(
                        gitea_auth.read_recovery_credentials(),
                        {
                            "username": "ns8-recovery-admin",
                            "password": password,
                        },
                    )
            finally:
                os.chdir(previous_directory)

    def test_generated_password_is_high_entropy_and_url_safe(self):
        first = gitea_auth.generate_recovery_password()
        second = gitea_auth.generate_recovery_password()
        self.assertRegex(first, r"^[A-Za-z0-9_-]{48}$")
        self.assertTrue(any(character.islower() for character in first))
        self.assertTrue(any(character.isupper() for character in first))
        self.assertTrue(any(character.isdigit() for character in first))
        self.assertTrue(any(character in "-_" for character in first))
        self.assertNotEqual(first, second)


class SetupModeTests(unittest.TestCase):
    def test_manual_and_pending_modes_skip_all_managed_reconciliation(self):
        for mode in ("manual", "pending"):
            with (
                self.subTest(mode=mode),
                mock.patch.object(
                    gitea_auth, "read_setup_mode", return_value=mode
                ),
                mock.patch.object(gitea_auth, "read_auth_config") as read_auth,
                mock.patch.object(gitea_auth, "wait_for_gitea") as wait,
                mock.patch.object(gitea_auth, "ensure_recovery_admin") as recovery,
            ):
                gitea_auth.reconcile()
                read_auth.assert_not_called()
                wait.assert_not_called()
                recovery.assert_not_called()

    def test_missing_domain_disables_stale_source_without_failing_restore(self):
        config = gitea_auth.config_from_environment(
            {
                "GITEA_AUTH_ENABLED": "true",
                "GITEA_AUTH_SOURCE_MANAGED": "true",
                "GITEA_AUTH_DOMAIN": "ad.example.test",
            }
        )
        sources = [{"id": "1", "name": gitea_auth.MANAGED_SOURCE_NAME,
                    "type": "LDAP (via BindDN)", "enabled": "true"}]
        with (
            mock.patch.object(gitea_auth, "read_setup_mode", return_value="managed"),
            mock.patch.object(gitea_auth, "read_auth_config", return_value=config),
            mock.patch.object(gitea_auth, "wait_for_gitea"),
            mock.patch.object(gitea_auth, "ensure_recovery_admin") as recovery,
            mock.patch.object(gitea_auth, "list_auth_sources", return_value=sources),
            mock.patch.object(
                gitea_auth,
                "resolve_ad_settings",
                side_effect=gitea_auth.DomainUnavailableError("AD domain unavailable"),
            ),
            mock.patch.object(gitea_auth, "run_gitea") as run,
            mock.patch.object(gitea_auth, "reconcile_sso"),
            mock.patch.object(
                gitea_auth, "authentication_lock", return_value=contextlib.nullcontext()
            ),
        ):
            self.assertEqual(gitea_auth.main([]), 0)
        recovery.assert_called_once_with()
        run.assert_called_once_with(
            ["admin", "auth", "update-ldap", "--id", "1", "--not-active",
             "--disable-synchronize-users"]
        )


REGISTRATION = {
    "client_id": "gitea-reworked4",
    "client_secret": "s3cret-value",
    "issuer": "https://sso.example.test/realms/ad.example.test",
}


class SsoRegistrationTests(unittest.TestCase):
    def test_registration_requires_an_access_group(self):
        import types

        calls = []
        tasks = types.ModuleType("agent.tasks")

        def run(**kwargs):
            calls.append(kwargs)
            return {"exit_code": 0, "output": json.dumps(REGISTRATION)}

        tasks.run = run
        agent_module = types.ModuleType("agent")
        agent_module.tasks = tasks
        config = gitea_auth.SsoConfig(True, "idp-reworked1", "ad.example.test", "")
        with mock.patch.dict(sys.modules, {"agent": agent_module, "agent.tasks": tasks}):
            self.assertEqual(
                gitea_auth.register_sso_client(config, "git.example.test"), REGISTRATION
            )
        data = calls[0]["data"]
        self.assertIs(data["access_required"], True)
        self.assertEqual(data["groups_claim"], [])
        config = gitea_auth.SsoConfig(True, "idp-reworked1", "ad.example.test", "", "gitea-admin")
        with mock.patch.dict(sys.modules, {"agent": agent_module, "agent.tasks": tasks}):
            gitea_auth.register_sso_client(config, "git.example.test")
        self.assertEqual(calls[1]["data"]["groups_claim"], ["gitea-admin"])
        self.assertEqual(
            data["redirect_uris"],
            ["https://git.example.test/user/oauth2/ns8-sso/callback"],
        )
        self.assertEqual(calls[0]["agent_id"], "module/idp-reworked1")


class SsoReconcileTests(unittest.TestCase):
    def reconcile(self, *, enabled=True, applied="", sources=None, run_side_effect=None, config=None):
        config = config or gitea_auth.SsoConfig(
            enabled=enabled, idp_module="idp-reworked1", domain="ad.example.test", applied=applied
        )
        patches = [
            mock.patch.object(gitea_auth, "read_sso_config", return_value=config),
            mock.patch.object(gitea_auth, "list_auth_sources", side_effect=sources),
            mock.patch.object(gitea_auth, "application_host", return_value="git.example.test"),
            mock.patch.object(gitea_auth, "register_sso_client", return_value=dict(REGISTRATION)),
            mock.patch.object(gitea_auth, "run_gitea", side_effect=run_side_effect),
            mock.patch.object(gitea_auth, "restart_gitea"),
            mock.patch.object(gitea_auth, "write_sso_applied"),
        ]
        mocks = [patch.start() for patch in patches]
        self.addCleanup(mock.patch.stopall)
        gitea_auth.reconcile_sso()
        return dict(zip(["read", "list", "host", "register", "run", "restart", "write"], mocks))

    def reconcile_with(self, config, *, sources):
        mock.patch.stopall()
        return self.reconcile(config=config, sources=sources)

    @staticmethod
    def source(type_="OAuth2", enabled="true"):
        return {"id": "7", "name": gitea_auth.SSO_SOURCE_NAME, "type": type_, "enabled": enabled}

    def test_creates_the_source_without_restart(self):
        m = self.reconcile(sources=[[], [self.source()]])
        command = m["run"].call_args.args[0]
        self.assertEqual(command[:3], ["admin", "auth", "add-oauth"])
        self.assertIn("openidConnect", command)
        self.assertIn(
            "https://sso.example.test/realms/ad.example.test/.well-known/openid-configuration", command
        )
        self.assertEqual(m["run"].call_args.kwargs["secrets"], ("s3cret-value",))
        m["restart"].assert_not_called()
        self.assertEqual(len(m["write"].call_args.args[1]), 64)

    def test_unchanged_registration_changes_nothing(self):
        first = self.reconcile(sources=[[], [self.source()]])
        fingerprint = first["write"].call_args.args[1]
        mock.patch.stopall()
        second = self.reconcile(applied=fingerprint, sources=[[self.source()]])
        second["run"].assert_not_called()
        second["restart"].assert_not_called()

    def test_admin_group_sets_claim_flags_and_changes_the_fingerprint(self):
        config = gitea_auth.SsoConfig(True, "idp-reworked1", "ad.example.test", "", "gitea-admin")
        with mock.patch.object(gitea_auth, "read_sso_config", return_value=config):
            m = self.reconcile_with(config, sources=[[], [self.source()]])
        command = m["run"].call_args.args[0]
        i = command.index("--group-claim-name")
        self.assertEqual(command[i:i + 4], ["--group-claim-name", "groups", "--admin-group", "gitea-admin"])
        plain = self.reconcile(sources=[[], [self.source()]])
        self.assertNotEqual(m["write"].call_args.args[1], plain["write"].call_args.args[1])
        data = m["register"].call_args
        self.assertEqual(data.args[0].admin_group, "gitea-admin")

    def test_removed_admin_group_clears_the_flags_on_an_existing_source(self):
        m = self.reconcile(applied="old", sources=[[self.source()], [self.source()]])
        command = m["run"].call_args.args[0]
        i = command.index("--group-claim-name")
        self.assertEqual(command[i:i + 4], ["--group-claim-name", "", "--admin-group", ""])

    def test_changed_secret_updates_the_source_and_restarts(self):
        m = self.reconcile(applied="old", sources=[[self.source()], [self.source()]])
        command = m["run"].call_args.args[0]
        self.assertEqual(command[:5], ["admin", "auth", "update-oauth", "--id", "7"])
        m["restart"].assert_called_once_with()

    def test_incompatible_source_type_is_not_touched(self):
        with self.assertRaisesRegex(gitea_auth.ReconcileError, "incompatible"):
            self.reconcile(sources=[[self.source(type_="LDAP (via BindDN)")]])

    def test_disabled_sso_removes_the_source_it_created(self):
        m = self.reconcile(enabled=False, applied="x", sources=[[self.source()]])
        m["run"].assert_called_once_with(["admin", "auth", "delete", "--id", "7"])
        m["register"].assert_not_called()
        self.assertEqual(m["write"].call_args.args[1], "")

    def test_disabled_sso_blocks_a_source_that_is_still_in_use(self):
        refused = gitea_auth.ReconcileError("login source is still used by some users")
        m = self.reconcile(
            enabled=False, applied="x", sources=[[self.source()]],
            run_side_effect=[refused, ""],
        )
        block = m["run"].call_args.args[0]
        self.assertEqual(block[:5], ["admin", "auth", "update-oauth", "--id", "7"])
        self.assertIn("--required-claim-name", block)
        self.assertEqual(m["write"].call_args.args[1], gitea_auth.SSO_BLOCKED)

    def test_blocked_source_is_not_blocked_again(self):
        refused = gitea_auth.ReconcileError("login source is still used by some users")
        m = self.reconcile(
            enabled=False, applied=gitea_auth.SSO_BLOCKED, sources=[[self.source()]],
            run_side_effect=[refused],
        )
        self.assertEqual(m["run"].call_count, 1)
        m["write"].assert_not_called()

    def test_reenabling_clears_the_block(self):
        m = self.reconcile(
            applied=gitea_auth.SSO_BLOCKED, sources=[[self.source()], [self.source()]]
        )
        command = m["run"].call_args.args[0]
        self.assertEqual(command[:3], ["admin", "auth", "update-oauth"])
        i = command.index("--required-claim-name")
        self.assertEqual(command[i + 1], "")
        m["restart"].assert_called_once_with()

    def test_disabled_sso_leaves_foreign_sources_alone(self):
        m = self.reconcile(enabled=False, applied="", sources=[[self.source()]])
        m["run"].assert_not_called()

    def test_idp_failure_is_non_fatal_unless_strict(self):
        config = gitea_auth.AuthConfig(False, False, "", "", "", "", False)
        error = gitea_auth.ReconcileError("IdP unavailable")
        with (
            mock.patch.object(gitea_auth, "read_setup_mode", return_value="managed"),
            mock.patch.object(gitea_auth, "read_auth_config", return_value=config),
            mock.patch.object(gitea_auth, "wait_for_gitea"),
            mock.patch.object(gitea_auth, "ensure_recovery_admin"),
            mock.patch.object(gitea_auth, "reconcile_ad"),
            mock.patch.object(gitea_auth, "reconcile_sso", side_effect=error),
        ):
            gitea_auth.reconcile()
            with self.assertRaises(gitea_auth.ReconcileError):
                gitea_auth.reconcile(strict_sso=True)


class RevokeTests(unittest.TestCase):
    ACCOUNTS = {
        "ns8-recovery-admin": {"login": "ns8-recovery-admin", "login_name": "", "source_id": 0, "prohibit_login": False},
        "alice": {"login": "alice", "login_name": "a-sub", "source_id": 1, "prohibit_login": False},
        "bob": {"login": "bob", "login_name": "b-sub", "source_id": 1, "prohibit_login": False},
        "carol": {"login": "carol", "login_name": "c-sub", "source_id": 1, "prohibit_login": True},
        "dave": {"login": "dave", "login_name": "", "source_id": 0, "prohibit_login": False},
    }

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cwd = os.getcwd()
        os.chdir(self.tmp.name)
        self.addCleanup(os.chdir, self.cwd)
        self.calls = []
        outer = self

        class FakeApi:
            def __init__(self, credentials):
                pass

            def users(self):
                return json.loads(json.dumps(outer.ACCOUNTS | outer.extra_accounts))

            def set_prohibit_login(self, user, value):
                if user["login"] in outer.api_fails:
                    raise gitea_auth.ReconcileError("HTTP 500")
                outer.calls.append((user["login"], value, user["login_name"], user["source_id"]))

        self.extra_accounts = {}
        self.api_fails = set()
        self.members = {"alice"}
        self.linked = ["alice", "bob", "carol"]
        patches = [
            mock.patch.object(gitea_auth, "read_setup_mode", return_value="managed"),
            mock.patch.object(
                gitea_auth, "read_sso_config",
                return_value=gitea_auth.SsoConfig(True, "idp-reworked1", "ad.example.test", ""),
            ),
            mock.patch.object(
                gitea_auth, "read_recovery_credentials",
                return_value={"username": "ns8-recovery-admin", "password": "x" * 40},
            ),
            mock.patch.object(gitea_auth, "idp_access_group", return_value="services_gitea"),
            mock.patch.object(gitea_auth, "ldap_group_members", side_effect=lambda d, g: set(self.members)),
            mock.patch.object(gitea_auth, "linked_sso_users", side_effect=lambda: list(self.linked)),
            mock.patch.object(gitea_auth, "GiteaApi", FakeApi),
            mock.patch.object(gitea_auth.subprocess, "run", return_value=types.SimpleNamespace(returncode=0)),
        ]
        for patch in patches:
            patch.start()
            self.addCleanup(patch.stop)

    def test_locks_only_linked_nonmembers_and_records_them(self):
        report = gitea_auth.revoke_sso_access()
        # bob left the group; carol is already locked (by an administrator);
        # dave is not an SSO user and the recovery admin is never touched
        self.assertEqual(self.calls, [("bob", True, "b-sub", 1)])
        self.assertEqual(report["blocked"], ["bob"])
        self.assertEqual(gitea_auth.read_revoke_locks(), {"bob"})
        self.assertEqual(json.load(open(gitea_auth.REVOKE_STATUS_FILE))["error"], "")

    def test_unlocks_returning_members_only_for_own_locks(self):
        gitea_auth.write_revoke_locks({"bob"})
        self.extra_accounts = {"bob": dict(self.ACCOUNTS["bob"], prohibit_login=True)}
        self.members = {"alice", "bob", "carol"}
        gitea_auth.revoke_sso_access()
        # bob was locked by this module and is a member again; carol was
        # locked by an administrator and stays locked
        self.assertEqual(self.calls, [("bob", False, "b-sub", 1)])
        self.assertEqual(gitea_auth.read_revoke_locks(), set())

    def test_lock_released_by_an_administrator_is_forgotten_not_reapplied_blindly(self):
        gitea_auth.write_revoke_locks({"bob"})
        self.members = {"alice", "bob"}
        gitea_auth.revoke_sso_access()
        self.assertEqual(self.calls, [])
        self.assertEqual(gitea_auth.read_revoke_locks(), set())

    def test_nothing_changes_when_the_idp_or_ldap_cannot_answer(self):
        for target in ("idp_access_group", "ldap_group_members"):
            with self.subTest(target=target), mock.patch.object(
                gitea_auth, target, side_effect=gitea_auth.ReconcileError("down")
            ):
                with self.assertRaises(gitea_auth.ReconcileError):
                    gitea_auth.revoke_sso_access()
                self.assertEqual(self.calls, [])

    def test_failed_update_is_reported_and_kept_for_retry(self):
        self.api_fails = {"bob"}
        with self.assertRaises(gitea_auth.ReconcileError):
            gitea_auth.revoke_sso_access()
        self.assertEqual(gitea_auth.read_revoke_locks(), set())
        self.api_fails = set()
        gitea_auth.revoke_sso_access()
        self.assertEqual(self.calls, [("bob", True, "b-sub", 1)])

    def test_disabled_sso_and_stopped_gitea_do_nothing(self):
        with mock.patch.object(
            gitea_auth, "read_sso_config",
            return_value=gitea_auth.SsoConfig(False, "idp-reworked1", "ad.example.test", ""),
        ):
            self.assertEqual(gitea_auth.revoke_sso_access(), {"skipped": "sso disabled"})
        with mock.patch.object(
            gitea_auth.subprocess, "run", return_value=types.SimpleNamespace(returncode=3)
        ):
            self.assertEqual(gitea_auth.revoke_sso_access(), {"skipped": "gitea is not running"})
        self.assertEqual(self.calls, [])

    def test_revoke_run_first_follows_the_idp_epoch_and_survives_its_failure(self):
        import gitea_central
        for heal in (mock.Mock(return_value=True), mock.Mock(side_effect=RuntimeError("boom"))):
            with mock.patch.object(gitea_central, "heal_epoch_drift", heal), mock.patch.object(
                gitea_auth, "revoke_sso_access", return_value={"skipped": "x"}
            ) as revoke, mock.patch.object(
                gitea_auth, "authentication_lock", return_value=contextlib.nullcontext()
            ):
                self.assertEqual(gitea_auth.revoke_main(), 0)
            heal.assert_called_once_with()
            revoke.assert_called_once_with()

    def test_main_reports_errors_in_the_status_file(self):
        with mock.patch.object(
            gitea_auth, "idp_access_group", side_effect=gitea_auth.ReconcileError("no group")
        ), mock.patch.object(
            gitea_auth, "authentication_lock", return_value=contextlib.nullcontext()
        ):
            self.assertEqual(gitea_auth.revoke_main(), 1)
        self.assertEqual(json.load(open(gitea_auth.REVOKE_STATUS_FILE))["error"], "no group")


if __name__ == "__main__":
    unittest.main()
