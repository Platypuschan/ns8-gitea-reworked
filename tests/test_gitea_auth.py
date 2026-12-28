import contextlib
import io
import json
import importlib.util
import os
import stat
import sys
import tempfile
import types
import unittest
import sys as _sys
from pathlib import Path as _Path

PYPKG = str(_Path(__file__).resolve().parents[1] / "imageroot/pypkg")
if PYPKG not in _sys.path:
    _sys.path.insert(0, PYPKG)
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
        self.assertEqual(arguments[arguments.index("--host") + 1], "cluster-localnode")
        self.assertIn("--synchronize-users", arguments)
        self.assertIn("--allow-deactivate-all=false", arguments)
        self.assertNotIn("--allow-deactivate-all", arguments)


class ParsingTests(unittest.TestCase):
    def test_default_configuration_has_the_default_groups_and_no_domain(self):
        config = gitea_auth.config_from_environment({})
        self.assertEqual(config.domain, "")
        self.assertEqual((config.user_group, config.admin_group), ("gitea-user", "gitea-admin"))
        self.assertFalse(config.nested_groups)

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
            mock.patch.object(gitea_auth, "read_mode", return_value="local"),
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
            mock.patch.object(gitea_auth, "read_mode", return_value="manual"),
            mock.patch.object(gitea_auth, "wait_for_gitea") as wait,
            self.assertRaisesRegex(gitea_auth.ReconcileError, "sso, ad and local"),
        ):
            gitea_auth.reset_recovery_password()
        wait.assert_not_called()

    def test_failed_reset_does_not_publish_the_new_password(self):
        staged = mock.Mock()
        with (
            mock.patch.object(gitea_auth, "read_mode", return_value="local"),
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
            mock.patch.object(gitea_auth, "read_mode", return_value="local"),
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


class ModeReconcileTests(unittest.TestCase):
    def reconcile(self, mode, strict=False, **patches):
        with (
            mock.patch.object(gitea_auth, "read_mode", return_value=mode),
            mock.patch.object(gitea_auth, "read_auth_config") as read_auth,
            mock.patch.object(gitea_auth, "wait_for_gitea") as wait,
            mock.patch.object(gitea_auth, "ensure_recovery_admin") as recovery,
            mock.patch.object(gitea_auth, "reconcile_ad", **patches.get("ad", {})) as ad,
            mock.patch.object(gitea_auth, "reconcile_sso", **patches.get("sso", {})) as sso,
        ):
            gitea_auth.reconcile(strict)
        return types.SimpleNamespace(read_auth=read_auth, wait=wait, recovery=recovery, ad=ad, sso=sso)

    def test_manual_and_pending_modes_skip_all_managed_reconciliation(self):
        for mode in ("manual", "pending"):
            with self.subTest(mode=mode):
                m = self.reconcile(mode)
                m.read_auth.assert_not_called()
                m.wait.assert_not_called()
                m.recovery.assert_not_called()
                m.ad.assert_not_called()
                m.sso.assert_not_called()

    def test_local_mode_manages_only_the_recovery_account(self):
        m = self.reconcile("local")
        m.recovery.assert_called_once_with()
        m.ad.assert_not_called()
        m.sso.assert_not_called()

    def test_ad_mode_reconciles_only_the_directory_source(self):
        m = self.reconcile("ad")
        m.recovery.assert_called_once_with()
        m.ad.assert_called_once()
        m.sso.assert_not_called()

    def test_sso_mode_reconciles_only_the_oidc_source(self):
        m = self.reconcile("sso")
        m.recovery.assert_called_once_with()
        m.sso.assert_called_once_with()
        m.ad.assert_not_called()

    def test_failures_are_not_fatal_unless_strict(self):
        error = gitea_auth.ReconcileError("IdP unavailable")
        self.reconcile("sso", sso={"side_effect": error})
        self.reconcile("ad", ad={"side_effect": error})
        with self.assertRaises(gitea_auth.ReconcileError):
            self.reconcile("sso", strict=True, sso={"side_effect": error})

    def test_missing_domain_keeps_the_source_and_does_not_fail_a_restore(self):
        config = gitea_auth.config_from_environment({"GITEA_AUTH_DOMAIN": "ad.example.test"})
        with (
            mock.patch.object(gitea_auth, "list_auth_sources", return_value=[]),
            mock.patch.object(
                gitea_auth,
                "resolve_ad_settings",
                side_effect=gitea_auth.DomainUnavailableError("AD domain unavailable"),
            ),
            mock.patch.object(gitea_auth, "run_gitea") as run,
            contextlib.redirect_stderr(io.StringIO()),
        ):
            gitea_auth.reconcile_ad(config)
        run.assert_not_called()

    def test_main_returns_one_on_errors_and_zero_otherwise(self):
        with mock.patch.object(
            gitea_auth, "authentication_lock", return_value=contextlib.nullcontext()
        ):
            with mock.patch.object(gitea_auth, "reconcile") as reconcile:
                self.assertEqual(gitea_auth.main(["--strict"]), 0)
                reconcile.assert_called_once_with(True)
            with mock.patch.object(
                gitea_auth, "reconcile", side_effect=gitea_auth.ReconcileError("x")
            ), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(gitea_auth.main([]), 1)

    def test_mode_file_values_are_validated(self):
        fake = types.ModuleType("agent")
        fake.read_envfile = lambda path: {"GITEA_MODE": "managed"}
        with mock.patch.dict(sys.modules, {"agent": fake}):
            with self.assertRaisesRegex(gitea_auth.ReconcileError, "invalid"):
                gitea_auth.read_mode()


REGISTRATION = {
    "client_id": "gitea-reworked4",
    "client_secret": "s3cret-value",
    "issuer": "https://sso.example.test/realms/ad.example.test",
}


class SsoRegistrationTests(unittest.TestCase):
    def test_registration_requires_an_access_group(self):
        calls = []
        tasks = types.ModuleType("agent.tasks")

        def run(**kwargs):
            calls.append(kwargs)
            return {"exit_code": 0, "output": json.dumps(REGISTRATION)}

        tasks.run = run
        agent_module = types.ModuleType("agent")
        agent_module.tasks = tasks
        config = gitea_auth.SsoConfig("ad.example.test", "")
        with mock.patch.dict(sys.modules, {"agent": agent_module, "agent.tasks": tasks}):
            self.assertEqual(
                gitea_auth.register_sso_client(config, "git.example.test", "idp-reworked1"),
                REGISTRATION,
            )
        data = calls[0]["data"]
        self.assertIs(data["access_required"], True)
        self.assertEqual(data["groups_claim"], [])
        config = gitea_auth.SsoConfig("ad.example.test", "", "gitea-admin")
        with mock.patch.dict(sys.modules, {"agent": agent_module, "agent.tasks": tasks}):
            gitea_auth.register_sso_client(config, "git.example.test", "idp-reworked1")
        self.assertEqual(calls[1]["data"]["groups_claim"], ["gitea-admin"])
        self.assertEqual(
            data["redirect_uris"],
            ["https://git.example.test/user/oauth2/ns8-sso/callback"],
        )
        self.assertEqual(calls[0]["agent_id"], "module/idp-reworked1")


class AccessGroupTests(unittest.TestCase):
    ENFORCED = {"enforced": True, "group": "services_gitea", "issues": [], "policy_consumer_bound": True}

    def test_the_expected_group_is_declared_at_registration(self):
        calls = []
        tasks = types.ModuleType("agent.tasks")
        tasks.run = lambda **kw: calls.append(kw) or {"exit_code": 0, "output": json.dumps(REGISTRATION)}
        agent_module = types.ModuleType("agent")
        agent_module.tasks = tasks
        config = gitea_auth.SsoConfig("ad.example.test", "", "", "services_gitea")
        with mock.patch.dict(sys.modules, {"agent": agent_module, "agent.tasks": tasks}):
            gitea_auth.register_sso_client(config, "git.example.test", "idp-reworked1")
        self.assertEqual(calls[0]["data"]["expected_access_group"], "services_gitea")
        self.assertIs(calls[0]["data"]["access_required"], True)

    def test_states_are_classified(self):
        c = gitea_auth.classify_access
        self.assertEqual(c(self.ENFORCED, "services_gitea"), "ok")
        self.assertEqual(c({"enforced": False, "group": None, "issues": ["required_policy_missing"]}, "services_gitea"), "pending")
        self.assertEqual(c(self.ENFORCED, "other"), "mismatch")
        self.assertEqual(c({"enforced": False, "group": "g", "issues": ["expected_group_mismatch"]}, "g"), "mismatch")
        self.assertEqual(c({"enforced": False, "group": "g", "issues": ["group_not_found"]}, "g"), "broken")

    def test_revocation_refuses_a_group_that_is_not_the_expected_one(self):
        config = gitea_auth.SsoConfig("ad.example.test", "", "", "services_gitea")
        for state in (
            {"enforced": True, "group": "everyone", "issues": []},
            {"enforced": False, "group": None, "issues": ["required_policy_missing"]},
        ):
            with self.subTest(state=state), mock.patch.object(gitea_auth, "idp_client_access", return_value=state):
                with self.assertRaisesRegex(gitea_auth.ReconcileError, "no active access group"):
                    gitea_auth.idp_access_group(config, "idp-reworked1")
        with mock.patch.object(gitea_auth, "idp_client_access", return_value=self.ENFORCED):
            self.assertEqual(gitea_auth.idp_access_group(config, "idp-reworked1"), "services_gitea")

    def test_instances_of_earlier_versions_keep_the_group_the_idp_enforces(self):
        written = []
        legacy = gitea_auth.SsoConfig("ad.example.test", "fp")
        with mock.patch.object(gitea_auth, "write_sso_applied", side_effect=lambda c, a: written.append(c)):
            with mock.patch.object(gitea_auth, "idp_client_access", return_value={"enforced": True, "group": "custom_gitea", "issues": []}):
                self.assertEqual(gitea_auth.adopt_access_group(legacy, "idp1").access_group, "custom_gitea")
            with mock.patch.object(gitea_auth, "idp_client_access", return_value={"enforced": False, "group": None, "issues": ["required_policy_missing"]}):
                self.assertEqual(gitea_auth.adopt_access_group(legacy, "idp1").access_group, "services_gitea")
            with mock.patch.object(gitea_auth, "idp_client_access", side_effect=gitea_auth.ReconcileError("x")):
                self.assertEqual(gitea_auth.adopt_access_group(legacy, "idp1").access_group, "services_gitea")
            # A stored group is never replaced.
            stored = gitea_auth.SsoConfig("ad.example.test", "fp", "", "mine")
            self.assertIs(gitea_auth.adopt_access_group(stored, "idp1"), stored)
        self.assertEqual(len(written), 3)


class IdpDiscoveryTests(unittest.TestCase):
    def discover(self, providers):
        fake = types.ModuleType("agent")
        fake.redis_connect = lambda use_replica=False: object()
        fake.list_service_providers = lambda rdb, service, transport: providers
        with mock.patch.dict(sys.modules, {"agent": fake}):
            return gitea_auth.discover_idp()

    def test_the_single_provider_is_used(self):
        self.assertEqual(self.discover([{"module_id": "idp-reworked1"}]), "idp-reworked1")
        # Two records of one module are still one provider.
        self.assertEqual(
            self.discover([{"module_id": "idp-reworked1"}, {"module_id": "idp-reworked1"}]),
            "idp-reworked1",
        )

    def test_none_or_several_providers_are_an_error(self):
        for providers in ([], [{"module_id": "a1"}, {"module_id": "b1"}]):
            with self.subTest(providers=providers):
                with self.assertRaisesRegex(gitea_auth.ReconcileError, "Exactly one"):
                    self.discover(providers)


class SsoReconcileTests(unittest.TestCase):
    def reconcile(self, *, applied="", sources=None, run_side_effect=None, config=None):
        config = config or gitea_auth.SsoConfig(domain="ad.example.test", applied=applied)
        patches = [
            mock.patch.object(gitea_auth, "discover_idp", return_value="idp-reworked1"),
            mock.patch.object(gitea_auth, "adopt_access_group", side_effect=lambda c, m: c),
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
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        cwd = os.getcwd()
        os.chdir(tmp.name)
        self.addCleanup(os.chdir, cwd)
        gitea_auth.reconcile_sso()
        return dict(zip(["idp", "adopt", "read", "list", "host", "register", "run", "restart", "write"], mocks))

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
        config = gitea_auth.SsoConfig("ad.example.test", "", "gitea-admin")
        with mock.patch.object(gitea_auth, "read_sso_config", return_value=config):
            m = self.reconcile_with(config, sources=[[], [self.source()]])
        command = m["run"].call_args.args[0]
        i = command.index("--group-claim-name")
        self.assertEqual(command[i:i + 4], ["--group-claim-name", "groups", "--admin-group", "gitea-admin"])
        plain = self.reconcile(sources=[[], [self.source()]])
        self.assertNotEqual(m["write"].call_args.args[1], plain["write"].call_args.args[1])
        data = m["register"].call_args
        self.assertEqual(data.args[0].admin_group, "gitea-admin")
        self.assertEqual(data.args[2], "idp-reworked1")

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

    def test_no_clearing_of_a_block_remains(self):
        self.assertFalse(hasattr(gitea_auth, "SSO_BLOCKED"))
        m = self.reconcile(applied="old", sources=[[self.source()], [self.source()]])
        self.assertNotIn("--required-claim-name", m["run"].call_args.args[0])


def guid(name):
    return f"00000000-0000-0000-0000-{name.encode().hex():0>12}"[-36:]


class RevokeTests(unittest.TestCase):
    ACCOUNTS = {
        "ns8-recovery-admin": {"id": 1, "login": "ns8-recovery-admin", "login_name": "", "source_id": 0, "prohibit_login": False, "is_admin": True},
        "alice": {"id": 2, "login": "alice", "login_name": "a-sub", "source_id": 1, "prohibit_login": False},
        "bob": {"id": 3, "login": "bob", "login_name": "b-sub", "source_id": 1, "prohibit_login": False},
        "carol": {"id": 4, "login": "carol", "login_name": "c-sub", "source_id": 1, "prohibit_login": True},
        "dave": {"id": 5, "login": "dave", "login_name": "", "source_id": 0, "prohibit_login": False},
    }

    @staticmethod
    def link(user_id, name, directory_name=None, *, claims=None, primary=False):
        """An account whose subject carries the directory user ``directory_name``."""
        directory_name = directory_name or name
        claims = {"ldap_uuid": guid(directory_name), "preferred_username": directory_name} if claims is None else claims
        return gitea_auth.LinkedAccount(
            user_id, name, (gitea_auth.SsoIdentity(f"{name}-sub", claims, primary=primary, linked=True),)
        )

    @staticmethod
    def members_of(*names, admin=()):
        return gitea_auth.DirectoryMembers(frozenset(n.casefold() for n in names), frozenset(guid(n) for n in names))

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.cwd = os.getcwd()
        os.chdir(self.tmp.name)
        self.addCleanup(os.chdir, self.cwd)
        self.calls = []
        self.admin_calls = []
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

            def set_admin(self, user, value):
                outer.admin_calls.append((user["login"], value))

        self.extra_accounts = {}
        self.api_fails = set()
        self.members = self.members_of("alice")
        self.admin_members = self.members_of()
        self.admin_group = ""
        self.linked = [self.link(2, "alice"), self.link(3, "bob"), self.link(4, "carol")]
        patches = [
            mock.patch.object(gitea_auth, "read_mode", return_value="sso"),
            mock.patch.object(gitea_auth, "discover_idp", return_value="idp-reworked1"),
            mock.patch.object(
                gitea_auth, "read_sso_config",
                side_effect=lambda: gitea_auth.SsoConfig("ad.example.test", "", self.admin_group),
            ),
            mock.patch.object(
                gitea_auth, "read_recovery_credentials",
                return_value={"username": "ns8-recovery-admin", "password": "x" * 40},
            ),
            mock.patch.object(gitea_auth, "idp_access_group", return_value="services_gitea"),
            mock.patch.object(
                gitea_auth, "ldap_group_members",
                side_effect=lambda d, g: self.members if g == "services_gitea" else self.admin_members,
            ),
            mock.patch.object(gitea_auth, "linked_sso_accounts", side_effect=lambda: list(self.linked)),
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
        self.assertEqual(gitea_auth.read_revoke_ledger().locks, {3})
        self.assertEqual(json.load(open(gitea_auth.REVOKE_STATUS_FILE))["error"], "")

    def test_unlocks_returning_members_only_for_own_locks(self):
        gitea_auth.write_revoke_ledger(gitea_auth.RevokeLedger({3}, set()))
        self.extra_accounts = {"bob": dict(self.ACCOUNTS["bob"], prohibit_login=True)}
        self.members = self.members_of("alice", "bob", "carol")
        gitea_auth.revoke_sso_access()
        # bob was locked by this module and is a member again; carol was
        # locked by an administrator and stays locked
        self.assertEqual(self.calls, [("bob", False, "b-sub", 1)])
        self.assertEqual(gitea_auth.read_revoke_ledger().locks, set())

    def test_lock_released_by_an_administrator_is_forgotten_not_reapplied_blindly(self):
        gitea_auth.write_revoke_ledger(gitea_auth.RevokeLedger({3}, set()))
        self.members = self.members_of("alice", "bob")
        gitea_auth.revoke_sso_access()
        self.assertEqual(self.calls, [])
        self.assertEqual(gitea_auth.read_revoke_ledger().locks, set())

    def test_version_1_ledger_of_names_is_converted_to_ids(self):
        with open(gitea_auth.REVOKE_LOCKS_FILE, "w") as handle:
            json.dump(["bob"], handle)
        self.extra_accounts = {"bob": dict(self.ACCOUNTS["bob"], prohibit_login=True)}
        self.members = self.members_of("alice", "bob")
        gitea_auth.revoke_sso_access()
        self.assertEqual(self.calls, [("bob", False, "b-sub", 1)])

    # --- identity: the directory user of the linked subject decides, never the local name
    def test_alias_account_of_a_member_is_kept_open(self):
        # local account "alias" belongs to directory user alice (a member)
        self.extra_accounts = {"alias": {"id": 9, "login": "alias", "login_name": "x", "source_id": 1, "prohibit_login": False}}
        self.linked = [self.link(9, "alias", "alice")]
        self.members = self.members_of("alice")
        gitea_auth.revoke_sso_access()
        self.assertEqual(self.calls, [])

    def test_reused_local_name_of_a_revoked_user_is_locked(self):
        # account "alice" is linked to directory user mallory (not a member),
        # while a different, allowed directory user is also called alice
        self.linked = [self.link(2, "alice", "mallory")]
        self.members = self.members_of("alice")
        gitea_auth.revoke_sso_access()
        self.assertEqual(self.calls, [("alice", True, "a-sub", 1)])

    def test_renamed_account_follows_its_directory_identity(self):
        self.extra_accounts = {"bobby": {"id": 8, "login": "bobby", "login_name": "b", "source_id": 1, "prohibit_login": False}}
        self.linked = [self.link(8, "bobby", "bob")]
        self.members = self.members_of("bob")
        gitea_auth.revoke_sso_access()
        self.assertEqual(self.calls, [])
        self.members = self.members_of("alice")
        gitea_auth.revoke_sso_access()
        self.assertEqual(self.calls, [("bobby", True, "b", 1)])

    def test_two_identities_one_revoked_locks_and_names_the_ambiguity(self):
        both = gitea_auth.LinkedAccount(
            2, "alice",
            (gitea_auth.SsoIdentity("s1", {"ldap_uuid": guid("alice")}, linked=True),
             gitea_auth.SsoIdentity("s2", {"ldap_uuid": guid("mallory")}, linked=True)),
        )
        self.linked = [both]
        report = gitea_auth.revoke_sso_access()
        self.assertEqual(report["blocked"], ["alice"])
        self.assertEqual(self.calls, [("alice", True, "a-sub", 1)])

    def test_unresolvable_identity_changes_nothing_and_is_reported(self):
        self.linked = [self.link(3, "bob", claims={})]
        report = gitea_auth.revoke_sso_access()
        self.assertEqual(self.calls, [])
        self.assertIn("bob", report["unresolved"])
        self.assertIn("no ldap_uuid", report["unresolved"]["bob"][0])

    def test_primary_only_account_without_record_is_selected_but_unresolved(self):
        primary_only = gitea_auth.LinkedAccount(3, "bob", (gitea_auth.SsoIdentity("b-sub", {}, primary=True),))
        self.linked = [primary_only]
        report = gitea_auth.revoke_sso_access()
        self.assertEqual(report["unresolved"].keys(), {"bob"})
        self.assertEqual(self.calls, [])

    def test_username_claim_only_is_weak_but_decides_and_is_reported(self):
        self.linked = [self.link(3, "bob", claims={"preferred_username": "bob"})]
        report = gitea_auth.revoke_sso_access()
        self.assertEqual(self.calls, [("bob", True, "b-sub", 1)])
        self.assertIn("bob", report["weak_identity"])

    def test_a_reused_directory_name_alone_never_proves_membership(self):
        # bob's subject only has an old name claim; that name now belongs to somebody else
        self.linked = [self.link(3, "bob", claims={"preferred_username": "alice"})]
        report = gitea_auth.revoke_sso_access()
        self.assertEqual(self.calls, [])
        self.assertIn("bob", report["unresolved"])
        # a lock this module placed is not released on the strength of that name either
        self.extra_accounts = {"bob": dict(self.ACCOUNTS["bob"], prohibit_login=True)}
        gitea_auth.write_revoke_ledger(gitea_auth.RevokeLedger({3}, set()))
        gitea_auth.revoke_sso_access()
        self.assertEqual(self.calls, [])
        self.assertEqual(gitea_auth.read_revoke_ledger().locks, {3})

    def test_a_member_and_an_unresolvable_identity_on_one_account_lock_fail_closed(self):
        both = gitea_auth.LinkedAccount(3, "bob", (
            gitea_auth.SsoIdentity("b-sub", {"ldap_uuid": guid("alice")}, linked=True),   # a member
            gitea_auth.SsoIdentity("x-sub", {}, linked=True),                              # unknown
        ))
        self.linked = [both]
        report = gitea_auth.revoke_sso_access()
        self.assertEqual(self.calls, [("bob", True, "b-sub", 1)])
        self.assertIn("cannot be resolved", " ".join(report["weak_identity"]["bob"]))
        # nothing is released while the second identity stays unresolved
        self.extra_accounts = {"bob": dict(self.ACCOUNTS["bob"], prohibit_login=True)}
        self.calls.clear()
        gitea_auth.revoke_sso_access()
        self.assertNotIn(("bob", False, "b-sub", 1), self.calls)

    def test_two_unknown_identities_on_one_account_lock_fail_closed(self):
        # R2.1: cold state, neither subject can be tied to the directory
        both = gitea_auth.LinkedAccount(3, "bob", (
            gitea_auth.SsoIdentity("x1-sub", {}, linked=True),
            gitea_auth.SsoIdentity("x2-sub", {}, linked=True),
        ))
        self.linked = [both]
        report = gitea_auth.revoke_sso_access()
        self.assertEqual(report["blocked"], ["bob"])
        self.assertEqual(self.calls, [("bob", True, "b-sub", 1)])
        self.assertEqual(report["multiple_identities"], {"bob": 2})
        self.assertNotIn("bob", report["unresolved"])
        self.assertIn("none can be resolved", " ".join(report["weak_identity"]["bob"]))
        # and it is released only once every identity is provable (here: never by itself)
        self.extra_accounts = {"bob": dict(self.ACCOUNTS["bob"], prohibit_login=True)}
        self.calls.clear()
        gitea_auth.revoke_sso_access()
        self.assertNotIn(("bob", False, "b-sub", 1), self.calls)

    def test_two_weak_names_still_in_the_group_are_not_proof_either(self):
        both = gitea_auth.LinkedAccount(3, "bob", (
            gitea_auth.SsoIdentity("x1-sub", {"preferred_username": "alice"}, linked=True),
            gitea_auth.SsoIdentity("x2-sub", {"preferred_username": "alice"}, linked=True),
        ))
        self.linked = [both]
        self.assertEqual(gitea_auth.revoke_sso_access()["blocked"], ["bob"])

    def test_a_single_unknown_identity_and_two_provable_members_stay_as_they_were(self):
        self.linked = [gitea_auth.LinkedAccount(3, "bob", (gitea_auth.SsoIdentity("x1-sub", {}, linked=True),))]
        report = gitea_auth.revoke_sso_access()
        self.assertEqual((self.calls, report["blocked"]), ([], []))
        self.assertIn("bob", report["unresolved"])
        two_members = gitea_auth.LinkedAccount(2, "alice", (
            gitea_auth.SsoIdentity("s1", {"ldap_uuid": guid("alice")}, linked=True),
            gitea_auth.SsoIdentity("s2", {"ldap_uuid": guid("alice")}, linked=True)))
        self.linked = [two_members]
        self.assertEqual(gitea_auth.revoke_sso_access()["blocked"], [])

    def test_primary_only_account_is_judged_by_the_subject_recorded_earlier(self):
        gitea_auth.revoke_sso_access()    # first run sees bob's link with its claim and records subject->GUID
        self.assertEqual(gitea_auth.read_identity_map()["bob-sub"], guid("bob"))
        primary_only = gitea_auth.LinkedAccount(3, "bob", (gitea_auth.SsoIdentity("bob-sub", {}, primary=True),))
        self.linked = [self.link(2, "alice"), primary_only]
        self.calls.clear()
        report = gitea_auth.revoke_sso_access()    # the link record vanished; bob is not in the group
        self.assertEqual(self.calls, [("bob", True, "b-sub", 1)])
        self.assertNotIn("bob", report["unresolved"])

    def test_a_recorded_guid_never_overrides_a_fresh_claim(self):
        gitea_auth.write_identity_map({"bob-sub": guid("alice")})
        report = gitea_auth.revoke_sso_access()
        self.assertEqual(gitea_auth.read_identity_map()["bob-sub"], guid("bob"))
        self.assertEqual(self.calls, [("bob", True, "b-sub", 1)])

    # --- administrator group
    def admin_setup(self, is_admin=True, ledger=()):
        self.admin_group = "gitea-admin"
        self.extra_accounts = {"alice": dict(self.ACCOUNTS["alice"], is_admin=is_admin)}
        gitea_auth.write_revoke_ledger(gitea_auth.RevokeLedger(set(), set(ledger)))

    def test_admin_group_member_is_recorded_as_sso_granted_admin(self):
        self.admin_setup()
        self.admin_members = self.members_of("alice")
        gitea_auth.revoke_sso_access()
        self.assertEqual(gitea_auth.read_revoke_ledger().admins, {2})
        self.assertEqual(self.admin_calls, [])

    def test_removal_from_the_admin_group_alone_demotes_a_recorded_admin(self):
        self.admin_setup(ledger={2})
        self.admin_members = self.members_of()
        report = gitea_auth.revoke_sso_access()
        self.assertEqual(self.admin_calls, [("alice", False)])
        self.assertEqual(report["demoted"], ["alice"])
        self.assertEqual(gitea_auth.read_revoke_ledger().admins, set())
        self.assertNotIn("alice", [c[0] for c in self.calls])  # still allowed to sign in

    def test_manually_granted_admin_is_never_demoted(self):
        self.admin_setup(ledger=())
        self.admin_members = self.members_of()
        gitea_auth.revoke_sso_access()
        self.assertEqual(self.admin_calls, [])

    def test_admin_removed_before_the_first_observation_is_demoted_by_the_group_claim_of_the_last_sign_in(self):
        self.admin_setup(ledger=())
        self.linked = [self.link(2, "alice", claims={"ldap_uuid": guid("alice"), "groups": ["services_gitea", "gitea-admin"]}), self.link(3, "bob"), self.link(4, "carol")]
        self.admin_members = self.members_of()
        report = gitea_auth.revoke_sso_access()
        self.assertEqual(self.admin_calls, [("alice", False)])
        self.assertEqual(report["demoted"], ["alice"])

    def test_admin_without_group_evidence_stays_manual(self):
        self.admin_setup(ledger=())
        self.linked = [self.link(2, "alice", claims={"ldap_uuid": guid("alice"), "groups": ["services_gitea"]}), self.link(3, "bob"), self.link(4, "carol")]
        self.admin_members = self.members_of()
        gitea_auth.revoke_sso_access()
        self.assertEqual(self.admin_calls, [])

    def test_unresolved_identity_does_not_demote(self):
        self.admin_setup(ledger={2})
        self.linked = [self.link(2, "alice", claims={})]
        gitea_auth.revoke_sso_access()
        self.assertEqual(self.admin_calls, [])

    def test_no_admin_group_means_no_admin_enforcement(self):
        self.admin_setup(ledger={2})
        self.admin_group = ""
        gitea_auth.revoke_sso_access()
        self.assertEqual(self.admin_calls, [])

    def test_regrant_after_demotion_is_recorded_again(self):
        self.admin_setup(ledger={2})
        self.admin_members = self.members_of()
        gitea_auth.revoke_sso_access()
        self.admin_members = self.members_of("alice")
        gitea_auth.revoke_sso_access()
        self.assertEqual(gitea_auth.read_revoke_ledger().admins, {2})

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
        self.assertEqual(gitea_auth.read_revoke_ledger().locks, set())
        self.api_fails = set()
        gitea_auth.revoke_sso_access()
        self.assertEqual(self.calls, [("bob", True, "b-sub", 1)])

    def test_other_modes_and_stopped_gitea_do_nothing(self):
        for mode in ("ad", "local", "manual", "pending"):
            with self.subTest(mode=mode), mock.patch.object(gitea_auth, "read_mode", return_value=mode):
                self.assertEqual(gitea_auth.revoke_sso_access(), {"skipped": "not in sso mode"})
        with mock.patch.object(
            gitea_auth.subprocess, "run", return_value=types.SimpleNamespace(returncode=3)
        ):
            self.assertEqual(gitea_auth.revoke_sso_access(), {"skipped": "gitea is not running"})
        self.assertEqual(self.calls, [])

    def test_revoke_run_does_not_touch_the_idp_policy(self):
        with mock.patch.object(
            gitea_auth, "revoke_sso_access", return_value={"skipped": "x"}
        ) as revoke, mock.patch.object(
            gitea_auth, "authentication_lock", return_value=contextlib.nullcontext()
        ):
            self.assertEqual(gitea_auth.revoke_main(), 0)
        revoke.assert_called_once_with()

    def test_main_reports_errors_in_the_status_file(self):
        with mock.patch.object(
            gitea_auth, "idp_access_group", side_effect=gitea_auth.ReconcileError("no group")
        ), mock.patch.object(
            gitea_auth, "authentication_lock", return_value=contextlib.nullcontext()
        ):
            self.assertEqual(gitea_auth.revoke_main(), 1)
        self.assertEqual(json.load(open(gitea_auth.REVOKE_STATUS_FILE))["error"], "no group")


class RestartSequenceTests(unittest.TestCase):
    """The restart that loads a changed source can end the process that asks for it."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        cwd = os.getcwd()
        os.chdir(tmp.name)
        self.addCleanup(os.chdir, cwd)
        self.events = []

    def reconcile(self, applied, restart_effect=None, started=None):
        config = gitea_auth.SsoConfig(domain="ad.example.test", applied=applied)
        source = {"id": "3", "name": "ns8-sso", "type": "OAuth2", "enabled": "true"}

        def write(c, fingerprint):
            self.events.append(("applied", fingerprint, os.path.exists(gitea_auth.RESTART_PENDING_FILE)))

        def restart():
            self.events.append(("restart",))
            if restart_effect:
                raise restart_effect

        with mock.patch.multiple(
            gitea_auth,
            discover_idp=mock.Mock(return_value="idp"),
            adopt_access_group=mock.Mock(side_effect=lambda c, m: c),
            read_sso_config=mock.Mock(return_value=config),
            list_auth_sources=mock.Mock(return_value=[source]),
            application_host=mock.Mock(return_value="git.example.test"),
            register_sso_client=mock.Mock(return_value=dict(REGISTRATION)),
            run_gitea=mock.Mock(),
            restart_gitea=restart,
            write_sso_applied=write,
            gitea_started_at=mock.Mock(return_value=started),
        ):
            gitea_auth.reconcile_sso()

    def test_applied_state_and_pending_marker_are_stored_before_the_restart(self):
        self.reconcile("old")
        self.assertEqual([e[0] for e in self.events], ["applied", "restart"])
        self.assertTrue(self.events[0][2], "pending marker must exist before the applied fingerprint")
        self.assertFalse(os.path.exists(gitea_auth.RESTART_PENDING_FILE))

    def fingerprint(self):
        self.reconcile("old")
        return self.events[0][1]

    def test_process_ended_by_its_own_restart_converges_on_the_next_start(self):
        fingerprint = self.fingerprint()
        self.events.clear()
        # the hook was killed inside restart_gitea(): marker + applied state remain
        Path(gitea_auth.RESTART_PENDING_FILE).write_text("1000.0\n")
        # next hook run: Gitea started after the marker -> no further restart, marker removed
        self.reconcile(fingerprint, started=2000.0)
        self.assertEqual(self.events, [])
        self.assertFalse(os.path.exists(gitea_auth.RESTART_PENDING_FILE))

    def test_missing_restart_is_made_up_once(self):
        fingerprint = self.fingerprint()
        self.events.clear()
        Path(gitea_auth.RESTART_PENDING_FILE).write_text("5000.0\n")
        self.reconcile(fingerprint, started=1000.0)  # Gitea older than the marker
        self.assertEqual(self.events, [("restart",)])
        self.assertFalse(os.path.exists(gitea_auth.RESTART_PENDING_FILE))

    def test_failed_restart_keeps_the_marker_for_retry(self):
        with self.assertRaises(gitea_auth.ReconcileError):
            self.reconcile("old", restart_effect=gitea_auth.ReconcileError("x"))
        self.assertTrue(os.path.exists(gitea_auth.RESTART_PENDING_FILE))

    def test_parse_container_start_time(self):
        run = mock.Mock(return_value=types.SimpleNamespace(returncode=0, stdout="2026-12-27 15:04:05.123456789 +0000 UTC\n"))
        with mock.patch.object(gitea_auth.subprocess, "run", run):
            self.assertEqual(gitea_auth.gitea_started_at(), 1798383845.123456)


class IdentityParsingTests(unittest.TestCase):
    def test_primary_and_external_links_are_deduplicated_per_account(self):
        rows = "\n".join([
            json.dumps({"id": 1, "name": "a", "primary_subject": "s1", "links": [{"external_id": "s1", "raw_data": json.dumps({"ldap_uuid": "G1"})}]}),
            json.dumps({"id": 2, "name": "b", "primary_subject": "s2", "links": []}),
            json.dumps({"id": 3, "name": "c", "primary_subject": None, "links": [{"external_id": "x", "raw_data": None}, {"external_id": "y", "raw_data": "{}"}]}),
        ])
        accounts = gitea_auth.parse_linked_accounts(rows)
        self.assertEqual([len(a.identities) for a in accounts], [1, 1, 2])
        self.assertTrue(accounts[0].identities[0].primary and accounts[0].identities[0].linked)
        self.assertEqual(accounts[0].identities[0].claims["ldap_uuid"], "G1")
        self.assertFalse(accounts[1].identities[0].linked)

    def test_guid_forms_compare_equal(self):
        self.assertEqual(gitea_auth.normalize_guid("{ABCD-EF}"), gitea_auth.normalize_guid("abcd-ef"))


if __name__ == "__main__":
    unittest.main()
