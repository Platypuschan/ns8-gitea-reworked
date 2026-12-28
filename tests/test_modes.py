"""Mode selection, state files and the network/unit contract of the module."""
import hashlib
import json
import re
import runpy
import unittest
import sys as _sys
from pathlib import Path as _Path

PYPKG = str(_Path(__file__).resolve().parents[1] / "imageroot/pypkg")
if PYPKG not in _sys.path:
    _sys.path.insert(0, PYPKG)
from pathlib import Path

from test_port_allocation import (
    CONFIGURE_SCRIPT,
    ROOT,
    FakeAgent,
    isolated_state,
)

GET_CONFIGURATION = ROOT / "imageroot/actions/get-configuration/20read"
UNITS = ROOT / "imageroot/systemd/user"


class ModeAgent(FakeAgent):
    def __init__(self, providers=None):
        super().__init__()
        self.providers = (
            [{"module_id": "idp-reworked1", "host": "sso.example.test"}]
            if providers is None
            else providers
        )
        self.files["gitea-mode.env"] = {"GITEA_MODE": "pending"}

    def list_service_providers(self, rdb, service, transport, filters=None):
        assert (service, transport) == ("oidc", "http")
        return self.providers

    def dump_env(self):
        pass


def configure(agent, request):
    request = {"host": "git.example.test", "http2https": True, "lets_encrypt": False} | request
    with isolated_state(agent, {"SSH_TCP_PORT": "25000"}, json.dumps(request)):
        runpy.run_path(str(CONFIGURE_SCRIPT), run_name="__main__")
    return agent.files["gitea-mode.env"]


class ModeTests(unittest.TestCase):
    def test_the_first_configuration_requires_a_mode(self):
        agent = ModeAgent()
        with self.assertRaisesRegex(AssertionError, "Choose the Gitea mode"):
            configure(agent, {})
        self.assertEqual(agent.files["gitea-mode.env"], {"GITEA_MODE": "pending"})
        self.assertNotIn("gitea.env", agent.files)

    def test_unknown_mode_is_rejected(self):
        with self.assertRaisesRegex(AssertionError, "Choose the Gitea mode"):
            configure(ModeAgent(), {"mode": "managed"})

    def test_the_mode_is_fixed_after_the_first_configuration(self):
        agent = ModeAgent()
        configure(agent, {"mode": "local"})
        with self.assertRaisesRegex(AssertionError, "fixed"):
            configure(agent, {"mode": "manual"})
        # Restore and clone requests omit the mode and keep it.
        self.assertEqual(configure(agent, {})["GITEA_MODE"], "local")
        self.assertEqual(configure(agent, {"mode": "local"})["GITEA_MODE"], "local")

    def test_local_mode_locks_the_installer_and_is_private(self):
        agent = ModeAgent()
        configure(agent, {"mode": "local"})
        env = agent.files["gitea.env"]
        self.assertEqual(env["GITEA__security__INSTALL_LOCK"], "true")
        self.assertEqual(env["GITEA__service__DISABLE_REGISTRATION"], "true")
        self.assertEqual(env["GITEA__service__REQUIRE_SIGNIN_VIEW"], "true")
        self.assertEqual(env["GITEA__repository__DEFAULT_PRIVATE"], "private")
        self.assertEqual(env["GITEA__server__PUBLIC_URL_DETECTION"], "never")
        self.assertEqual(env["GITEA__server__SSH_PORT"], "25000")
        self.assertEqual(agent.bound_domains, [])
        self.assertNotIn("GITEA__oauth2_client__ENABLE_AUTO_REGISTRATION", env)

    def test_manual_mode_leaves_installer_and_authentication_to_gitea(self):
        agent = ModeAgent()
        agent.files["gitea.env"] = {"GITEA__security__INSTALL_LOCK": "true", "KEEP": "1"}
        setup = configure(agent, {"mode": "manual"})
        env = agent.files["gitea.env"]
        self.assertNotIn("GITEA__security__INSTALL_LOCK", env)
        self.assertEqual(env["KEEP"], "1")
        self.assertEqual(setup["GITEA_MAIL_SMARTHOST"], "false")
        self.assertEqual(agent.bound_domains, [])

    def test_manual_mode_rejects_smarthost_mail_and_stays_retryable(self):
        agent = ModeAgent()
        with self.assertRaisesRegex(AssertionError, "manual mode"):
            configure(agent, {"mode": "manual", "smarthost_mail": True})
        self.assertEqual(agent.files["gitea-mode.env"], {"GITEA_MODE": "pending"})

    def test_ad_mode_binds_its_domain_and_enables_ldap_sync(self):
        agent = ModeAgent()
        setup = configure(
            agent,
            {"mode": "ad", "domain": "ad.example.test", "ad_nested_groups": True},
        )
        self.assertEqual(setup["GITEA_MODE"], "ad")
        auth = agent.files["gitea-auth.env"]
        self.assertEqual(auth["GITEA_AUTH_DOMAIN"], "ad.example.test")
        self.assertEqual(auth["GITEA_AUTH_USER_GROUP"], "gitea-user")
        self.assertEqual(auth["GITEA_AUTH_NESTED_GROUPS"], "true")
        self.assertEqual(agent.bound_domains, [(["ad.example.test"], True)])
        env = agent.files["gitea.env"]
        self.assertEqual(env["GITEA__cron_0X2E_sync_external_users__SCHEDULE"], "@every 5m")
        self.assertEqual(env["GITEA__cron_0X2E_sync_external_users__ENABLED"], "true")
        # A restore request carries no domain and binds best effort.
        agent.bound_domains.clear()
        configure(agent, {})
        self.assertEqual(agent.bound_domains, [(["ad.example.test"], False)])
        self.assertEqual(agent.files["gitea-auth.env"]["GITEA_AUTH_DOMAIN"], "ad.example.test")

    def test_ad_mode_requires_domain_and_distinct_groups(self):
        with self.assertRaisesRegex(AssertionError, "account domain is required"):
            configure(ModeAgent(), {"mode": "ad"})
        with self.assertRaisesRegex(AssertionError, "must be different"):
            configure(
                ModeAgent(),
                {"mode": "ad", "domain": "a.test", "ad_user_group": "G", "ad_admin_group": "g"},
            )

    def test_sso_mode_needs_exactly_one_oidc_provider(self):
        for providers in ([], [{"module_id": "a1"}, {"module_id": "b1"}]):
            with self.subTest(providers=providers):
                agent = ModeAgent(providers)
                with self.assertRaisesRegex(AssertionError, "Exactly one OIDC provider"):
                    configure(agent, {"mode": "sso", "domain": "ad.example.test"})
                self.assertEqual(agent.files["gitea-mode.env"], {"GITEA_MODE": "pending"})
                self.assertEqual(agent.bound_domains, [])

    def test_sso_mode_stores_settings_and_keeps_them_for_restore(self):
        agent = ModeAgent()
        setup = configure(
            agent,
            {"mode": "sso", "domain": "ad.example.test", "sso_admin_group": "gitea-admin"},
        )
        self.assertEqual(setup["GITEA_SSO_AUTO_REGISTRATION"], "false")
        sso = agent.files["gitea-sso.env"]
        self.assertEqual(sso["GITEA_SSO_DOMAIN"], "ad.example.test")
        self.assertEqual(sso["GITEA_SSO_ADMIN_GROUP"], "gitea-admin")
        env = agent.files["gitea.env"]
        self.assertEqual(env["GITEA__oauth2_client__ACCOUNT_LINKING"], "auto")
        self.assertEqual(env["GITEA__oauth2_client__ENABLE_AUTO_REGISTRATION"], "false")
        setup = configure(agent, {"sso_auto_registration": True, "domain": "ad.example.test"})
        self.assertEqual(setup["GITEA_SSO_AUTO_REGISTRATION"], "true")
        self.assertEqual(
            agent.files["gitea.env"]["GITEA__oauth2_client__ENABLE_AUTO_REGISTRATION"], "true"
        )
        # Restore and clone: no fields, no IdP needed, nothing is lost.
        agent.providers = []
        setup = configure(agent, {})
        self.assertEqual(setup["GITEA_SSO_AUTO_REGISTRATION"], "true")
        self.assertEqual(agent.files["gitea-sso.env"]["GITEA_SSO_ADMIN_GROUP"], "gitea-admin")

    def test_sso_access_group_defaults_is_validated_and_can_be_corrected(self):
        agent = ModeAgent()
        configure(agent, {"mode": "sso", "domain": "ad.example.test"})
        self.assertEqual(agent.files["gitea-sso.env"]["GITEA_SSO_ACCESS_GROUP"], "services_gitea")
        # A typo of the first configuration must stay correctable.
        configure(agent, {"sso_access_group": "gitea_users"})
        self.assertEqual(agent.files["gitea-sso.env"]["GITEA_SSO_ACCESS_GROUP"], "gitea_users")
        # Restore and clone requests omit it and keep it.
        configure(agent, {})
        self.assertEqual(agent.files["gitea-sso.env"]["GITEA_SSO_ACCESS_GROUP"], "gitea_users")
        with self.assertRaisesRegex(AssertionError, "invalid"):
            configure(ModeAgent(), {"mode": "sso", "domain": "a.test", "sso_access_group": "a/b"})

    def test_a_legacy_instance_never_gets_the_default_group_by_saving(self):
        agent = ModeAgent()
        configure(agent, {"mode": "sso", "domain": "ad.example.test"})
        agent.files["gitea-sso.env"]["GITEA_SSO_ACCESS_GROUP"] = ""  # stored by 0.5.x
        configure(agent, {"domain": "ad.example.test", "sso_access_group": ""})
        self.assertEqual(agent.files["gitea-sso.env"]["GITEA_SSO_ACCESS_GROUP"], "")

    def test_sso_admin_group_name_is_validated(self):
        with self.assertRaisesRegex(AssertionError, "administrator group name is invalid"):
            configure(
                ModeAgent(),
                {"mode": "sso", "domain": "a.test", "sso_admin_group": "a,b"},
            )

    def test_both_directory_files_always_exist_for_the_backup(self):
        agent = ModeAgent()
        configure(agent, {"mode": "local"})
        self.assertIn("gitea-auth.env", agent.files)
        self.assertIn("gitea-sso.env", agent.files)

    def test_get_configuration_reports_the_mode_and_the_provider(self):
        agent = ModeAgent()
        configure(agent, {"mode": "sso", "domain": "ad.example.test"})
        out = {}

        def run():
            import io
            from contextlib import redirect_stdout

            buffer = io.StringIO()
            with isolated_state(agent, {"SSH_TCP_PORT": "25000", "TRAEFIK_HOST": "git.example.test"}):
                with redirect_stdout(buffer):
                    runpy.run_path(str(GET_CONFIGURATION), run_name="__main__")
            return json.loads(buffer.getvalue())

        out = run()
        self.assertEqual(out["mode"], "sso")
        self.assertEqual(out["domain"], "ad.example.test")
        self.assertEqual(out["idp_module"], "idp-reworked1")
        self.assertEqual(out["ssh_port"], 25000)
        agent.providers = []
        self.assertEqual(run()["idp_module"], "")


class RestoreCloneTests(unittest.TestCase):
    def test_restore_and_clone_never_request_a_certificate(self):
        for name in ("restore-module", "clone-module"):
            source = (ROOT / f"imageroot/actions/{name}/50traefik").read_text()
            self.assertIn('"lets_encrypt": False', source, name)
            self.assertNotIn("TRAEFIK_LETS_ENCRYPT", source, name)

    def test_backup_lists_only_irreproducible_state(self):
        include = (ROOT / "imageroot/etc/state-include.conf").read_text()
        entries = {l.strip() for l in include.splitlines() if l.strip() and not l.startswith("#")}
        self.assertEqual(
            entries,
            {
                "state/database.env", "state/gitea-db.env", "state/gitea-mode.env",
                "state/gitea-auth.env", "state/gitea-sso.env", "state/gitea-recovery.env",
                "state/gitea.pg_dump", "state/gitea-sso-locks.json", "state/gitea-sso-identities.json",
                "volumes/gitea-app",
            },
        )


class NetworkContractTests(unittest.TestCase):
    def test_pod_uses_the_default_rootless_network(self):
        pod = "\n".join(
            l for l in (UNITS / "gitea.service").read_text().splitlines() if not l.lstrip().startswith("#")
        )
        self.assertNotIn("slirp4netns", pod)
        self.assertNotIn("allow_host_loopback", pod)
        self.assertNotRegex(pod, r"--network[= ]")
        self.assertIn("--publish 127.0.0.1:${TCP_PORT}:3000", pod)
        self.assertIn("--publish ${SSH_TCP_PORT}:22", pod)
        self.assertIn("$GITEA_NETWORK_ARGS", pod)

    def test_no_ssh_wrapper_or_selinux_level_remains(self):
        for path in UNITS.iterdir():
            text = path.read_text()
            self.assertNotIn("ssh-audit", text, path.name)
            self.assertNotIn("SSH_AUDIT", text, path.name)
            self.assertNotIn("s6/openssh", text, path.name)
        self.assertFalse((ROOT / "imageroot/bin/gitea-sshd-run").exists())

    def test_ldap_is_reached_through_the_node_name(self):
        source = (ROOT / "imageroot/bin/gitea_auth.py").read_text()
        self.assertIn('CONTAINER_LDAP_HOST = "cluster-localnode"', source)
        self.assertNotIn("10.0.2.2", source)

    def test_image_labels(self):
        build = (ROOT / "build-images.sh").read_text()
        self.assertIn("org.nethserver.min-core=3.26.2", build)
        # NS8 derives POSTGRES_IMAGE (used by postgresql-app.service) from the last path segment
        self.assertRegex(build, r'postgres_image="ghcr.io/platypuschan/gitea-reworked-runtime/postgres@sha256:[0-9a-f]{64}"')
        recipe = (ROOT / "runtime/postgres/Containerfile").read_text()
        self.assertRegex(recipe, r'(?m)^FROM docker.io/library/postgres:\d+\.\d+-alpine\d')
        self.assertIn("apk upgrade --no-cache", recipe)
        self.assertIn("RUN rm /usr/local/bin/gosu", recipe)
        self.assertRegex(build, r'gitea_image="docker.gitea.com/gitea:\d+\.\d+\.\d+@sha256:[0-9a-f]{64}"')
        self.assertRegex(build, r'node_image="docker.io/library/node:\d+\.\d+\.\d+-slim@sha256:[0-9a-f]{64}"')

    def test_rebuilt_gitea_runtime_matches_the_pinned_release(self):
        build = (ROOT / "build-images.sh").read_text()
        recipe = (ROOT / "runtime/gitea/Containerfile").read_text()
        # A Renovate bump of Gitea must also update (or drop) the rebuild: same tag and digest
        pinned = re.search(r'(?m)^gitea_image="([^"]+)"$', build).group(1)
        self.assertIn(f"FROM {pinned} AS upstream\n", recipe)
        self.assertIn(f"GITEA_VERSION={pinned.split(':')[1].split('@')[0]} ", recipe)
        # The default ships the published rebuild of exactly this recipe, by digest. NS8 derives
        # GITEA_IMAGE from the last path segment.
        published = json.loads((ROOT / "runtime/gitea/published.json").read_text())
        self.assertRegex(published["image"],
                         r"^ghcr\.io/platypuschan/gitea-reworked-runtime/gitea@sha256:[0-9a-f]{64}$")
        self.assertIn('gitea_runtime_image="${GITEA_RUNTIME_IMAGE:-%s}"' % published["image"], build)
        recipe_bytes = b"".join((ROOT / "runtime/gitea" / name).read_bytes()
                                for name in ("Containerfile", "security-deps.patch"))
        self.assertEqual(published["recipe_sha256"], hashlib.sha256(recipe_bytes).hexdigest(),
                         "runtime/gitea changed: publish it and record the new digest")
        self.assertIn('org.nethserver.images=${postgres_image} ${gitea_runtime_image}', build)

    def test_timer_runs_every_minute(self):
        timer = (UNITS / "gitea-sso-revoke.timer").read_text()
        self.assertIn("OnUnitActiveSec=1min", timer)


class DomainFixationTests(unittest.TestCase):
    def test_backend_refuses_another_account_domain_after_the_first_configuration(self):
        agent = ModeAgent()
        configure(agent, {"mode": "sso", "domain": "original.test"})
        with self.assertRaisesRegex(AssertionError, "account domain is fixed"):
            configure(agent, {"domain": "replacement.test"})
        self.assertEqual(agent.files["gitea-sso.env"]["GITEA_SSO_DOMAIN"], "original.test")
        configure(agent, {"domain": "ORIGINAL.test"})  # same domain, other case: accepted
        configure(agent, {})  # restore/clone requests carry no domain

    def test_the_ad_domain_is_fixed_as_well(self):
        agent = ModeAgent()
        configure(agent, {"mode": "ad", "domain": "ad.test"})
        with self.assertRaisesRegex(AssertionError, "account domain is fixed"):
            configure(agent, {"domain": "other.test"})


if __name__ == "__main__":
    unittest.main()
