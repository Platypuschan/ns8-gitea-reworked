import contextlib
import io
import json
import os
import runpy
import stat
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
CREATE_SCRIPT = ROOT / "imageroot/actions/create-module/10configure_environment_vars"
CONFIGURE_SCRIPT = ROOT / "imageroot/actions/configure-module/10configure_environment_vars"
SMARTHOST_SCRIPT = ROOT / "imageroot/bin/discover-smarthost"
DOMAIN_EVENT_SCRIPT = ROOT / "imageroot/events/user-domain-changed/10reconcile_auth"
RESTORE_SCRIPT = ROOT / "imageroot/actions/restore-module/40restore_database"
RESTORE_RECONCILE_SCRIPT = (
    ROOT / "imageroot/actions/restore-module/90reconcile_auth"
)
UPDATE_RECONCILE_SCRIPT = ROOT / "imageroot/update-module.d/30reconcile_auth"
BUILD_SCRIPT = ROOT / "build-images.sh"


class FakeAgent(types.ModuleType):
    def __init__(self):
        super().__init__("agent")
        self.files = {}
        self.environment = {}
        self.bound_domains = []
        self.module_images = {
            "idp-reworked1": "ghcr.io/platypuschan/idp-reworked:0.1.1",
            "other1": "ghcr.io/nethserver/other:1.0.0",
        }
        self.smtp = {"enabled": False}

    def redis_connect(self, use_replica=False):
        agent = self

        class Redis:
            def hget(self, key, field):
                return agent.module_images.get(key.split("/")[1])

        return Redis()

    def get_smarthost_settings(self, rdb):
        return self.smtp

    @staticmethod
    def assert_exp(expression, message=""):
        if not expression:
            raise AssertionError(message)

    def read_envfile(self, path):
        if path not in self.files:
            raise FileNotFoundError(path)
        return dict(self.files[path])

    def write_envfile(self, path, values):
        self.files[path] = dict(values)
        Path(path).write_text(
            "".join(f"{key}={value}\n" for key, value in values.items()),
            encoding="utf-8",
        )

    def set_env(self, name, value):
        self.environment[name] = value

    def bind_user_domains(self, domains, check=False):
        self.bound_domains.append((list(domains), check))
        return True


@contextlib.contextmanager
def isolated_state(fake_agent, environment, stdin=""):
    previous_directory = os.getcwd()
    with tempfile.TemporaryDirectory() as directory:
        with (
            # In-process fixture executes repository scripts as the installation.
            # Native agent.service always supplies AGENT_INSTALL_DIR.
            mock.patch.dict(os.environ, {"AGENT_INSTALL_DIR": str(ROOT / "imageroot")} | environment, clear=True),
            mock.patch.dict(sys.modules, {"agent": fake_agent}),
            mock.patch.object(sys, "stdin", io.StringIO(stdin)),
        ):
            os.chdir(directory)
            try:
                yield Path(directory)
            finally:
                os.chdir(previous_directory)


class PortAllocationTests(unittest.TestCase):
    def test_new_instance_uses_two_distinct_allocated_ports(self):
        agent = FakeAgent()
        with isolated_state(agent, {"TCP_PORTS": "20000,20001"}, "{}") as state:
            runpy.run_path(str(CREATE_SCRIPT), run_name="__main__")

            self.assertEqual(agent.environment["SSH_TCP_PORT"], "20001")
            database = agent.files["database.env"]
            gitea_database = agent.files["gitea-db.env"]
            self.assertRegex(database["POSTGRES_PASSWORD"], r"^[0-9a-f]{64}$")
            self.assertEqual(
                gitea_database["GITEA__database__PASSWD"],
                database["POSTGRES_PASSWORD"],
            )
            self.assertEqual(
                gitea_database["GITEA__database__HOST"],
                "127.0.0.1:5432",
            )
            self.assertEqual(
                stat.S_IMODE((state / "database.env").stat().st_mode),
                0o600,
            )
            self.assertEqual(
                stat.S_IMODE((state / "gitea-db.env").stat().st_mode),
                0o600,
            )
            self.assertEqual(
                agent.files["gitea-mode.env"],
                {"GITEA_MODE": "pending"},
            )
            self.assertEqual(
                stat.S_IMODE((state / "gitea-mode.env").stat().st_mode),
                0o600,
            )

    def test_mail_sender_rejects_envfile_line_injection_before_writing(self):
        agent = FakeAgent()
        agent.files["gitea-mode.env"] = {"GITEA_MODE": "pending"}
        request = {
            "host": "git.example.test",
            "mode": "local",
            "mailer_from": "git@example.test\nGITEA_MODE=manual",
        }
        with isolated_state(agent, {"SSH_TCP_PORT": "25000"}, json.dumps(request)):
            with self.assertRaisesRegex(AssertionError, "valid email address"):
                runpy.run_path(str(CONFIGURE_SCRIPT), run_name="__main__")
        self.assertEqual(agent.files["gitea-mode.env"], {"GITEA_MODE": "pending"})
        self.assertNotIn("gitea.env", agent.files)

    def test_node_roles_are_combined_in_one_authorization(self):
        build_script = BUILD_SCRIPT.read_text(encoding="utf-8")
        self.assertIn("node:fwadm,portsadm", build_script)
        self.assertNotIn("node:fwadm node:portsadm", build_script)
        self.assertIn("cluster:accountconsumer", build_script)
        state_include = (ROOT / "imageroot/etc/state-include.conf").read_text(
            encoding="utf-8"
        )
        self.assertIn("state/gitea-mode.env", state_include)
        self.assertIn("state/gitea-recovery.env", state_include)


MAILER_DISABLED = {
    "GITEA__mailer__ENABLED": "false",
    "GITEA__mailer__FROM": "",
    "GITEA__mailer__PROTOCOL": "",
    "GITEA__mailer__SMTP_ADDR": "",
    "GITEA__mailer__SMTP_PORT": "",
    "GITEA__mailer__USER": "",
    "GITEA__mailer__PASSWD": "",
    "GITEA__mailer__FORCE_TRUST_SERVER_CERT": "false",
}
RELAY = {
    "enabled": True,
    "host": "relay.example.test",
    "port": 587,
    "username": "relayuser",
    "password": "secret",
    "encrypt_smtp": "starttls",
    "tls_verify": True,
}


class SmarthostTests(unittest.TestCase):
    def discover(self, agent):
        with isolated_state(agent, {"TRAEFIK_HOST": "git.example.test"}) as state:
            runpy.run_path(str(SMARTHOST_SCRIPT), run_name="__main__")
            mode = stat.S_IMODE((state / "smarthost.env").stat().st_mode)
        self.assertEqual(mode, 0o600)
        return agent.files["smarthost.env.tmp"]

    def test_opted_in_managed_instance_uses_smarthost_with_valid_sender(self):
        agent = FakeAgent()
        agent.smtp = dict(RELAY)
        agent.files["gitea-mode.env"] = {
            "GITEA_MODE": "local",
            "GITEA_MAIL_SMARTHOST": "true",
        }
        config = self.discover(agent)
        self.assertEqual(config["GITEA__mailer__ENABLED"], "true")
        self.assertEqual(config["GITEA__mailer__SMTP_ADDR"], "relay.example.test")
        self.assertEqual(config["GITEA__mailer__PASSWD"], "secret")
        self.assertEqual(config["GITEA__mailer__FROM"], "no-reply@git.example.test")

    def test_custom_sender_survives_mailer_discovery(self):
        agent = FakeAgent()
        agent.smtp = dict(RELAY, username="", password="")
        agent.files["gitea-mode.env"] = {
            "GITEA_MODE": "local",
            "GITEA_MAIL_SMARTHOST": "true",
            "GITEA_MAILER_FROM": "mail@example.test",
        }
        self.assertEqual(self.discover(agent)["GITEA__mailer__FROM"], "mail@example.test")

    def test_managed_mail_is_disabled_and_cleared_unless_opted_in(self):
        for setup in (
            {"GITEA_MODE": "local"},
            {"GITEA_MODE": "local", "GITEA_MAIL_SMARTHOST": "false"},
        ):
            with self.subTest(setup=setup):
                agent = FakeAgent()
                agent.smtp = dict(RELAY)
                agent.files["gitea-mode.env"] = setup
                self.assertEqual(self.discover(agent), MAILER_DISABLED)

    def test_missing_smarthost_disables_mail_after_restore(self):
        for smtp in ({"enabled": False}, dict(RELAY, host="")):
            with self.subTest(smtp=smtp):
                agent = FakeAgent()
                agent.smtp = smtp
                agent.files["gitea-mode.env"] = {
                    "GITEA_MODE": "local",
                    "GITEA_MAIL_SMARTHOST": "true",
                }
                self.assertEqual(self.discover(agent), MAILER_DISABLED)

    def test_unreadable_smarthost_settings_disable_mail(self):
        agent = FakeAgent()
        agent.files["gitea-mode.env"] = {
            "GITEA_MODE": "local",
            "GITEA_MAIL_SMARTHOST": "true",
        }
        with mock.patch.object(agent, "redis_connect", side_effect=OSError("down")):
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(self.discover(agent), MAILER_DISABLED)

    def test_manual_and_pending_modes_leave_the_mailer_to_gitea(self):
        for mode in ("manual", "pending"):
            with self.subTest(mode=mode):
                agent = FakeAgent()
                agent.smtp = dict(RELAY)
                agent.files["gitea-mode.env"] = {
                    "GITEA_MODE": mode,
                    "GITEA_MAIL_SMARTHOST": "true",
                }
                self.assertEqual(self.discover(agent), {})

    def configure(self, agent, request):
        request = {"host": "git.example.test", "http2https": True, "lets_encrypt": False} | request
        with isolated_state(agent, {"SSH_TCP_PORT": "25000"}, json.dumps(request)):
            runpy.run_path(str(CONFIGURE_SCRIPT), run_name="__main__")
        return agent.files["gitea-mode.env"]

    def test_smarthost_event_restarts_only_opted_in_instances(self):
        source = (ROOT / "imageroot/events/smarthost-changed/10reload_services").read_text(
            encoding="utf-8"
        )
        self.assertIn("GITEA_MAIL_SMARTHOST=true", source)


class BackupRestoreTests(unittest.TestCase):
    def test_update_and_restore_wait_for_authentication_reconciliation(self):
        for script in (UPDATE_RECONCILE_SCRIPT, RESTORE_RECONCILE_SCRIPT):
            with self.subTest(script=script):
                source = script.read_text(encoding="utf-8")
                self.assertIn("set -Eeuo pipefail", source)
                self.assertRegex(source, r"(?m)^reconcile-gitea-auth$")

    def test_postgres_user_can_read_restore_init_script(self):
        with tempfile.TemporaryDirectory() as directory:
            state = Path(directory)
            mock_bin = state / "bin"
            mock_bin.mkdir()
            (state / "gitea.pg_dump").write_bytes(b"valid custom archive")

            podman = mock_bin / "podman"
            podman.write_text(
                """#!/bin/bash
set -Eeuo pipefail
if [[ "$*" == *"pg_restore --list"* ]]; then
    exit 0
fi
test "$(stat -c '%a' restore)" = "755"
test "$(stat -c '%a' restore/gitea_restore.sh)" = "644"
grep -q "pg_restore" restore/gitea_restore.sh
cat >/dev/null
""",
                encoding="utf-8",
            )
            podman.chmod(0o755)

            environment = os.environ.copy()
            environment.update(
                {
                    "PATH": f"{mock_bin}:{environment['PATH']}",
                    "POSTGRES_IMAGE": "postgres:test",
                }
            )
            subprocess.run(
                ["bash", str(RESTORE_SCRIPT)],
                cwd=state,
                env=environment,
                check=True,
            )

            self.assertFalse((state / "gitea.pg_dump").exists())
            self.assertFalse((state / "restore").exists())


if __name__ == "__main__":
    unittest.main()
