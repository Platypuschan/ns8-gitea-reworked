"""Update from versions up to 0.5.2: the old switches become one fixed mode."""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "imageroot/update-module.d/05migrate_mode"
ADAPTER = (
    "import json\nfrom pathlib import Path\n"
    "def read_envfile(p):\n    return json.loads(Path(p).read_text())\n"
    "def write_envfile(p, v):\n    Path(p).write_text(json.dumps(v))\n"
)


class MigrateModeTests(unittest.TestCase):
    def run_migration(self, files):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        if True:
            base = Path(tmp.name)
            (base / "pypkg").mkdir()
            (base / "pypkg/agent.py").write_text(ADAPTER)
            state = base / "state"
            (state / "ssh-audit").mkdir(parents=True)
            for name, values in files.items():
                (state / name).write_text(json.dumps(values))
            (base / "bin").mkdir()
            (base / "bin/gitea_ssh_audit.py").write_text("x")
            result = subprocess.run(
                [sys.executable, "-s", str(SCRIPT)], cwd=state, text=True, capture_output=True,
                env={"PATH": os.environ["PATH"], "PYTHONPATH": str(base / "pypkg")},
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            mode = json.loads((state / "gitea-mode.env").read_text())
            return mode, state, base

    def test_old_switches_map_to_one_mode(self):
        cases = [
            ({"GITEA_SETUP_MODE": "manual"}, {}, {}, "manual"),
            ({"GITEA_SETUP_MODE": "pending"}, {}, {}, "pending"),
            ({"GITEA_SETUP_MODE": "managed"}, {}, {}, "local"),
            ({"GITEA_SETUP_MODE": "managed"},
             {"GITEA_AUTH_ENABLED": "true", "GITEA_AUTH_DOMAIN": "ad.test"}, {}, "ad"),
            ({"GITEA_SETUP_MODE": "managed"}, {},
             {"GITEA_SSO_ENABLED": "true", "GITEA_SSO_DOMAIN": "ad.test"}, "sso"),
            ({"GITEA_SETUP_MODE": "managed"},
             {"GITEA_AUTH_ENABLED": "true", "GITEA_AUTH_DOMAIN": "ad.test"},
             {"GITEA_SSO_ENABLED": "true", "GITEA_SSO_DOMAIN": "ad.test"}, "sso"),
        ]
        for setup, auth, sso, expected in cases:
            with self.subTest(expected=expected, auth=bool(auth), sso=bool(sso)):
                mode, state, base = self.run_migration(
                    {"gitea-setup.env": setup | {"GITEA_MAIL_SMARTHOST": "true"},
                     "gitea-auth.env": auth, "gitea-sso.env": sso, "gitea.env": {}}
                )
                self.assertEqual(mode["GITEA_MODE"], expected)
                self.assertEqual(mode["GITEA_MAIL_SMARTHOST"], "true")
                self.assertFalse((state / "gitea-setup.env").exists())
                self.assertFalse((state / "ssh-audit").exists())
                self.assertFalse((base / "bin/gitea_ssh_audit.py").exists())
                sso_env = json.loads((state / "gitea-sso.env").read_text())
                self.assertNotIn("GITEA_SSO_ENABLED", sso_env)
                self.assertNotIn("GITEA_SSO_IDP_MODULE", sso_env)
                gitea = json.loads((state / "gitea.env").read_text())
                self.assertEqual(
                    gitea.get("GITEA__cron_0X2E_sync_external_users__ENABLED"),
                    "true" if expected == "ad" else None,
                )

    def test_second_run_keeps_the_mode(self):
        mode, state, base = self.run_migration(
            {"gitea-setup.env": {"GITEA_SETUP_MODE": "manual"}}
        )
        (state / "gitea-setup.env").write_text(json.dumps({"GITEA_SETUP_MODE": "managed"}))
        subprocess.run([sys.executable, "-s", str(SCRIPT)], cwd=state, check=True,
                       env={"PATH": os.environ["PATH"], "PYTHONPATH": str(base / "pypkg")})
        self.assertEqual(json.loads((state / "gitea-mode.env").read_text())["GITEA_MODE"], "manual")

    def test_direct_jump_from_a_central_mfa_state_is_refused_before_any_change(self):
        for files in (
            {"gitea-setup.env": {"GITEA_SETUP_MODE": "managed", "GITEA_CENTRAL_AUTH": "idp_mfa"}},
            {"gitea-setup.env": {"GITEA_SETUP_MODE": "managed"}, "gitea-central-state.json": {}},
            {"gitea-setup.env": {"GITEA_SETUP_MODE": "managed"}, "gitea-automation.json": {"name": "x"}},
            {"gitea-setup.env": {"GITEA_SETUP_MODE": "managed"},
             "gitea.env": {"GITEA__service__ENABLE_BASIC_AUTHENTICATION": "false"}},
        ):
            with self.subTest(files=list(files)):
                with tempfile.TemporaryDirectory() as tmp:
                    base = Path(tmp)
                    (base / "pypkg").mkdir()
                    (base / "pypkg/agent.py").write_text(ADAPTER)
                    state = base / "state"
                    state.mkdir()
                    for name, values in files.items():
                        (state / name).write_text(json.dumps(values))
                    result = subprocess.run(
                        [sys.executable, "-s", str(SCRIPT)], cwd=state, text=True, capture_output=True,
                        env={"PATH": os.environ["PATH"], "PYTHONPATH": str(base / "pypkg")},
                    )
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("Update to release 0.5.2 first", result.stderr)
                    self.assertFalse((state / "gitea-mode.env").exists())


if __name__ == "__main__":
    unittest.main()
