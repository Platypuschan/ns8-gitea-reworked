"""Narrow offline contracts for real central-MFA CI (never launch containers)."""
from pathlib import Path
import json
import os
import re
import subprocess
import sys
import tempfile
import textwrap
import unittest

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / '.github/workflows/test-central-mfa.yml'


def inline_python(step_name):
    """Exercise the workflow's actual embedded program, not a second validator."""
    step = WORKFLOW.read_text().split(f'      - name: {step_name}\n', 1)[1]
    step = step.split('\n      - name:', 1)[0]
    return textwrap.dedent(step.split("python3 - <<'PY'\n", 1)[1].split('\n          PY', 1)[0])


class CentralMfaCi(unittest.TestCase):
    def test_validate_installs_and_requires_real_restic_before_backup_discovery(self):
        text = (ROOT / '.github/workflows/validate.yml').read_text()
        discovery = "python3 -m unittest discover -s tests -p 'test_*.py' -v"
        self.assertIn('sudo apt-get install -y restic', text)
        self.assertIn('restic version', text)
        self.assertIn('RESTIC_BINARY: /usr/bin/restic', text)
        self.assertLess(text.index('restic version'), text.index(discovery))


    def test_combined_job_uses_pinned_sibling_recipe_and_real_runners(self):
        path = ROOT / '.github/workflows/test-central-mfa.yml'
        self.assertTrue(path.is_file(), 'combined real central-MFA workflow is missing')
        text = path.read_text()
        for required in (
            'push:', 'pull_request:', 'workflow_dispatch:', 'contents: read',
            'repository: Platypuschan/ns8-idp-reworked',
            'ref: ${{ steps.idp-ref.outputs.sha }}',
            'path: ns8-idp-reworked', 'path: ns8-gitea-reworked',
            'persist-credentials: false', 'timeout-minutes:',
            'sudo apt-get install -y podman passt python3-requests',
            'working-directory: ns8-idp-reworked',
            'podman build --file keycloak-providers/Containerfile',
            '--tag "$IDP_IMAGE" keycloak-providers',
            'working-directory: ns8-gitea-reworked',
            'python3 tests/central_mfa_e2e.py --evidence',
            '--accept-native-manual-link-risk',
            'python3 tests/native_gitea_central.py --evidence',
            'PYTHONPATH: imageroot/bin',
        ):
            with self.subTest(required=required):
                self.assertIn(required, text)
        for forbidden in ('continue-on-error', 'sysctl', 'pull_request_target',
                          'packages: write', 'contents: write', 'podman push',
                          'buildah push', 'publish-images', 'secrets.'):
            self.assertNotIn(forbidden, text)


    def test_ref_validator_rejects_mutable_malformed_and_placeholder_refs(self):
        script = inline_python('Read immutable IdP reference')
        valid = 'abcdef0123456789' * 2 + 'abcdef01'
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            ref = base / 'tests/central_mfa_e2e/idp-ref.txt'
            ref.parent.mkdir(parents=True)
            output = base / 'output'
            for value in (None, '', 'main', 'latest', 'TODO', '0' * 40,
                          valid.upper(), valid[:-1], valid + '0',
                          ' ' + valid, valid + '\nsha=main', valid + '\n\n',
                          valid, valid + '\n'):
                with self.subTest(value=value):
                    if value is not None:
                        ref.write_text(value)
                    output.write_text('')
                    result = subprocess.run([sys.executable, '-c', script], cwd=base,
                        env=os.environ | {'GITHUB_OUTPUT': str(output)}, capture_output=True, text=True)
                    if value in (valid, valid + '\n'):
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertEqual(output.read_text(), f'sha={valid}\n')
                    else:
                        self.assertNotEqual(result.returncode, 0, 'unsafe ref accepted')
                        self.assertEqual(output.read_text(), '')

    def test_checked_in_idp_ref_is_an_immutable_lowercase_commit(self):
        ref = ROOT / 'tests/central_mfa_e2e/idp-ref.txt'
        self.assertTrue(ref.is_file(), 'PARENT GATE: commit IdP and write actual SHA to idp-ref.txt')
        value = ref.read_text()
        self.assertRegex(value, r'\A[0-9a-f]{40}\n?\Z')
        self.assertNotEqual(value.rstrip('\n'), '0' * 40)


    def test_summary_retains_failures_but_exports_only_public_allowlist(self):
        text = WORKFLOW.read_text()
        self.assertIn('      - name: Sanitize evidence and write job summary\n', text)
        script = inline_python('Sanitize evidence and write job summary')
        rows = [
            {'case': 'positive control', 'passed': True, 'token': 'PRIVATE-CREDENTIAL'},
            {'case': 'username collision manual linking cannot bypass password gate',
             'passed': False, 'confirmed_native_manual_link': True,
             'observed_identity': {'private': 'PRIVATE-FIXTURE-DATA'}},
        ]
        summary = dict(assertions=2, passed=1, failed=1, accepted_risk=1,
                       unaccepted_failures=0, cleanup_verified=True,
                       accept_native_manual_link_risk=True, secret='PRIVATE-CREDENTIAL')
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            raw = base / 'central-mfa/combined'
            raw.mkdir(parents=True)
            for name, value in (('results', rows), ('summary', summary),
                                ('cleanup', {'verified_absent': True, 'owned_resources': ['PRIVATE-FIXTURE-DATA'], 'remaining': []})):
                (raw / f'{name}.json').write_text(json.dumps(value))
            (raw / 'gitea.log').write_text('PRIVATE-CREDENTIAL')
            job = base / 'job-summary'
            result = subprocess.run([sys.executable, '-c', script], cwd=ROOT,
                env=os.environ | {'RUNNER_TEMP': directory, 'GITHUB_STEP_SUMMARY': str(job)},
                capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            public = base / 'central-mfa-public'
            self.assertEqual({p.name for p in public.iterdir()}, {'summary.json', 'results.json', 'cleanup.json'})
            exported = '\n'.join(p.read_text() for p in public.iterdir()) + job.read_text()
            self.assertNotIn('PRIVATE-', exported)
            self.assertIn('accepted', job.read_text().lower())
            self.assertIn('private known users', job.read_text())
            self.assertEqual(json.loads((public / 'summary.json').read_text())['failed'], 1)
            self.assertEqual(json.loads((public / 'summary.json').read_text())['accepted_risk'], 1)
            # Missing/contradictory output or cleanup must never turn into green.
            for changed in ({'unaccepted_failures': 1}, {'assertions': 0}, {'cleanup_verified': False}):
                (raw / 'summary.json').write_text(json.dumps(summary | changed))
                result = subprocess.run([sys.executable, '-c', script], cwd=ROOT,
                    env=os.environ | {'RUNNER_TEMP': directory, 'GITHUB_STEP_SUMMARY': str(job)},
                    capture_output=True, text=True)
                self.assertNotEqual(result.returncode, 0)
        upload = text.split('      - name: Upload sanitized evidence\n', 1)[1]
        self.assertIn('if: always()', upload)
        self.assertIn('path: ${{ runner.temp }}/central-mfa-public/*.json', upload)
        self.assertNotIn('central-mfa/**', upload)


    def test_ui_glob_discovers_real_cjs_suite_after_immutable_install(self):
        text = (ROOT / '.github/workflows/validate.yml').read_text()
        invocation = 'node --test tests/*.test.cjs'
        self.assertIn(invocation, text)
        self.assertLess(text.index('yarn install --immutable'), text.index(invocation))
        self.assertIn('working-directory: ui', text.split(invocation, 1)[1])
        files = list((ROOT / 'ui/tests').glob('*.test.cjs'))
        self.assertGreater(len(files), 0, 'UI glob would discover zero suites')
        self.assertTrue(any(re.search(r'\btest\s*\(', p.read_text()) for p in files))
        self.assertEqual(json.loads((ROOT / 'ui/package.json').read_text())['scripts']['test:unit'], invocation)

    def test_native_fixture_is_explicit_manual_opt_in_with_production_import_path(self):
        text = WORKFLOW.read_text()
        self.assertRegex(text, r'native_gitea:\n(?:[^\n]*\n)*?        type: boolean\n        default: false')
        step = text.split('      - name: Optional native Gitea backend fixture\n', 1)[1].split('\n      - name:', 1)[0]
        self.assertIn("if: ${{ github.event_name == 'workflow_dispatch' && inputs.native_gitea }}", step)
        self.assertIn('python3 tests/native_gitea_central.py --evidence', step)
        self.assertIn('working-directory: ns8-gitea-reworked', step)
        self.assertIn('PYTHONPATH: imageroot/bin', text)
        self.assertTrue((ROOT / 'tests/native_gitea_central.py').is_file())

    def test_runtime_tag_is_taken_from_actual_combined_runner_without_importing_it(self):
        script = inline_python('Select runner runtime image')
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'environment'
            result = subprocess.run([sys.executable, '-c', script], cwd=ROOT,
                env=os.environ | {'GITHUB_ENV': str(output)}, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertRegex(output.read_text(), r'\AIDP_IMAGE=localhost/[^\n]+\n\Z')
        text = WORKFLOW.read_text()
        self.assertIn('test "$(git rev-parse HEAD)" = "$EXPECTED_IDP_SHA"', text)
        self.assertIn('EXPECTED_IDP_SHA: ${{ steps.idp-ref.outputs.sha }}', text)
        self.assertLess(text.index('Build optimized IdP runtime'), text.index('Run combined real central MFA'))


    def test_job_deadline_leaves_cleanup_margin_for_all_opted_in_steps(self):
        deadlines = [int(value) for value in re.findall(r'timeout-minutes: (\d+)', WORKFLOW.read_text())]
        self.assertGreaterEqual(deadlines[0], sum(deadlines[1:]) + 5)
        self.assertLessEqual(deadlines[0], 60)


if __name__ == '__main__':
    unittest.main()
