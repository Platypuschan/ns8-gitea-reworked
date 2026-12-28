"""Exercise the module packager without a real builder, then inspect its input."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


class PackagingSources(unittest.TestCase):
    def test_local_bytecode_is_never_an_executable_package_input(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            shutil.copy2(ROOT / 'build-images.sh', root / 'build-images.sh')
            (root / 'imageroot/__pycache__').mkdir(parents=True)
            (root / 'imageroot/source.py').write_text('pass\n')
            (root / 'imageroot/__pycache__/source.cpython-313.pyc').write_bytes(b'stale-cache')
            (root / 'imageroot/source.pyo').write_bytes(b'stale-optimized')
            (root / 'ui/dist').mkdir(parents=True)
            (root / 'ui/dist/index.html').write_text('fixture')
            bindir = root / 'bin'
            bindir.mkdir()
            builder = bindir / 'buildah'
            builder.write_text('#!' + sys.executable + '\n' + '''import json, os, sys, tarfile
from pathlib import Path
args = sys.argv[1:]
if args[0] == 'from':
    print('fixture-builder')
elif args[0] == 'add' and args[-1] == '/imageroot':
    source = Path(args[-2])
    if source.is_dir():
        files = sorted(str(p.relative_to(source)) for p in source.rglob('*') if p.is_file())
    else:
        with tarfile.open(source) as archive:
            files = sorted(p.name.removeprefix('./') for p in archive if p.isfile())
    Path(os.environ['PACKAGE_INPUT_REPORT']).write_text(json.dumps(files))
''')
            builder.chmod(0o755)
            report = root / 'inputs.json'
            env = dict(os.environ, PATH=str(bindir) + os.pathsep + os.environ['PATH'],
                       PACKAGE_INPUT_REPORT=str(report), CI='', REPOBASE='localhost/fixture')
            result = subprocess.run(['bash', 'build-images.sh'], cwd=root, env=env,
                                    capture_output=True, timeout=30)
            self.assertEqual(result.returncode, 0, 'packaging harness failed')
            self.assertEqual(json.loads(report.read_text()), ['source.py'])


class RuntimeHarnessPins(unittest.TestCase):
    """The opt-in runtime acceptance must run the images the module ships, not whatever a tag points to."""

    def test_the_harness_images_are_digest_pinned_and_match_the_build(self):
        import re
        stack = (ROOT / "tests/runtime/stack.py").read_text()
        build = (ROOT / "build-images.sh").read_text()
        gitea = re.search(r'GITEA_IMAGE = os\.environ\.get\(.GITEA_TEST_IMAGE., .([^\']+)\'', stack).group(1)
        self.assertRegex(gitea, r"@sha256:[0-9a-f]{64}$")
        self.assertIn(gitea, build, "harness Gitea image equals the one build-images.sh ships")
        pg = re.search(r"GITEA_TEST_PG_IMAGE', '([^']+)'", stack).group(1)
        self.assertRegex(pg, r"@sha256:[0-9a-f]{64}$")
        self.assertIn(pg, build, "harness PostgreSQL image equals the one build-images.sh ships")
        kc = re.search(r"GITEA_TEST_KC_IMAGE', '([^']+)'", stack).group(1)
        self.assertRegex(kc, r"@sha256:[0-9a-f]{64}$")
