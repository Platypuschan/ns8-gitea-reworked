"""Do not ship the central-auth view without running its behavior tests."""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


class CentralAuthUiCi(unittest.TestCase):
    def test_ui_behavior_suite_runs_after_immutable_install(self):
        text = (ROOT / '.github/workflows/validate.yml').read_text()
        invocation = 'node --test tests/*.test.cjs'
        self.assertIn(invocation, text)
        self.assertLess(text.index('yarn install --immutable'), text.index(invocation))
        self.assertTrue(list((ROOT / 'ui/tests').glob('*.test.cjs')))


if __name__ == '__main__':
    unittest.main()
