"""An explicit owner waiver must not turn unrelated failures green."""
import importlib.util
from pathlib import Path
import unittest


class AcceptedRiskPolicy(unittest.TestCase):
    def test_only_exact_confirmed_native_boundary_is_accepted_explicitly(self):
        path = Path(__file__).with_name('central_mfa_e2e_policy.py')
        self.assertTrue(path.exists(), 'Explicit accepted-risk classification is missing')
        spec = importlib.util.spec_from_file_location('combined_risk_policy', path)
        assert spec is not None and spec.loader is not None
        policy = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(policy)
        known = {'case': 'username collision manual linking cannot bypass password gate',
                 'passed': False, 'confirmed_native_manual_link': True}
        unrelated = {'case': 'wrong password creates no session', 'passed': False,
                     'confirmed_native_manual_link': True}
        successful = {'case': 'positive exact existing identity', 'passed': True}
        original = dict(known)
        strict = policy.summarize([successful, known, unrelated])
        self.assertEqual((strict['passed'], strict['failed'], strict['accepted_risk'],
                          strict['unaccepted_failures']), (1, 2, 0, 2))
        waived = policy.summarize([successful, known, unrelated], accept_native_manual_link=True)
        self.assertEqual((waived['passed'], waived['failed'], waived['accepted_risk'],
                          waived['unaccepted_failures']), (1, 2, 1, 1))
        self.assertEqual(known, original, 'Never rewrite a failed assertion as passed')
        for marker in (False, None, 'true', 1):
            row = dict(known, confirmed_native_manual_link=marker)
            self.assertEqual(policy.summarize([row], accept_native_manual_link=True)
                             ['unaccepted_failures'], 1)
        for collision in ('username', 'email', 'recovery'):
            for suffix in ('manual linking cannot bypass password gate',
                           'preserves exact external associations'):
                row = dict(known, case=f'{collision} collision {suffix}')
                result = policy.summarize([row], accept_native_manual_link=True)
                self.assertEqual((result['accepted_risk'], result['unaccepted_failures']), (1, 0))


if __name__ == '__main__':
    unittest.main()
