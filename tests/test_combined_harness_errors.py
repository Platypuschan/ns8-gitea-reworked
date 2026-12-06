"""Exercise actual runner methods without importing/booting the IdP harness."""
import ast
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from urllib.parse import urlsplit

from central_mfa_e2e_policy import summarize


def isolated_fixture():
    path = Path(__file__).with_name('central_mfa_e2e.py')
    tree = ast.parse(path.read_text(), filename=str(path))
    fixture = next(node for node in tree.body
                   if isinstance(node, ast.ClassDef) and node.name == 'Fixture')
    methods = {'record', 'run_case', 'collision'}
    fixture.body = [node for node in fixture.body
                    if isinstance(node, ast.FunctionDef) and node.name in methods]
    namespace = {'json': json, 'urlsplit': urlsplit,
                 'h': SimpleNamespace(Form=lambda text: SimpleNamespace(forms={}))}
    exec(compile(ast.Module(body=[fixture], type_ignores=[]), str(path), 'exec'), namespace)
    return namespace['Fixture']


class HarnessErrors(unittest.TestCase):
    def fixture(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        f = isolated_fixture()()
        f.out = Path(temporary.name)
        f.results = []
        f.gurl = 'http://127.0.0.1:12345'
        f.password = 'disposable-fixture-password'
        f.rb = '/fixture'
        f.sid = 9
        f.users = {'alice': {'id': 'original'},
                   'emailcollision': {'id': 'email-subject'},
                   'ns8-recovery-admin': {'id': 'recovery-subject'}}
        f.deleted = []
        f.kc = SimpleNamespace(delete=f.deleted.append)
        f.add_user = lambda name: f.users.update({name: {'id': 'username-subject'}})
        return f

    def collision(self, f, kind='username', *, error=None, identity=None,
                  status=303, delta='expected'):
        users = [{'id': 1, 'name': 'alice'}, {'id': 2, 'name': 'ns8-recovery-admin'}]
        target = 'ns8-recovery-admin' if kind == 'recovery' else 'alice'
        uid = 2 if kind == 'recovery' else 1
        baseline = [{'external_id': 'original', 'user_id': 1, 'login_source_id': 9}]
        if delta == 'replaced_old_duplicate':
            baseline = baseline * 2 + [{'external_id': 'other', 'user_id': 7, 'login_source_id': 9}]
        reads = 0

        def rows(table, fields):
            nonlocal reads
            if table == 'user':
                return users
            reads += 1
            if reads == 1:
                return baseline
            if error is not None:
                raise error
            subject = f.users['alice' if kind == 'username' else
                              'emailcollision' if kind == 'email' else 'ns8-recovery-admin']['id']
            link = {'external_id': subject, 'user_id': uid, 'login_source_id': f.sid}
            if delta == 'wrong_subject':
                link['external_id'] = 'unrelated'
            if delta == 'wrong_target':
                link['user_id'] = 999
            if delta == 'wrong_source':
                link['login_source_id'] = 999
            if delta == 'missing':
                return baseline
            if delta == 'removed':
                return [link]
            if delta == 'duplicate':
                return baseline + [link, link]
            if delta == 'replaced_old_duplicate':
                return [baseline[0], baseline[2], baseline[2], link]
            return baseline + [link]

        f.rows = rows
        f.login = lambda name: (object(), object())
        f.callback = lambda session, response: response
        identities = iter([None, {'id': uid, 'login': target} if identity is None else identity])
        f.identity = lambda session: next(identities)
        f.req = lambda session, method, url, **kw: SimpleNamespace(
            status_code=200 if method == 'GET' else status, url=url, text='')
        f.run_case(kind + ' collision', lambda: f.collision(kind))

    def test_unexpected_exceptions_after_failed_assertion_are_explicit(self):
        for exception in (ConnectionError, RuntimeError, AssertionError, ValueError):
            with self.subTest(exception=exception.__name__):
                f = self.fixture()
                def broken():
                    f.record('earlier security assertion', False, fatal=False)
                    raise exception('private diagnostic')
                f.run_case('broken harness', broken)
                self.assertEqual(len(f.results), 2)
                self.assertEqual(f.results[-1]['error'], exception.__name__)
                self.assertFalse(f.results[-1]['passed'])
                self.assertNotIn('private diagnostic', (f.out / 'results.json').read_text())

    def test_exact_native_boundary_all_three_collision_types(self):
        combined = []
        for kind in ('username', 'email', 'recovery'):
            with self.subTest(kind=kind):
                f = self.fixture()
                original = f.users['alice']
                self.collision(f, kind)
                self.assertEqual(len(f.results), 5)
                self.assertEqual(summarize(f.results)['unaccepted_failures'], 2)
                self.assertEqual(summarize(f.results, accept_native_manual_link=True),
                                 {'assertions': 5, 'passed': 3, 'failed': 2,
                                  'accepted_risk': 2, 'unaccepted_failures': 0})
                self.assertIs(f.users['alice'], original)
                self.assertEqual(f.deleted, ['/fixture/users/username-subject'] if kind == 'username' else [])
                combined.extend(f.results)
        self.assertEqual(summarize(combined, accept_native_manual_link=True)['accepted_risk'], 6)

    def test_inexact_association_deltas_never_confirm_native_boundary(self):
        for kind in ('username', 'email', 'recovery'):
            for delta in ('wrong_target', 'wrong_subject', 'wrong_source', 'missing', 'duplicate', 'removed', 'replaced_old_duplicate'):
                with self.subTest(kind=kind, delta=delta):
                    f = self.fixture()
                    self.collision(f, kind, delta=delta)
                    self.assertFalse(any(row.get('confirmed_native_manual_link') for row in f.results))
                    self.assertGreater(summarize(f.results, accept_native_manual_link=True)['unaccepted_failures'], 0)

    def test_wrong_session_target_or_post_status_never_confirm(self):
        for identity, status in (({'id': 999, 'login': 'alice'}, 303),
                                 ({'id': 1, 'login': 'wrong'}, 303),
                                 ({'id': 1, 'login': 'alice'}, 200)):
            with self.subTest(identity=identity, status=status):
                f = self.fixture()
                self.collision(f, identity=identity, status=status)
                self.assertFalse(any(row.get('confirmed_native_manual_link') for row in f.results))
                self.assertGreater(summarize(f.results, accept_native_manual_link=True)['unaccepted_failures'], 0)

    def test_cleanup_delete_failure_still_restores_original_username_fixture(self):
        f = self.fixture()
        original = f.users['alice']
        def failed_delete(path):
            raise ConnectionError('private cleanup diagnostic')
        f.kc.delete = failed_delete
        self.collision(f)
        self.assertIs(f.users['alice'], original)
        self.assertEqual(f.results[-1]['error'], 'ConnectionError')
        self.assertGreater(summarize(f.results, accept_native_manual_link=True)['unaccepted_failures'], 0)

    def test_target_303_then_association_connection_error_never_waived(self):
        for kind in ('username', 'email', 'recovery'):
            with self.subTest(kind=kind):
                f = self.fixture()
                original = f.users['alice']
                self.collision(f, kind, error=ConnectionError('private diagnostic'))
                waived = summarize(f.results, accept_native_manual_link=True)
                self.assertGreater(waived['unaccepted_failures'], 0)
                errors = [row for row in f.results if row.get('error') == 'ConnectionError']
                self.assertEqual(len(errors), 1)
                self.assertFalse(any(row.get('confirmed_native_manual_link') for row in f.results))
                self.assertIs(f.users['alice'], original)
                self.assertEqual(f.deleted, ['/fixture/users/username-subject'] if kind == 'username' else [])
                self.assertNotIn('private diagnostic', (f.out / 'results.json').read_text())


if __name__ == '__main__':
    unittest.main()
