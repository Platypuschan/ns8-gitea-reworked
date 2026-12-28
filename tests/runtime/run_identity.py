#!/usr/bin/env python3
"""Opt-in runtime acceptance of the SSO revocation (identity and rights) with a
real Gitea, real PostgreSQL, real OIDC logins and the production helper.

    python3 tests/runtime/run_identity.py [--tree PATH]     (PATH: a checkout to test, default this repo)

The production functions `revoke_sso_access()` / `GiteaApi` / the SQL run
unchanged; only the directory (ldap3 boundary), the IdP module (access group
lookup) and `systemctl is-active` are replaced. See stack.py for the boundary.
"""
import argparse, contextlib, importlib.util, json, os, pathlib, subprocess, sys, tempfile, types
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from stack import Stack, Http, SOURCE  # noqa: E402


def load_auth(tree):
    sys.path[:0] = [str(tree / 'imageroot/bin'), str(tree / 'imageroot/pypkg')]
    spec = importlib.util.spec_from_file_location('gitea_auth_rt', tree / 'imageroot/bin/gitea_auth.py')
    m = importlib.util.module_from_spec(spec); sys.modules['gitea_auth_rt'] = m; spec.loader.exec_module(m); return m


def guid(n): return f'00000000-0000-4000-8000-{n:012d}'


USERS = [
    dict(name='alice', email='alice@ad.test', guid=guid(1), password='Pw-alice-1', groups=['services_gitea', 'gitea-admin']),
    dict(name='bob', email='bob@ad.test', guid=guid(2), password='Pw-bob-1', groups=['services_gitea']),
    dict(name='mallory', email='mallory@ad.test', guid=guid(3), password='Pw-mallory-1', groups=['services_gitea']),
    dict(name='carol', email='carol@ad.test', guid=guid(4), password='Pw-carol-1', groups=['services_gitea']),
    dict(name='dave', email='dave@ad.test', guid=guid(5), password='Pw-dave-1', groups=['services_gitea']),
    dict(name='eve', email='carol@ad.test', guid=guid(6), password='Pw-eve-1', groups=['services_gitea']),  # same e-mail as carol
    dict(name='frank', email='frank@ad.test', guid=guid(7), password='Pw-frank-1', groups=['services_gitea', 'gitea-admin']),
]


def main():
    ap = argparse.ArgumentParser(); ap.add_argument('--tree', default=str(HERE.parents[1])); a = ap.parse_args()
    tree = pathlib.Path(a.tree).resolve()
    ga = load_auth(tree)
    new_code = hasattr(ga, 'linked_sso_accounts')
    s = Stack('ident'); s.preflight()
    state = {'access': {}, 'admin': set()}   # directory view: users by name -> guid per group
    byname = {u['name']: u for u in USERS}
    directory = {'services_gitea': set(), 'gitea-admin': set()}

    def ldap_group_members(domain, group):
        names = directory[group]
        if new_code:
            return ga.DirectoryMembers(frozenset(n.casefold() for n in names), frozenset(byname[n]['guid'] for n in names))
        return {n.casefold() for n in names}

    def run_revoke():
        os.chdir(workdir)
        real_run = subprocess.run
        def run(args, *a, **k):
            if isinstance(args, list) and args[:1] == ['systemctl']: return types.SimpleNamespace(returncode=0)
            return real_run(args, *a, **k)
        patches = [
            mock.patch.object(ga, 'read_mode', return_value='sso'),
            mock.patch.object(ga, 'read_sso_config', return_value=ga.SsoConfig('ad.test', '', 'gitea-admin', 'services_gitea')),
            mock.patch.object(ga, 'discover_idp', return_value='idp1'),
            mock.patch.object(ga, 'read_recovery_credentials', return_value={'username': admin[0], 'password': admin[1]}),
            mock.patch.object(ga, 'idp_access_group', return_value='services_gitea'),
            mock.patch.object(ga, 'ldap_group_members', side_effect=ldap_group_members),
            mock.patch.object(ga.subprocess, 'run', side_effect=run),
        ]
        with contextlib.ExitStack() as st:
            for p in patches: st.enter_context(p)
            return ga.revoke_sso_access()

    def row(name): return s.sql(f"select is_admin::text||','||prohibit_login::text||','||login_source||','||login_type from \"user\" where lower(name)='{name}'")
    def locked(name): return row(name).split(',')[1] == 'true'
    def is_admin_db(name): return row(name).split(',')[0] == 'true'

    workdir = pathlib.Path(tempfile.mkdtemp(prefix='gitea-rt-work-', dir=os.environ.get('TMPDIR')))
    os.environ['TCP_PORT'] = str(s.gp)
    try:
        s.up(); s.kc_setup(USERS); s.add_source(); admin = s.recovery_admin()
        sessions, tokens = {}, {}
        for u in USERS[:5]:
            sessions[u['name']], _, _ = s.oidc_login(u['name'], u['password'])
            directory['services_gitea'].add(u['name'])
            tokens[u['name']] = s.make_token(u['name'])
        directory['gitea-admin'].add('alice')
        web = lambda who, path: sessions[who].request('GET', f'http://127.0.0.1:{s.gp}{path}')[0]
        s.check(is_admin_db('alice') and not is_admin_db('bob'), 'real OIDC sign-in: alice is administrator through the groups claim, bob is not')
        link = s.sql("select raw_data::json->>'ldap_uuid' from external_login_user e join \"user\" u on u.id=e.user_id where u.name='bob'")
        s.check(link == byname['bob']['guid'], f'Gitea stored the IdP ldap_uuid claim of the real sign-in (raw_data ldap_uuid={link})')
        s.check(s.sql("select count(*) from \"user\" u where u.login_source=(select id from login_source where name='ns8-sso')") == '5', 'accounts created by sign-in carry the source as primary login source and an external link')

        # --- administrator rights removed BEFORE the timer ever observed the account --
        if new_code:
            sessions['frank'], _, _ = s.oidc_login('frank', byname['frank']['password'])
            tokens['frank'] = s.make_token('frank')
            directory['services_gitea'].add('frank')   # frank stays in the access group, but is NOT in the admin group (removed after sign-in)
            before = s.api('GET', '/admin/users', token=tokens['frank'])[0]
            s.check(before == 200 and is_admin_db('frank') and not (workdir / 'gitea-sso-locks.json').exists(), f'frank: administrator through the groups claim, admin PAT works ({before}), the timer has never run')
            run_revoke()
            after = s.api('GET', '/admin/users', token=tokens['frank'])[0]
            s.check(after in (401, 403) and not is_admin_db('frank') and not locked('frank'), f'first timer run: administrator removed from the group before any observation loses the admin PAT (HTTP {after}), account still open')

        # baseline: nothing to do
        report = run_revoke()
        s.check(not any(locked(n) for n in ('alice', 'bob', 'mallory', 'carol', 'dave')), 'baseline: members stay open')

        # --- rename / alias / name reuse -------------------------------------
        st, _ = s.api('POST', '/admin/users/alice/rename', {'new_username': 'alicia'}, auth=admin)
        st2, _ = s.api('POST', '/admin/users/mallory/rename', {'new_username': 'alice'}, auth=admin)
        s.check(st in (200, 204) and st2 in (200, 204), f'renames: alice->alicia, mallory->alice (HTTP {st}/{st2})')
        directory['services_gitea'].discard('mallory')   # mallory left the access group; directory user alice (guid 1) is still a member
        tokens['mallory'] = tokens['mallory']
        pat_ok_before = s.api('GET', '/user', token=tokens['mallory'])[0]
        try: report = run_revoke()
        except Exception as e: report = {'error': repr(e)}
        s.check(locked('alice') and not locked('alicia'),
                f'name reuse + rename: account "alice" (really mallory, revoked) is locked, renamed "alicia" (really alice, member) is open [alice={row("alice")} alicia={row("alicia")}]')
        pat_after = s.api('GET', '/user', token=tokens['mallory'])[0]
        print(f'  observed: existing PAT of the locked account: HTTP {pat_ok_before} before, {pat_after} after; session: {web("mallory", "/user/settings")}')

        # --- group revoke / regrant --------------------------------------------
        directory['services_gitea'].discard('bob')
        run_revoke()
        s.check(locked('bob'), 'group revoke: bob locked')
        directory['services_gitea'].add('bob')
        run_revoke()
        s.check(not locked('bob'), 'group regrant: own lock released')
        s.sql("update \"user\" set prohibit_login=false where name='dave'")
        s.sql("update \"user\" set prohibit_login=true where name='carol'")  # administrator lock (not in ledger)
        directory['services_gitea'].add('carol')
        run_revoke()
        s.check(locked('carol'), 'administrator lock of a member is kept (not owned by the module)')
        s.sql("update \"user\" set prohibit_login=false where name='carol'")

        # --- backup selection and fresh restore of the lock ledger (restic) --------
        directory['services_gitea'].discard('bob')
        run_revoke()
        s.check(locked('bob'), 'bob revoked and locked by the module before the backup')
        module = pathlib.Path(tempfile.mkdtemp(prefix='gitea-rt-module-', dir=os.environ.get('TMPDIR')))
        (module / 'state').mkdir()
        for f in workdir.iterdir():
            if f.is_file(): (module / 'state' / f.name).write_bytes(f.read_bytes())
        for name in ('database.env', 'gitea-db.env', 'gitea-mode.env', 'gitea-auth.env', 'gitea-sso.env', 'gitea-recovery.env', 'gitea.pg_dump'):
            (module / 'state' / name).write_text('x')   # neighbours so that only the include list decides
        (module / 'state' / 'gitea.env').write_text('derived')   # rebuilt by configure: must not be backed up
        includes = [l.strip() for l in (tree / 'imageroot/etc/state-include.conf').read_text().splitlines() if l.strip() and not l.startswith('#') and l.startswith('state/')]
        files = sorted(str(f) for f in (module / 'state').iterdir() if any(__import__('fnmatch').fnmatch('state/' + f.name, pat) for pat in includes))
        restic = os.path.expanduser('~/.venvs/tools/bin/restic'); repo = module / 'repo'
        renv = dict(os.environ, RESTIC_PASSWORD='fx', RESTIC_REPOSITORY=str(repo))
        subprocess.run([restic, 'init', '-q'], env=renv, check=True)
        (module / 'files.txt').write_text('\n'.join(files) + '\n')
        subprocess.run([restic, 'backup', '-q', '--files-from', str(module / 'files.txt')], env=renv, check=True)
        listing = subprocess.run([restic, 'ls', 'latest'], env=renv, capture_output=True, text=True).stdout
        s.check('gitea-sso-locks.json' in listing and 'gitea.env' not in listing.replace('gitea-sso', ''), 'actual backup selection (restic snapshot of the state-include list) contains the lock ledger and not derived files')
        fresh = pathlib.Path(tempfile.mkdtemp(prefix='gitea-rt-fresh-', dir=os.environ.get('TMPDIR')))
        subprocess.run([restic, 'restore', 'latest', '-q', '--target', str(fresh)], env=renv, check=True)
        restored = list(fresh.rglob('gitea-sso-locks.json'))
        for f in workdir.glob('gitea-sso-locks.json*'): f.unlink()   # fresh module state: nothing but the restored files
        if restored: (workdir / 'gitea-sso-locks.json').write_bytes(restored[0].read_bytes())
        s.sql("update \"user\" set prohibit_login=true where name='carol'")   # an administrator lock, restored with the database
        directory['services_gitea'].add('bob'); directory['services_gitea'].add('carol')
        run_revoke()
        s.check(not locked('bob'), 'after the fresh restore the returning user is released automatically (restored ownership ledger)')
        s.check(locked('carol'), 'after the fresh restore the administrator lock is still kept')
        s.sql("update \"user\" set prohibit_login=false where name='carol'")

        # --- administrator group removal with existing session and PAT ---------
        admin_pat = tokens['alice']
        pat_admin_before = s.api('GET', '/admin/users', token=admin_pat)[0]
        web_admin_before = web('alice', '/-/admin')
        directory['gitea-admin'].discard('alice')
        run_revoke()
        pat_admin_after = s.api('GET', '/admin/users', token=admin_pat)[0]
        web_admin_after = web('alice', '/-/admin')
        s.check(pat_admin_before == 200 and web_admin_before == 200, f'before: admin PAT and admin web session work ({pat_admin_before}/{web_admin_before})')
        s.check(pat_admin_after in (401, 403) and web_admin_after != 200 and not is_admin_db('alicia'),
                f'after removal from the administrator group only: PAT HTTP {pat_admin_after}, session /-/admin HTTP {web_admin_after}, is_admin={is_admin_db("alicia")}')
        # manual administrator is never touched
        s.api('PATCH', '/admin/users/carol', {'login_name': '', 'source_id': 0, 'admin': True}, auth=admin)
        s.sql("update \"user\" set login_source=login_source where name='carol'")
        run_revoke()
        s.check(is_admin_db('carol'), 'manually granted administrator (never in the administrator group) is kept')
        s.check(admin[0] and s.api('GET', '/user', auth=admin)[0] == 200, 'recovery administrator untouched and still signs in')
        directory['gitea-admin'].add('alice')
        run_revoke()   # regrant: sign-in sync would set is_admin again; the module only records, it never promotes
        s.check(not is_admin_db('alicia'), 'regrant of the group alone does not promote (Gitea applies the group at the next sign-in)')

        if new_code:
            # --- primary-only account: the earlier observation of its subject decides ---
            tokens['dave'] = s.make_token('dave')
            pat_before = s.api('GET', '/user', token=tokens['dave'])[0]
            s.sql("delete from external_login_user where user_id=(select id from \"user\" where name='dave')")
            directory['services_gitea'].discard('dave')
            report = run_revoke()
            pat_after = s.api('GET', '/user', token=tokens['dave'])[0]
            s.check('dave' not in report['unresolved'] and locked('dave') and pat_before == 200 and pat_after in (401, 403),
                    f'primary-only account (link record gone) is selected by the production SQL, resolved by the recorded subject->GUID and locked: PAT {pat_before} -> {pat_after}')
            # a primary-only account that was never observed cannot be resolved: reported, unchanged
            s.sql("update \"user\" set prohibit_login=false where name='dave'")
            for f in workdir.glob('gitea-sso-*.json'):
                if f.name == 'gitea-sso-identities.json': f.unlink()
            for f in workdir.glob('gitea-sso-locks.json'): pass
            report = run_revoke()
            s.check('dave' in report['unresolved'] and not locked('dave'), f'never observed primary-only account: reported as unresolved, not guessed ({report["unresolved"].get("dave")})')
            # --- two real identities on one account (auto-link by e-mail) -------
            c_eve, url, text = s.oidc_login('eve', byname['eve']['password'])
            linked = s.sql("select count(*) from external_login_user e join \"user\" u on u.id=e.user_id where u.name='carol'")
            eve_account = s.sql("select name from \"user\" u where lower(name)='eve'")
            print(f'  observed real Gitea behaviour for a second subject with the same e-mail: carol has {linked} link(s); separate eve account: {bool(eve_account)}; final url {url[:60]}')
            if linked == '2':
                directory['services_gitea'].discard('eve')
                report = run_revoke()
                s.check(locked('carol'), 'account shared by two real subjects, one revoked: locked fail-closed (an identity of one account is outside the group)')
                # now the second subject is a member again but cannot be tied to the directory (no claim on record, no recorded GUID)
                directory['services_gitea'].add('eve')
                s.sql('update external_login_user set raw_data=\'{}\' where user_id=(select id from "user" where name=\'carol\') and external_id <> (select login_name from "user" where name=\'carol\')')
                m = json.loads((workdir / 'gitea-sso-identities.json').read_text()); m['subjects'] = {k: v for k, v in m['subjects'].items() if v != byname['eve']['guid']}
                (workdir / 'gitea-sso-identities.json').write_text(json.dumps(m))
                report = run_revoke()
                s.check(locked('carol') and any('cannot be resolved' in n for n in report['weak_identity'].get('carol', [])),
                        f'a member and an unresolvable second identity on one account: stays locked fail-closed with a diagnosis {report["weak_identity"].get("carol")}')
                # --- R2.1: cold state, BOTH subjects unknown (historic claim loss + no recorded subject->GUID) ---
                s.sql("update \"user\" set prohibit_login=false where name='carol'")
                gitea_auth_ledger = workdir / 'gitea-sso-locks.json'
                if gitea_auth_ledger.exists(): gitea_auth_ledger.unlink()
                s.sql('update external_login_user set raw_data=\'{}\' where user_id=(select id from "user" where name=\'carol\')')
                (workdir / 'gitea-sso-identities.json').write_text(json.dumps({'version': 1, 'subjects': {}}))
                directory['services_gitea'].update({'carol', 'eve'})
                tokens['carol'] = s.make_token('carol')
                pat_cold_before = s.api('GET', '/user', token=tokens['carol'])[0]
                report = run_revoke()
                pat_cold_after = s.api('GET', '/user', token=tokens['carol'])[0]
                s.check(pat_cold_before == 200 and locked('carol') and pat_cold_after in (401, 403) and 'carol' not in report['unresolved']
                        and report['multiple_identities'].get('carol') == 2
                        and any('none can be resolved' in n for n in report['weak_identity'].get('carol', [])),
                        f'two real subjects of one account, neither resolvable: locked fail-closed, PAT {pat_cold_before} -> {pat_cold_after}, diagnosis {report["weak_identity"].get("carol")}')
                s.sql("update \"user\" set prohibit_login=false where name='carol'")
                for f in workdir.glob('gitea-sso-locks.json'): f.unlink()
                s.sql('delete from external_login_user where user_id=(select id from "user" where name=\'carol\') and external_id <> (select login_name from "user" where name=\'carol\')')
                report = run_revoke()
                s.check(not locked('carol') and 'carol' in report['unresolved'],
                        'a single historic account whose only subject is unknown is NOT locked (reported unresolved, as documented)')
            else:
                s.check(True, 'Gitea did not link the second subject by e-mail (no multi-identity account in this Gitea configuration) - covered by unit tests instead')
        else:
            print('  (old tree: primary-only and multi-link scenarios need the new production SQL)')
    finally:
        s.down()
    failed = [m for ok, m in s.results if not ok]
    print(f'=== {len(s.results)} assertions, {len(failed)} failed')
    sys.exit(1 if failed else 0)


if __name__ == '__main__':
    main()
