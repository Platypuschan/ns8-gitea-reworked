#!/usr/bin/env python3
"""Opt-in contract run: real Samba AD -> production IdP realm code (LDAP_ID, script mapper
`script-ldap-id-upper.js`, access policy, groups claim) -> real Gitea OIDC sign-in ->
raw_data in Gitea's PostgreSQL -> production `ldap_group_members()` over real LDAP ->
production `revoke_sso_access()` -> real PAT answers.

    IDP_SOURCE_ROOT=/path/to/ns8-idp-reworked \
    IDP_RUNTIME_IMAGE=ghcr.io/platypuschan/idp-reworked-keycloak@sha256:... \
    python3 tests/runtime/run_ad_contract.py

Not real: the NS8 ldapproxy lookup (a stand-in returns the published Samba LDAP port and its bind
account), the IdP module agent (the realm is prepared by calling the unchanged module functions
`idprealm.ensure_client`, `idpaccess.set_policy`, `idpaccess.set_claim_groups`,
`idprealm.ldap_uuid_mapper('ad')`), and `systemctl is-active`.
"""
import contextlib, json, os, pathlib, secrets, subprocess, sys, tempfile, time, types, urllib.parse
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[1]
IDP_ROOT = pathlib.Path(os.environ.get('IDP_SOURCE_ROOT', ROOT.parent / 'ns8-idp-reworked')).resolve()
os.environ.setdefault('GITEA_TEST_KC_IMAGE', os.environ['IDP_RUNTIME_IMAGE'])
sys.path.insert(0, str(HERE))
import stack as stackmod  # noqa: E402
from stack import Stack, sh  # noqa: E402
import run_identity as ri  # noqa: E402

SAMBA_IMAGE = os.environ.get('GITEA_TEST_SAMBA_IMAGE', 'localhost/ns8-vaultwarden-test-samba:latest')
REALM = 'ad.test'
BIND_DN = 'CN=Administrator,CN=Users,DC=ad,DC=test'

# --- the NS8 agent libraries are not needed by the IdP functions used here
for name in ('agent', 'agent.ldapproxy', 'agent.tasks', 'cluster', 'cluster.userdomains', 'kcadmin'):
    sys.modules.setdefault(name, types.ModuleType(name))
sys.path.insert(0, str(IDP_ROOT / 'imageroot/pypkg'))
import idpaccess, idprealm  # noqa: E402
import requests  # noqa: E402


class Admin:
    """The kcadmin client interface of the IdP module over plain REST."""
    def __init__(self, url, password):
        self.url, self.password, self.token = url, password, None

    def request(self, method, path, data=None, params=None):
        if self.token is None:
            r = requests.post(self.url + '/realms/master/protocol/openid-connect/token', data={'grant_type': 'password', 'client_id': 'admin-cli', 'username': 'admin', 'password': self.password}, timeout=20)
            r.raise_for_status(); self.token = r.json()['access_token']
        r = requests.request(method, self.url + '/admin/realms' + path, json=data, params=params, headers={'Authorization': 'Bearer ' + self.token}, timeout=25)
        if r.status_code == 401: self.token = None; return self.request(method, path, data, params)
        if r.status_code >= 400: raise RuntimeError(f'{method} {path}: {r.status_code} {r.text[:300]}')
        return r.json() if r.content else r.headers.get('Location')

    def get(self, p, params=None): return self.request('GET', p, params=params)
    def post(self, p, data=None): return self.request('POST', p, data)
    def put(self, p, data=None): return self.request('PUT', p, data)
    def delete(self, p, data=None): return self.request('DELETE', p, data)
    def find_client(self, realm, cid): return next((c for c in self.get('/' + realm + '/clients', params={'clientId': cid}) if c['clientId'] == cid), None)


def main():
    stackmod.REALM = REALM
    ga = ri.load_auth(ROOT)
    s = Stack('adc'); s.preflight()
    ad_password = 'Ad-' + secrets.token_hex(8) + 'A1!'
    ldap_port = stackmod.free_port()
    s.pod_args = ('--hostname', 'dc.ad.test', '--publish', f'127.0.0.1:{ldap_port}:389')
    s.kc_args = ('--features=scripts',)
    samba = 'gitea-rt-adc-samba'
    work = pathlib.Path(tempfile.mkdtemp(prefix='gitea-adc-work-', dir=os.environ.get('TMPDIR')))
    os.environ['TCP_PORT'] = str(s.gp)
    users = {'bob': 'Pw-Bob-1x', 'carol': 'Pw-Carol-1x'}

    def samba_tool(*a): 
        r = sh('podman', 'exec', samba, 'samba-tool', *a)
        if r.returncode: raise RuntimeError(f'samba-tool {a}: {r.stderr[-300:]}{r.stdout[-300:]}')
        return r.stdout

    try:
        s.up(); s.results.clear()
        env = dict(os.environ, AD_PASSWORD=ad_password)
        subprocess.run(['podman', 'run', '-d', '--pod', s.pod, '--name', samba, '--env', 'AD_PASSWORD', SAMBA_IMAGE], check=True, capture_output=True, env=env)
        end = time.time() + 240
        while time.time() < end:
            if sh('podman', 'exec', samba, 'samba-tool', 'domain', 'info', '127.0.0.1').returncode == 0: break
            time.sleep(3)
        else: raise RuntimeError('Samba AD did not come up')
        for g in ('services_gitea', 'gitea-admin'): samba_tool('group', 'add', g)
        for name, pw in users.items():
            samba_tool('user', 'create', name, pw, f'--mail-address={name}@ad.test')
            samba_tool('group', 'addmembers', 'services_gitea', name)
        samba_tool('group', 'addmembers', 'gitea-admin', 'carol')

        # --- the realm, with the production objects of the IdP module
        kc = Admin(f'http://127.0.0.1:{s.kp}', 'admin-fx')
        kc.post('', {'realm': REALM, 'enabled': True, 'registrationAllowed': False, 'sslRequired': 'none'})
        rid = kc.get('/' + REALM)['id']
        conf = {k: [v] for k, v in {
            'enabled': 'true', 'editMode': 'READ_ONLY', 'connectionUrl': 'ldap://127.0.0.1:389', 'authType': 'simple', 'bindDn': BIND_DN,
            'bindCredential': ad_password, 'importEnabled': 'true', 'syncRegistrations': 'false', 'trustEmail': 'true', 'vendor': 'ad',
            'usersDn': 'DC=ad,DC=test', 'searchScope': '2', 'usernameLDAPAttribute': 'sAMAccountName', 'rdnLDAPAttribute': 'cn',
            'uuidLDAPAttribute': 'objectGUID', 'userObjectClasses': 'person, organizationalPerson, user',
            'customUserSearchFilter': '(&(objectCategory=person)(!(sAMAccountName=Administrator)))', 'pagination': 'true',
            'connectionTimeout': '3000', 'readTimeout': '3000'}.items()}
        kc.post(f'/{REALM}/components', {'name': 'ns8-ldap', 'providerId': 'ldap', 'providerType': 'org.keycloak.storage.UserStorageProvider', 'parentId': rid, 'config': conf})
        comp = kc.get(f'/{REALM}/components', params={'type': 'org.keycloak.storage.UserStorageProvider'})[0]
        kc.post(f'/{REALM}/components', {'name': 'groups', 'providerId': 'group-ldap-mapper', 'providerType': 'org.keycloak.storage.ldap.mappers.LDAPStorageMapper', 'parentId': comp['id'],
                                         'config': {k: [v] for k, v in {'group.name.ldap.attribute': 'cn', 'groups.dn': 'DC=ad,DC=test', 'group.object.classes': 'group', 'preserve.group.inheritance': 'false',
                                                                        'membership.ldap.attribute': 'member', 'membership.attribute.type': 'DN', 'membership.user.ldap.attribute': 'cn', 'mode': 'LDAP_ONLY',
                                                                        'user.roles.retrieve.strategy': 'LOAD_GROUPS_BY_MEMBER_ATTRIBUTE', 'drop.non.existing.groups.during.sync': 'false'}.items()}})
        mapper = next(c for c in kc.get(f'/{REALM}/components', params={'parent': comp['id']}) if c['name'] == 'groups')
        kc.post(f'/{REALM}/user-storage/{comp["id"]}/mappers/{mapper["id"]}/sync?direction=fedToKeycloak')
        # the production ldap_uuid scope: mapper definition of the module for the AD schema
        loc = kc.post(f'/{REALM}/client-scopes', {'name': 'ldap_uuid', 'protocol': 'openid-connect', 'attributes': {'include.in.token.scope': 'false'}, 'protocolMappers': [idprealm.ldap_uuid_mapper('ad')]})
        kc.put(f'/{REALM}/default-default-client-scopes/{loc.rstrip("/").rsplit("/", 1)[-1]}')
        secret = idprealm.ensure_client(kc, REALM, 'gitea', redirect_uris=[f'http://127.0.0.1:{s.gp}/user/oauth2/{stackmod.SOURCE}/callback'], access_required=True)
        idpaccess.set_policy(kc, REALM, kc.find_client(REALM, 'gitea'), 'services_gitea')
        idpaccess.set_claim_groups(kc, REALM, kc.find_client(REALM, 'gitea'), ['gitea-admin'])
        mapper_type = idprealm.ldap_uuid_mapper('ad')['protocolMapper']
        s.check(mapper_type == 'script-ldap-id-upper.js', f'the realm uses the production AD mapper ({mapper_type}), not the local-user fixture mapper')

        s.add_source(secret=secret)
        admin = s.recovery_admin()
        for name, pw in users.items(): s.oidc_login(name, pw)
        tokens = {n: s.make_token(n) for n in users}

        # --- the claim Gitea stored is the object GUID of the real directory entry
        from ldap3 import Server, Connection, SUBTREE
        conn = Connection(Server('127.0.0.1', port=ldap_port), user=BIND_DN, password=ad_password, auto_bind=True)
        guid = {}
        for n in users:
            conn.search('DC=ad,DC=test', f'(sAMAccountName={n})', SUBTREE, attributes=['objectGUID'])
            guid[n] = ga.normalize_guid(conn.entries[0].objectGUID.value)
            stored = s.sql(f"select raw_data::json->>'ldap_uuid' from external_login_user e join \"user\" u on u.id=e.user_id where u.name='{n}'")
            s.check(guid[n] and ga.normalize_guid(stored) == guid[n], f'{n}: ldap_uuid claim in Gitea raw_data ({stored}) == objectGUID of the real AD entry ({guid[n]})')
        groups_claim = json.loads(s.sql("select raw_data from external_login_user e join \"user\" u on u.id=e.user_id where u.name='carol'")).get('groups')
        s.check(isinstance(groups_claim, list) and 'gitea-admin' in groups_claim, f'carol: the production groups claim carries the administrator group in raw_data ({groups_claim})')

        # --- production revocation over real LDAP
        class FakeProxy:
            def get_domain(self, name):
                return {'host': '127.0.0.1', 'port': ldap_port, 'base_dn': 'DC=ad,DC=test', 'bind_dn': BIND_DN, 'bind_password': ad_password}
            def get_ldap_users_search_filter_clause(self, name): return ''
        sys.modules['agent.ldapproxy'].Ldapproxy = FakeProxy

        def revoke():
            os.chdir(work)
            real_run = ga.subprocess.run
            def run(args, *a, **k):
                if isinstance(args, list) and args[:1] == ['systemctl']: return types.SimpleNamespace(returncode=0)
                return real_run(args, *a, **k)
            with contextlib.ExitStack() as st:
                for p in (mock.patch.object(ga, 'read_mode', return_value='sso'),
                          mock.patch.object(ga, 'read_sso_config', return_value=ga.SsoConfig(REALM, '', 'gitea-admin', 'services_gitea')),
                          mock.patch.object(ga, 'discover_idp', return_value='idp1'),
                          mock.patch.object(ga, 'read_recovery_credentials', return_value={'username': admin[0], 'password': admin[1]}),
                          mock.patch.object(ga, 'idp_access_group', return_value='services_gitea'),
                          mock.patch.object(ga.subprocess, 'run', side_effect=run)):
                    st.enter_context(p)
                return ga.revoke_sso_access()

        members = ga.ldap_group_members(REALM, 'services_gitea')
        s.check(set(members.guids) == set(guid.values()), f'production ldap_group_members() over real LDAP returns the GUIDs of the real members ({sorted(members.guids)})')
        def row(n): return s.sql(f"select is_admin::text||','||prohibit_login::text from \"user\" where name='{n}'")
        carol_before = s.api('GET', '/admin/users', token=tokens['carol'])[0]
        # administrator group removed in AD BEFORE the timer ever ran: no earlier observation exists
        s.check(not (work / 'gitea-sso-locks.json').exists(), 'the timer has never run (no ledger)')
        samba_tool('group', 'removemembers', 'gitea-admin', 'carol')
        report = revoke()
        carol_after = s.api('GET', '/admin/users', token=tokens['carol'])[0]
        s.check(carol_before == 200 and carol_after in (401, 403) and row('carol').startswith('false,false') and report['demoted'] == ['carol'],
                f'real AD: administrator removal before the first observation demotes carol (admin PAT {carol_before} -> {carol_after}, row {row("carol")}), account stays open')
        # access group removal: PAT dead
        bob_before = s.api('GET', '/user', token=tokens['bob'])[0]
        samba_tool('group', 'removemembers', 'services_gitea', 'bob')
        report = revoke()
        bob_after = s.api('GET', '/user', token=tokens['bob'])[0]
        s.check(bob_before == 200 and bob_after in (401, 403) and row('bob').endswith(',true'), f'real AD: access group removal locks bob and kills his PAT ({bob_before} -> {bob_after}, row {row("bob")})')
        # regrant releases
        samba_tool('group', 'addmembers', 'services_gitea', 'bob')
        revoke()
        s.check(row('bob').endswith(',false') and s.api('GET', '/user', token=tokens['bob'])[0] == 200, 'real AD: regrant releases the module-owned lock, the PAT works again')
    finally:
        os.chdir('/')
        s.down()
    failed = [m for ok, m in s.results if not ok]
    print(f'=== {len(s.results)} assertions, {len(failed)} failed')
    sys.exit(1 if failed else 0)


if __name__ == '__main__':
    main()
