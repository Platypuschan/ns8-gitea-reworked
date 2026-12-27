"""Real Gitea + PostgreSQL + Keycloak stack for the opt-in runtime acceptance.

Real: Gitea 28.5.0 (the image digest of imageroot), the pinned Gitea runtime
PostgreSQL (digest from build-images.sh), Keycloak 26.8.x with real OIDC
logins, `gitea admin ...` CLI, the Gitea admin API, real sessions and access
tokens. Container names are the production ones (postgresql-app, gitea-app) so
that the unchanged production helper (`podman exec ... postgresql-app`) runs.
Not real: the LDAP directory (members are given at the ldap3 boundary of
`ldap_group_members`), the NS8 IdP module (register-client boundary) and
Keycloak runs in dev mode with a local user store carrying the LDAP_ID
attribute and the same ldap_uuid mapper type the IdP module installs.
"""
import http.cookiejar, json, os, pathlib, re, socket, subprocess, sys, tempfile, time, urllib.error, urllib.parse, urllib.request, uuid

ROOT = pathlib.Path(__file__).resolve().parents[2]
GITEA_IMAGE = os.environ.get('GITEA_TEST_IMAGE', 'docker.gitea.com/gitea:28.5.0@sha256:619803f3608fee9d3689e7747343f09ca341230a0c32122740802609b097fa3d')
PG_IMAGE = os.environ.get('GITEA_TEST_PG_IMAGE', 'ghcr.io/platypuschan/gitea-reworked-runtime/postgres@sha256:04325176326b78469a80053bdd2b195b533006a9ed68a9f693e1643b56b0f8cb')
KC_IMAGE = os.environ.get('GITEA_TEST_KC_IMAGE', 'quay.io/keycloak/keycloak:26.8.4-0@sha256:787cf57bff6f1b363a17e15bb87e08b9807159c67c22dc643cf794b740157504')
SOURCE = 'ns8-sso'
REALM = 'ns8'


def free_port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0)); return s.getsockname()[1]


def sh(*a, **kw):
    kw.setdefault('capture_output', True); kw.setdefault('text', True)
    return subprocess.run(a, **kw)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


class Http:
    """Cookie-keeping client that follows redirects by hand (to see each hop)."""

    def __init__(self):
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar), NoRedirect)

    def request(self, method, url, data=None, headers=None, follow=8):
        for _ in range(follow + 1):
            for ck in self.jar: ck.secure = False  # Keycloak marks its cookies Secure even on the http test endpoint
            req = urllib.request.Request(url, data=data, method=method, headers=headers or {})
            try:
                with self.opener.open(req, timeout=30) as r:
                    return r.status, r.geturl(), r.read().decode('utf-8', 'replace')
            except urllib.error.HTTPError as e:
                if e.code in (301, 302, 303, 307):
                    url = urllib.parse.urljoin(url, e.headers['Location']); method, data = 'GET', None; continue
                return e.code, url, e.read().decode('utf-8', 'replace')
        raise RuntimeError('too many redirects')


class Stack:
    def __init__(self, tag):
        self.tag = tag
        self.dir = pathlib.Path(tempfile.mkdtemp(prefix=f'gitea-rt-{tag}-', dir=os.environ.get('TMPDIR')))
        self.gp, self.kp = free_port(), free_port()
        self.pod = f'gitea-rt-{tag}'
        self.admin_pw = 'Fx-' + uuid.uuid4().hex
        self.results = []
        self.pod_args = ()   # extra `podman pod create` arguments (the AD contract run adds a published LDAP port)
        self.kc_args = ()    # extra Keycloak arguments (the IdP runtime needs --features=scripts)

    # --- bookkeeping --------------------------------------------------
    def check(self, ok, msg):
        self.results.append((bool(ok), msg)); print(('PASS ' if ok else 'FAIL ') + msg, flush=True)

    def preflight(self):
        busy = [n for n in ('postgresql-app', 'gitea-app') if sh('podman', 'container', 'exists', n).returncode == 0]
        if busy: sys.exit(f'refusing to run: production names in use: {busy}')

    # --- lifecycle -----------------------------------------------------
    def env_for_gitea(self, extra=None):
        sys.path[:0] = [str(ROOT / 'tests')]
        from test_modes import ModeAgent, configure
        agent = ModeAgent(); configure(agent, {'mode': 'sso', 'domain': 'ad.test', 'sso_admin_group': 'gitea-admin', 'sso_auto_registration': True})
        env = dict(agent.files['gitea.env'])
        env.update({'GITEA__server__ROOT_URL': f'http://127.0.0.1:{self.gp}/', 'GITEA__server__DOMAIN': '127.0.0.1', 'GITEA__server__PUBLIC_URL_DETECTION': 'never',
                    'GITEA__server__DISABLE_SSH': 'true', 'GITEA__database__DB_TYPE': 'postgres', 'GITEA__database__HOST': '127.0.0.1:5432', 'GITEA__database__NAME': 'gitea',
                    'GITEA__database__USER': 'gitea', 'GITEA__database__PASSWD': 'fx-db-pass', 'GITEA__webhook__ALLOWED_HOST_LIST': '*', 'GITEA__log__LEVEL': 'Warn'})
        env.update(extra or {})
        return env

    def up(self, extra_env=None):
        d = self.dir
        sh('podman', 'pod', 'create', '--name', self.pod, '--publish', f'127.0.0.1:{self.gp}:3000', '--publish', f'127.0.0.1:{self.kp}:{self.kp}', *self.pod_args)
        subprocess.run(['podman', 'run', '-d', '--pod', self.pod, '--name', 'postgresql-app', '--env', 'POSTGRES_USER=gitea', '--env', 'POSTGRES_PASSWORD=fx-db-pass', '--env', 'POSTGRES_DB=gitea', '--env', 'TZ=UTC', PG_IMAGE], check=True, capture_output=True)
        for _ in range(60):
            if sh('podman', 'exec', 'postgresql-app', 'pg_isready', '-U', 'gitea', '-d', 'gitea', '-h', '127.0.0.1').returncode == 0: break
            time.sleep(1)
        (d / 'gitea.env').write_text(''.join(f'{k}={v}\n' for k, v in self.env_for_gitea(extra_env).items()))
        subprocess.run(['podman', 'run', '-d', '--pod', self.pod, '--name', 'gitea-app', '--env-file', str(d / 'gitea.env'), GITEA_IMAGE], check=True, capture_output=True)
        subprocess.run(['podman', 'run', '-d', '--pod', self.pod, '--name', f'kc-{self.tag}', '--env', 'KC_BOOTSTRAP_ADMIN_USERNAME=admin', '--env', 'KC_BOOTSTRAP_ADMIN_PASSWORD=admin-fx',
                        KC_IMAGE, 'start-dev', f'--http-port={self.kp}', f'--hostname=http://127.0.0.1:{self.kp}', '--hostname-strict=false', *self.kc_args], check=True, capture_output=True)
        self.wait_http(f'http://127.0.0.1:{self.gp}/api/healthz', 240)
        self.wait_http(f'http://127.0.0.1:{self.kp}/realms/master/.well-known/openid-configuration', 240)

    def wait_http(self, url, timeout):
        end = time.time() + timeout
        while time.time() < end:
            try:
                with urllib.request.urlopen(url, timeout=3) as r:
                    if r.status < 300: return
            except Exception: time.sleep(2)
        raise RuntimeError('timeout waiting for ' + url)

    def down(self):
        sh('podman', 'pod', 'rm', '-f', self.pod)
        sh('podman', 'volume', 'prune', '-f')  # anonymous volumes of the containers above only
        gone = all(sh('podman', 'container', 'exists', n).returncode != 0 for n in ('postgresql-app', 'gitea-app', f'kc-{self.tag}'))
        self.check(gone and sh('podman', 'pod', 'exists', self.pod).returncode != 0, 'cleanup: pod and containers removed')

    # --- gitea CLI / API ----------------------------------------------
    def gitea(self, *args, user='git'):
        return sh('podman', 'exec', '--user', user, 'gitea-app', 'gitea', '--config', '/data/gitea/conf/app.ini', *args)

    def sql(self, q):
        r = subprocess.run(['podman', 'exec', '-i', 'postgresql-app', 'psql', '-At', '-U', 'gitea', '-d', 'gitea'], input=q, capture_output=True, text=True)
        if r.returncode: raise RuntimeError(r.stderr)
        return r.stdout.strip()

    def api(self, method, path, body=None, auth=None, token=None, session=None):
        h = {'Content-Type': 'application/json'}
        if auth: import base64; h['Authorization'] = 'Basic ' + base64.b64encode(f'{auth[0]}:{auth[1]}'.encode()).decode()
        if token: h['Authorization'] = 'token ' + token
        data = json.dumps(body).encode() if body is not None else None
        c = session or Http()
        st, _, text = c.request(method, f'http://127.0.0.1:{self.gp}/api/v1{path}', data=data, headers=h)
        try: return st, json.loads(text) if text else None
        except ValueError: return st, text

    def recovery_admin(self):
        self.gitea('admin', 'user', 'create', '--admin', '--username', 'ns8-recovery-admin', '--password', self.admin_pw, '--email', 'ns8-recovery-admin@localhost.invalid', '--must-change-password=false')
        return ('ns8-recovery-admin', self.admin_pw)

    def make_token(self, username):
        r = self.gitea('admin', 'user', 'generate-access-token', '--username', username, '--scopes', 'all', '--token-name', 'fx-' + uuid.uuid4().hex[:6], '--raw')
        return r.stdout.strip()

    # --- keycloak ------------------------------------------------------
    def kc(self, method, path, body=None, token=None, form=None, realm_admin=True):
        url = f'http://127.0.0.1:{self.kp}{path}'
        data = urllib.parse.urlencode(form).encode() if form else (json.dumps(body).encode() if body is not None else None)
        req = urllib.request.Request(url, data=data, method=method)
        if token: req.add_header('Authorization', 'Bearer ' + token)
        if body is not None: req.add_header('Content-Type', 'application/json')
        try:
            with urllib.request.urlopen(req, timeout=20) as r:
                raw = r.read(); return r.status, (json.loads(raw) if raw and raw[:1] in b'{[' else raw.decode()), dict(r.headers)
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode()[:300], {}

    def kc_setup(self, users):
        st, js, _ = self.kc('POST', '/realms/master/protocol/openid-connect/token', form=dict(grant_type='password', client_id='admin-cli', username='admin', password='admin-fx'))
        tok = js['access_token']
        print('realm', self.kc('POST', '/admin/realms', {'realm': REALM, 'enabled': True, 'registrationAllowed': False, 'duplicateEmailsAllowed': True, 'loginWithEmailAllowed': False}, tok)[:2])
        st, prof, _ = self.kc('GET', f'/admin/realms/{REALM}/users/profile', token=tok)
        prof['unmanagedAttributePolicy'] = 'ENABLED'
        self.kc('PUT', f'/admin/realms/{REALM}/users/profile', prof, tok)
        for g in ('services_gitea', 'gitea-admin'):
            self.kc('POST', f'/admin/realms/{REALM}/groups', {'name': g}, tok)
        client = {'clientId': 'gitea', 'secret': 'fx-client-secret', 'redirectUris': [f'http://127.0.0.1:{self.gp}/*'], 'publicClient': False, 'standardFlowEnabled': True,
                  'protocolMappers': [
                      {'name': 'groups', 'protocol': 'openid-connect', 'protocolMapper': 'oidc-group-membership-mapper', 'config': {'claim.name': 'groups', 'full.path': 'false', 'id.token.claim': 'true', 'access.token.claim': 'true', 'userinfo.token.claim': 'true'}},
                      {'name': 'ldap_uuid', 'protocol': 'openid-connect', 'protocolMapper': 'oidc-usermodel-attribute-mapper', 'config': {'claim.name': 'ldap_uuid', 'user.attribute': 'LDAPID_FX', 'jsonType.label': 'String', 'id.token.claim': 'true', 'access.token.claim': 'true', 'userinfo.token.claim': 'true'}}]}
        self.kc('POST', f'/admin/realms/{REALM}/clients', client, tok)
        groups = {g['name']: g['id'] for g in self.kc('GET', f'/admin/realms/{REALM}/groups', token=tok)[1]}
        for u in users:
            st, _, h = self.kc('POST', f'/admin/realms/{REALM}/users', {'username': u['name'], 'email': u['email'], 'firstName': u['name'].title(), 'lastName': 'Fx', 'enabled': True, 'emailVerified': True, 'attributes': {'LDAPID_FX': [u['guid']]},
                                                                  'credentials': [{'type': 'password', 'value': u['password'], 'temporary': False}]}, tok)
            if st != 201: raise RuntimeError(f'user create {u["name"]}: {st} {_}')
            uid = h['Location'].rsplit('/', 1)[-1]
            for g in u.get('groups', ()):
                self.kc('PUT', f'/admin/realms/{REALM}/users/{uid}/groups/{groups[g]}', token=tok)
            u['sub'] = uid
        return tok

    def add_source(self, secret='fx-client-secret'):
        r = self.gitea('admin', 'auth', 'add-oauth', '--name', SOURCE, '--provider', 'openidConnect', '--key', 'gitea', '--secret', secret,
                       '--auto-discover-url', f'http://127.0.0.1:{self.kp}/realms/{REALM}/.well-known/openid-configuration', '--scopes', 'profile email',
                       '--skip-local-2fa=false', '--group-claim-name', 'groups', '--admin-group', 'gitea-admin')
        assert r.returncode == 0, r.stderr + r.stdout

    def oidc_login(self, username, password):
        """A real browser-style login through Keycloak; returns the Gitea session client."""
        c = Http()
        st, url, text = c.request('GET', f'http://127.0.0.1:{self.gp}/user/oauth2/{SOURCE}')
        m = re.search(r'action="([^"]+)"', text)
        if not m: raise RuntimeError(f'no login form ({st} {url})')
        action = m.group(1).replace('&amp;', '&')
        st, url, text = c.request('POST', action, data=urllib.parse.urlencode({'username': username, 'password': password, 'credentialId': ''}).encode(), headers={'Content-Type': 'application/x-www-form-urlencoded'})
        if f':{self.gp}' not in url: raise RuntimeError(f'login did not return to Gitea: {st} {url} {text[:200]}')
        return c, url, text

    def session_is_signed_in(self, c):
        st, url, text = c.request('GET', f'http://127.0.0.1:{self.gp}/api/v1/user')
        return st == 200, st
