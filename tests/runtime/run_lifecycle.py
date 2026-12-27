#!/usr/bin/env python3
"""Opt-in runtime acceptance of the start-hook sequence (GIT-01) with the real
production unit files and the production reconciler.

    python3 tests/runtime/run_lifecycle.py [--tree PATH]

Real: imageroot/systemd/user/{gitea,gitea-app,postgresql-app}.service (paths
substituted, runagent calls replaced by the production reconciler), the systemd
user manager (Requires/BindsTo/Before ordering, Restart=always), Gitea 28.5.0,
the pinned Gitea PostgreSQL, `gitea admin auth add/update-oauth`, the unchanged
`gitea_auth.main()` incl. its real `systemctl --user restart gitea.service`.
Boundary: the IdP register-client answer (a JSON file), `ensure_recovery_admin`
and `read_mode`; the discovery URL of the source is unreachable on purpose
(only the stored source, secret and applied fingerprint are asserted).
"""
import argparse, json, os, pathlib, subprocess, sys, tempfile, time

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from stack import ROOT, GITEA_IMAGE, PG_IMAGE, free_port, sh  # noqa: E402

UNITDIR = pathlib.Path.home() / '.config/systemd/user'
UNITS = ['gitea.service', 'gitea-app.service', 'postgresql-app.service']
results = []


def check(ok, msg):
    results.append(bool(ok)); print(('PASS ' if ok else 'FAIL ') + msg, flush=True)


def sc(*a): return sh('systemctl', '--user', *a)


def main():
    ap = argparse.ArgumentParser(); ap.add_argument('--tree', default=str(ROOT)); a = ap.parse_args()
    tree = pathlib.Path(a.tree).resolve()
    for n in ('postgresql-app', 'gitea-app'):
        if sh('podman', 'container', 'exists', n).returncode == 0: sys.exit('production names in use: ' + n)
    for u in UNITS:
        if (UNITDIR / u).exists(): sys.exit('unit exists: ' + u)
    base = pathlib.Path(tempfile.mkdtemp(prefix='gitea-rt-life-', dir=os.environ.get('TMPDIR')))
    state = base / 'state'; state.mkdir(); (state / 'restore').mkdir()
    tcp, ssh = free_port(), free_port()
    sys.path.insert(0, str(ROOT / 'tests'))
    from test_modes import ModeAgent, configure
    agent = ModeAgent(); configure(agent, {'mode': 'sso', 'domain': 'ad.test', 'sso_admin_group': 'gitea-admin'})
    gitea_env = dict(agent.files['gitea.env'])
    gitea_env.update({'GITEA__server__ROOT_URL': f'http://127.0.0.1:{tcp}/', 'GITEA__server__DOMAIN': '127.0.0.1', 'GITEA__server__DISABLE_SSH': 'true', 'GITEA__log__LEVEL': 'Warn'})
    w = lambda name, d: (state / name).write_text(''.join(f'{k}={v}\n' for k, v in d.items()))
    w('environment', {'TCP_PORT': tcp, 'SSH_TCP_PORT': ssh, 'GITEA_IMAGE': GITEA_IMAGE, 'POSTGRES_IMAGE': PG_IMAGE})
    w('database.env', {'POSTGRES_USER': 'gitea', 'POSTGRES_PASSWORD': 'fx-db-pass', 'POSTGRES_DB': 'gitea'})
    w('gitea-db.env', {'GITEA__database__DB_TYPE': 'postgres', 'GITEA__database__HOST': '127.0.0.1:5432', 'GITEA__database__NAME': 'gitea', 'GITEA__database__USER': 'gitea', 'GITEA__database__PASSWD': 'fx-db-pass'})
    w('gitea.env', gitea_env)
    w('gitea-sso.env', {'GITEA_SSO_DOMAIN': 'ad.test', 'GITEA_SSO_ADMIN_GROUP': 'gitea-admin', 'GITEA_SSO_ACCESS_GROUP': 'services_gitea', 'GITEA_SSO_APPLIED': ''})
    (state / 'idp-stub.json').write_text(json.dumps({'secret': 'secret-ONE'}))
    # agent module of the production helper: plain KEY=VALUE files
    adapter = base / 'adapter'; adapter.mkdir()
    (adapter / 'agent.py').write_text('''
from pathlib import Path
def read_envfile(p):
    out = {}
    for l in Path(p).read_text().splitlines():
        if '=' in l: k, _, v = l.partition('='); out[k] = v
    return out
def write_envfile(p, d): Path(p).write_text(''.join(f"{k}={v}\\n" for k, v in d.items()))
''')
    runner = base / 'runner.py'
    runner.write_text(f'''
import sys, os, json, time
sys.path[:0] = [{str(adapter)!r}, {str(tree / "imageroot/bin")!r}, {str(tree / "imageroot/pypkg")!r}]
os.chdir({str(state)!r})
import gitea_auth as g
with open('invocations.log', 'a') as f: f.write(f"{{time.time():.2f}} applied={{g.read_sso_config().applied[:8]}} pending={{os.path.exists('gitea-sso-restart.pending')}}\\n")
g.read_mode = lambda: 'sso'
g.ensure_recovery_admin = lambda: None
g.discover_idp = lambda: 'idp1'
g.adopt_access_group = lambda c, m: c
g.application_host = lambda: 'git.example.test'
g.register_sso_client = lambda c, h, i: {{'client_id': 'gitea', 'client_secret': json.load(open('idp-stub.json'))['secret'], 'issuer': 'http://127.0.0.1:18999/realms/ns8'}}
sys.exit(g.main([]))
''')
    UNITDIR.mkdir(parents=True, exist_ok=True)
    for u in UNITS:
        text = (ROOT / 'imageroot/systemd/user' / u).read_text().replace('%E/state', str(state))
        out = []
        for line in text.splitlines():
            if 'runagent gitea-prepare-network' in line or 'runagent discover-smarthost' in line: continue
            if 'runagent reconcile-gitea-auth' in line:
                line = f'ExecStartPost=-/usr/bin/python3 -B {runner}'
            out.append(line)
        (UNITDIR / u).write_text('\n'.join(out) + '\n')
    disco = base / 'disco/realms/ns8/.well-known'; disco.mkdir(parents=True)
    iss = 'http://127.0.0.1:18999/realms/ns8'
    (disco / 'openid-configuration').write_text(json.dumps({'issuer': iss, 'authorization_endpoint': iss + '/auth', 'token_endpoint': iss + '/token', 'userinfo_endpoint': iss + '/userinfo', 'jwks_uri': iss + '/certs', 'scopes_supported': ['openid', 'profile', 'email', 'groups'], 'response_types_supported': ['code'], 'id_token_signing_alg_values_supported': ['RS256'], 'subject_types_supported': ['public']}))
    serve = 'while true; do { printf "HTTP/1.1 200 OK\\r\\nContent-Type: application/json\\r\\nConnection: close\\r\\n\\r\\n"; cat /srv/realms/ns8/.well-known/openid-configuration; } | nc -l -p 18999 -s 127.0.0.1 >/dev/null; done\n'
    (base / 'disco/serve.sh').write_text(serve)
    unit = ('[Unit]\nBindsTo=gitea.service\nAfter=gitea.service\nBefore=gitea-app.service\n[Service]\nType=forking\nPIDFile=%t/fx-discovery.pid\n'
            'ExecStartPre=/bin/rm -f %t/fx-discovery.pid\n'
            f'ExecStart=/usr/bin/podman run --conmon-pidfile %t/fx-discovery.pid --cgroups=no-conmon --pod-id-file %t/gitea.pod-id --replace -d --name fx-discovery --stop-signal=SIGKILL --volume {base / "disco"}:/srv:ro,Z --entrypoint sh {PG_IMAGE} /srv/serve.sh\n'
            'ExecStartPost=/bin/sleep 2\nExecStop=/usr/bin/podman stop --ignore -t 2 fx-discovery\nExecStopPost=/usr/bin/podman rm --ignore -f fx-discovery\nRestart=always\n')
    (UNITDIR / 'fx-discovery.service').write_text(unit)
    (UNITDIR / 'gitea-app.service.d').mkdir(exist_ok=True)
    (UNITDIR / 'gitea-app.service.d/10-fx.conf').write_text('[Unit]\nWants=fx-discovery.service\nAfter=fx-discovery.service\n')
    sc('daemon-reload')

    def count(): return len((state / 'invocations.log').read_text().splitlines()) if (state / 'invocations.log').exists() else 0
    def source_cfg(): return sh('podman', 'exec', 'postgresql-app', 'psql', '-At', '-U', 'gitea', '-d', 'gitea', '-c', "select cfg from login_source where name='ns8-sso'").stdout
    def applied(): return dict(l.split('=', 1) for l in (state / 'gitea-sso.env').read_text().splitlines() if '=' in l)['GITEA_SSO_APPLIED']
    def settle(seconds=45):
        """Wait until no new reconciler run starts for a while; return the number of runs."""
        last, quiet = count(), 0
        for _ in range(seconds):
            time.sleep(1)
            if count() != last: last, quiet = count(), 0
            else: quiet += 1
            if quiet >= 25: break
        return count()

    try:
        sc('enable', 'gitea.service'); sc('start', 'gitea.service')
        end = time.time() + 240
        while time.time() < end and count() < 1: time.sleep(2)
        n = settle(60)
        check(applied() != '' and 'secret-ONE' in source_cfg(), f'first start creates the source and stores the applied state ({n} reconciler run(s))')
        pending_file = state / 'gitea-sso-restart.pending'
        for label, change in (('IdP client secret change', lambda: (state / 'idp-stub.json').write_text(json.dumps({'secret': 'secret-TWO'}))),
                              ('administrator group change', lambda: (state / 'gitea-sso.env').write_text((state / 'gitea-sso.env').read_text().replace('GITEA_SSO_ADMIN_GROUP=gitea-admin', 'GITEA_SSO_ADMIN_GROUP=ops-admin')))):
            before = applied(); runs0 = count()
            change()
            sc('restart', 'gitea.service')     # what configure-module / the timer does
            n = settle(150)
            token = 'secret-TWO' if 'secret' in label else 'ops-admin'
            converged = applied() != before and token in source_cfg()
            check(converged, f'{label}: new applied fingerprint stored (was {before[:8]}, now {applied()[:8]}), source updated in the database')
            check(not pending_file.exists(), f'{label}: no restart marker left')
            check(n - runs0 <= 4, f'{label}: bounded number of start-hook runs ({n - runs0}), no restart loop')
            time.sleep(20)
            check(count() == n, f'{label}: no further reconciler run after settling (stable at {n})')
            check(sc('is-active', 'gitea-app.service').stdout.strip() == 'active', f'{label}: gitea-app active')
    finally:
        sc('stop', *UNITS)
        sc('stop', 'fx-discovery.service')
        for u in UNITS + ['fx-discovery.service']: (UNITDIR / u).unlink(missing_ok=True)
        import shutil; shutil.rmtree(UNITDIR / 'gitea-app.service.d', ignore_errors=True)
        sc('daemon-reload'); sc('reset-failed')
        for n in ('gitea-app', 'postgresql-app'): sh('podman', 'rm', '-f', '--volumes', n)
        sh('podman', 'pod', 'rm', '-f', 'gitea')
        sh('podman', 'volume', 'rm', '-f', 'gitea-app', 'postgres-data')
        gone = all(sh('podman', 'container', 'exists', n).returncode != 0 for n in ('gitea-app', 'postgresql-app')) and not any((UNITDIR / u).exists() for u in UNITS)
        check(gone, 'cleanup: units, pod, containers and volumes removed')
        print(f'state dir kept for inspection: {state}')
    print(f'=== {len(results)} assertions, {results.count(False)} failed')
    sys.exit(1 if False in results else 0)


if __name__ == '__main__':
    main()
