#!/usr/bin/env python3
"""Opt-in native 28.3.0 backend fixture (no IdP/browser-MFA assertion).

Run: python3 tests/native_gitea_central.py --evidence /absolute/directory
SQLite substitutes only the module PostgreSQL transport. Real Gitea CLI/API,
PAT scopes, password gates, source guards and session deletion are exercised.
No host ports, external networks, persistent credentials or host firewall edits.
"""
import argparse
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'imageroot/bin'))
import gitea_central as central

IMAGE = 'docker.gitea.com/gitea:28.3.0'
NAME = 'codex-gitea-central-' + secrets.token_hex(6)
VOL = NAME + '-data'
LABEL = 'fixture-owner=' + NAME
POD = NAME + '-pod'
owned_cli_names = set()
results = []


def run(*args, check=True):
    p = subprocess.run(args, text=True, capture_output=True, timeout=120)
    if check and p.returncode:
        # argv/stdout/stderr may contain generated secrets. Never print them.
        detail = p.stderr + '\n' + p.stdout
        for index, value in enumerate(args[:-1]):
            if value in {'--password','--secret','-u','--data-urlencode','-H'}:
                detail = detail.replace(args[index+1], '[redacted]')
        import re
        detail = re.sub(r'[A-Za-z0-9_!+/-]{32,}', '[redacted]', detail)
        raise RuntimeError('Fixture subprocess failed: ' + args[0] + ': ' + detail[-1800:])
    return p.stdout.strip()


def cli(args, **kwargs):
    return run('podman', 'exec', '--user', 'git', NAME, 'gitea',
               '--config', '/data/gitea/conf/app.ini', *args)


def curl(path, *args):
    out = run('podman', 'exec', NAME, 'curl', '-sS', '--max-time', '10',
              '-w', '\nSTATUS:%{http_code}', *args, 'http://127.0.0.1:3000' + path)
    body, status = out.rsplit('STATUS:', 1)
    return int(status), body


def start(central_mode):
    env = {'GITEA__database__DB_TYPE':'sqlite3',
           'GITEA__database__PATH':'/data/gitea/fixture.db',
           'GITEA__security__INSTALL_LOCK':'true',
           'GITEA__server__ROOT_URL':'http://127.0.0.1:3000/',
           'GITEA__service__DISABLE_REGISTRATION':'true',
           'GITEA__service__ENABLE_BASIC_AUTHENTICATION':'true',
           'GITEA__service__ENABLE_PASSWORD_SIGNIN_FORM':'true'}
    if central_mode:
        env.update(central.denial_environment())
    args = ['podman','run','-d','--name',NAME,'--label',LABEL,'--pod',POD,
            '-v',VOL+':/data']
    for key, value in env.items():
        args += ['-e',key+'='+value]
    run(*args, IMAGE)
    for _ in range(90):
        try:
            if curl('/api/healthz')[0] == 200:
                return
        except RuntimeError:
            pass
        time.sleep(1)
    raise RuntimeError('Gitea health timeout')


def ssh_refs(kind):
    p = subprocess.run(['podman','exec','--user','git','-e',
        'GIT_SSH_COMMAND=ssh -i /data/gitea/fixture-'+kind+' -o IdentitiesOnly=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null',
        NAME,'git','ls-remote','ssh://git@127.0.0.1/alice/private-fixture.git'],
        capture_output=True,text=True,timeout=30)
    return p.returncode == 0 and 'refs/heads/' in p.stdout


def start_discovery(discovery):
    script = ('const http=require("http"); const metadata='+json.dumps(discovery)+'; '
              'http.createServer((req,res)=>{if(req.url!=="/.well-known/openid-configuration"){res.writeHead(404);res.end();return;} '
              'res.setHeader("content-type","application/json");res.end(JSON.stringify(metadata));}).listen(39999,"127.0.0.1");')
    run('podman','run','-d','--name',NAME+'-discovery','--label',LABEL,
        '--pod',POD,'--entrypoint','node','docker.io/library/node:24.22.3','-e',script)
    for _ in range(30):
        p = subprocess.run(['podman','exec',NAME,'curl','-fsS','http://127.0.0.1:39999/.well-known/openid-configuration'], capture_output=True, timeout=5)
        if p.returncode == 0:
            return
        time.sleep(0.2)
    raise RuntimeError('Discovery-only fixture timeout')


def login(username, password):
    jar = '/data/'+username+'.cookies'
    curl('/user/login','-c',jar)
    return curl('/user/login','-H','Origin: http://127.0.0.1:3000',
                '-b',jar,'-c',jar,'--data-urlencode','user_name='+username,
                '--data-urlencode','password='+password,'--data-urlencode','remember=on')[0]


def check(name, actual, expected=True):
    entry = {'test':name, 'passed':actual == expected}
    results.append(entry)
    (EVIDENCE/'native-results.json').write_text(json.dumps(results, indent=2)+'\n')
    if not entry['passed']:
        raise AssertionError(name)
    print('PASS '+name, flush=True)


def sqlite(sql, *, select=False):
    # rootless UID mapping permits access to the fixture's git-owned volume.
    script = ('import sqlite3,json,sys; c=sqlite3.connect(sys.argv[1]); '
              'c.row_factory=sqlite3.Row; '
              + ('print(json.dumps([dict(r) for r in c.execute(sys.argv[2])]))'
                 if select else 'c.executescript(sys.argv[2]); c.commit()'))
    out = run('podman','unshare','python3','-c',script,str(MOUNT/'gitea/fixture.db'),sql)
    return json.loads(out) if select else ''


def rows(table, fields):
    records = sqlite('SELECT '+fields+' FROM '+table, select=True)
    for record in records:
        for key in ('is_admin','is_active','prohibit_login'):
            if key in record:
                record[key] = bool(record[key])
    return records


def db(sql):
    if sql.startswith('SELECT count(*) FROM auth_token'):
        return str(sqlite(sql, select=True)[0]['count(*)'])
    return sqlite(sql)


def offline(args, *, executable='gitea', **kwargs):
    if executable == 'gitea':
        return cli(args)
    return run('podman','run','--rm','--name',NAME+'-cli','--label',LABEL,
               '--network','none','--user','git','-v',VOL+':/data','--entrypoint',executable,IMAGE,*args)


PRODUCTION_OFFLINE = central.offline_command
REAL_SUBPROCESS_RUN = subprocess.run
NATIVE_ENV = {'gitea.env':{}}


def native_offline(args, *, executable='gitea', **kwargs):
    """Execute production transport; rewrite only fixture-owned namespaces.

    In particular NEVER replace/drop/add --network or --pod: doing so masked
    Podman's refusal of a non-pod container depending on a pod member.
    """
    with tempfile.TemporaryDirectory() as directory:
        mappings = {'gitea':POD, 'container:postgresql-app':'container:'+NAME,
                    'gitea-app:/data:Z':VOL+':/data:Z'}
        for name in ('gitea.env','gitea-db.env'):
            path = Path(directory)/name
            path.write_text(''.join(key+'='+value+'\n' for key,value in NATIVE_ENV.get(name,{}).items()))
            path.chmod(0o600)
            mappings[name] = str(path)

        def owned_run(command, **options):
            command = list(command)
            if command[:2] == ['podman','run']:
                # Restrict substitutions to known option values, not entrypoint
                # or binary arguments (the executable is also named gitea).
                for index in range(2,len(command)-1):
                    if command[index] in {'--pod','--network','--volume','--env-file'}:
                        command[index+1] = mappings.get(command[index+1],command[index+1])
                owned_cli_names.add(command[command.index('--name')+1])
            result = REAL_SUBPROCESS_RUN(command, **options)
            if command[:2] == ['podman','run'] and result.returncode:
                # Preserve native transport diagnostics, never generated secrets.
                if 'part of a pod, but container is not' in result.stderr:
                    print('NATIVE POD RED: container dependency is part of a pod, but container is not: invalid argument',flush=True)
            return result

        with mock.patch.dict(os.environ, {'GITEA_IMAGE':IMAGE}), \
             mock.patch.object(central.subprocess,'run',side_effect=owned_run):
            return PRODUCTION_OFFLINE(args,executable=executable,**kwargs)


def api(path, token, *args):
    return curl('/api/v1'+path,'-H','Authorization: token '+token,*args)


parser = argparse.ArgumentParser()
parser.add_argument('--evidence', required=True, type=Path)
EVIDENCE = parser.parse_args().evidence.resolve()
EVIDENCE.mkdir(parents=True, exist_ok=True)
try:
    run('podman','pod','create','--name',POD,'--label',LABEL,'--network','none')
    run('podman','volume','create','--label',LABEL,VOL)
    MOUNT = Path(json.loads(run('podman','volume','inspect',VOL))[0]['Mountpoint'])
    start(False)
    check('production offline version in native pod',native_offline(['--version']).lower().startswith('gitea version 28.3.0 '))
    check('production offline config read in native pod','[server]' in native_offline(['/data/gitea/conf/app.ini'],executable='cat'))
    check('exact Gitea 28.3.0 binary', cli(['--version']).lower().startswith('gitea version 28.3.0 '))
    passwords = {name:secrets.token_urlsafe(36)+'aA1!' for name in ('alice','ns8-recovery-admin')}
    for name, password in passwords.items():
        cli(['admin','user','create','--username',name,'--email',name+('@localhost.invalid' if name == 'ns8-recovery-admin' else '@fixture.invalid'),
             '--password',password,'--must-change-password=false',
             *(['--admin'] if name == 'ns8-recovery-admin' else [])])
        check('baseline password Basic '+name,curl('/api/v1/user','-u',name+':'+password)[0],200)
        check('baseline remembered browser '+name,login(name,password),303)
    with mock.patch.object(central,'rows',side_effect=rows), \
         mock.patch.object(central,'read_ini',side_effect=lambda offline=False: native_offline(['/data/gitea/conf/app.ini'],executable='cat') if offline else run('podman','exec',NAME,'cat','/data/gitea/conf/app.ini')), \
         tempfile.TemporaryDirectory() as directory:
        uid = central.recovery_uid()
        private = Path(directory)/'automation.json'
        automation = central.automation_credentials(uid, cli=cli, path=private)['token']
        check('automation file owner-only',private.stat().st_mode & 0o777,0o600)
        check('CLI native private PAT hash/scope readback',
              central.automation_credentials(uid,cli=cli,path=private)['token'] == automation)
        check('minimal PAT admin list',api('/admin/users',automation)[0],200)
        # This scope intentionally cannot fetch arbitrary private repositories.
        check('minimal PAT cannot use repository API',api('/repos/alice/private-fixture',automation)[0],403)
        personal = cli(['admin','user','generate-access-token','--username','alice',
                        '--token-name','human-fixture','--scopes','write:repository,write:user','--raw']).splitlines()[-1]
        check('create private fixture repository',api('/user/repos',personal,'-H','Content-Type: application/json',
              '-d',json.dumps({'name':'private-fixture','private':True,'auto_init':True}))[0],201)
        for kind in ('user','deploy'):
            run('podman','exec','--user','git',NAME,'ssh-keygen','-q','-t','ed25519','-N','','-f','/data/gitea/fixture-'+kind)
            public_key=run('podman','exec','--user','git',NAME,'ssh-keygen','-y','-f','/data/gitea/fixture-'+kind)
            path='/user/keys' if kind == 'user' else '/repos/alice/private-fixture/keys'
            check('create '+kind+' SSH key',api(path,personal,'-H','Content-Type: application/json',
                  '-d',json.dumps({'title':'fixture-'+kind,'key':public_key,'read_only':True}))[0],201)
            check('baseline '+kind+' SSH read',ssh_refs(kind))
        check('minimal PAT can lock human',api('/admin/users/alice',automation,'-X','PATCH',
              '-H','Content-Type: application/json','-d',json.dumps({'source_id':0,'login_name':'','prohibit_login':True}))[0],200)
        check('minimal PAT can unlock human',api('/admin/users/alice',automation,'-X','PATCH',
              '-H','Content-Type: application/json','-d',json.dumps({'source_id':0,'login_name':'','prohibit_login':False}))[0],200)
        # Discovery-only local fixture; no token, userinfo, or authentication
        # endpoint is implemented and no achieved-MFA claim is synthesized.
        discovery={'issuer':'http://127.0.0.1:39999',
                   'authorization_endpoint':'http://127.0.0.1:39999/auth',
                   'token_endpoint':'http://127.0.0.1:39999/token',
                   'userinfo_endpoint':'http://127.0.0.1:39999/userinfo',
                   'jwks_uri':'http://127.0.0.1:39999/certs',
                   'response_types_supported':['code'],'subject_types_supported':['public'],
                   'id_token_signing_alg_values_supported':['RS256']}
        run('podman','exec',NAME,'sh','-ceu',
            'mkdir -p /data/discovery/.well-known; printf %s "$1" > /data/discovery/.well-known/openid-configuration',
            'sh',json.dumps(discovery))
        start_discovery(discovery)
        cli(['admin','auth','add-oauth','--name','ns8-sso','--provider','openidConnect',
             '--key','fixture-client','--secret',secrets.token_hex(24),
             '--auto-discover-url','http://127.0.0.1:39999/.well-known/openid-configuration'])
        source = central.source_rows()[0]
        alice = next(u for u in rows('"user"','id,name') if u['name']=='alice')
        sqlite("INSERT INTO external_login_user (external_id,user_id,login_source_id) VALUES ('trusted-subject',"+str(alice['id'])+','+str(source['id'])+');')
        check('audit already linked human/recovery source0',central.preflight_inventory(
            rows('"user"','id,name,email,login_type,login_source,type,is_admin,is_active,prohibit_login'),
            rows('external_login_user','user_id,login_source_id,external_id'),
            [{'id':str(source['id']),'name':'ns8-sso','type':'OAuth2','enabled':'true'}],uid),uid)
        check('remember-token rows exist before cutover',int(db('SELECT count(*) FROM auth_token;')) > 0)
        before = rows('access_token','id,uid,name,scope,token_hash')
        # Full production prestart with NS8/PostgreSQL transports adapted to
        # local fixture state/SQLite. All Gitea CLI/sh commands remain native.
        from types import SimpleNamespace
        import gitea_auth
        NATIVE_ENV={'gitea-setup.env':{'GITEA_CENTRAL_AUTH':'idp_mfa'},'gitea.env':{}}
        fake_agent=SimpleNamespace(read_envfile=lambda name:NATIVE_ENV.get(name,{}),
                                   write_envfile=lambda name,data:NATIVE_ENV.__setitem__(name,data))
        registration={'client_id':'fixture-client','client_secret':json.loads(source['cfg'])['ClientSecret'],
                      'issuer':'http://127.0.0.1:39999'}
        meta={'mode':'password_totp','operational':True,'epoch':'fixture-epoch','claim_name':'ns8_mfa',
              'claim_value':'password_totp:fixture-epoch','issues':[]}
        state_path=Path(directory)/'central.json'
        central.private_json(state_path,{'recovery_uid':uid,'cutover_done':False,
            'binding':{'idp_module':'fixture','domain':'fixture.invalid'},
            'source':central.trusted_source(registration=registration)})
        original_automation=central.automation_credentials
        # Stop the real app before any deletion; the owned network-none pod
        # retains loopback discovery for production offline CLI registration.
        run('podman','stop',NAME)
        with mock.patch.dict(sys.modules,{'agent':fake_agent}), \
             mock.patch.object(central,'STATE_FILE',state_path), \
             mock.patch.object(central,'desired',return_value=True), \
             mock.patch.object(gitea_auth,'read_setup_mode',return_value='managed'), \
             mock.patch.object(gitea_auth,'read_sso_config',return_value=SimpleNamespace(enabled=True,idp_module='fixture',domain='fixture.invalid')), \
             mock.patch.object(gitea_auth,'read_auth_config',return_value=SimpleNamespace(enabled=False)), \
             mock.patch.object(central,'source_registration',return_value=registration), \
             mock.patch.object(central,'mfa_metadata',return_value=meta), \
             mock.patch.object(central,'automation_credentials',side_effect=lambda uid,**kw:original_automation(uid,path=private,**kw)), \
             mock.patch.object(central,'offline_command',side_effect=native_offline), \
             mock.patch.object(central,'database',side_effect=db), \
             mock.patch.object(central.Path,'chmod'):
            central.prestart()
            check('full offline native prestart completes before listener',central.read_state()['cutover_done'])
            check('full prestart verifies exact native guard',central.installed_guard(offline=True))
            check('full prestart source guard readback ready',central.read_state()['status']['state'],'ready')
        check('all remember tokens invalidated',db('SELECT count(*) FROM auth_token;'),'0')
        check('PAT records unchanged by session deletion',rows('access_token','id,uid,name,scope,token_hash'),before)
        run('podman','rm','-f',NAME+'-discovery')
        run('podman','rm','-f',NAME)
        start(True)
        start_discovery(discovery)
        for name, password in passwords.items():
            check('central password Basic denied '+name,curl('/api/v1/user','-u',name+':'+password)[0],401)
            check('central direct form POST denied '+name,curl('/user/login','-H','Origin: http://127.0.0.1:3000',
                  '--data-urlencode','user_name='+name,'--data-urlencode','password='+password)[0],403)
            check('old browser and remember cookie denied '+name,curl('/user/settings','-b','/data/'+name+'.cookies')[0],303)
        check('proxy-header bypass denied',curl('/api/v1/user','-H','X-WEBAUTH-USER: ns8-recovery-admin')[0],401)
        check('local passkey assertion denied',curl('/user/webauthn/passkey/assertion')[0],403)
        check('local passkey login POST denied',curl('/user/webauthn/passkey/login','-X','POST','-H','Origin: http://127.0.0.1:3000')[0],403)
        check('legacy OpenID login GET denied',curl('/user/login/openid')[0],403)
        check('legacy OpenID login POST denied',curl('/user/login/openid','-X','POST','-H','Origin: http://127.0.0.1:3000')[0],403)
        check('user SSH independently survives central cutover',ssh_refs('user'))
        check('deploy SSH independently survives central cutover',ssh_refs('deploy'))
        check('password Git HTTP denied',curl('/alice/private-fixture.git/info/refs?service=git-upload-pack',
              '-u','alice:'+passwords['alice'])[0],401)
        check('PAT Git HTTP survives denial',curl('/alice/private-fixture.git/info/refs?service=git-upload-pack',
              '-u','alice:'+personal)[0],200)
        check('minimal automation PAT survives denial',api('/admin/users',automation)[0],200)
        check('installed native gates read back',central.installed_guard())
        # Offline guards use real source CLI/readback. Metadata below is a local
        # contract fixture, NOT evidence of achieved IdP MFA or a static mapper.
        registration={'client_id':'fixture-client','client_secret':json.loads(central.source_rows()[0]['cfg'])['ClientSecret'],
                      'issuer':'http://127.0.0.1:39999'}
        meta={'mode':'password_totp','operational':True,'epoch':'fixture-epoch','claim_name':'ns8_mfa',
              'claim_value':'password_totp:fixture-epoch','issues':[]}
        with mock.patch.object(central,'source_registration',return_value=registration), \
             mock.patch.object(central,'mfa_metadata',return_value=meta), \
             mock.patch.object(central,'offline_command',side_effect=native_offline), \
             mock.patch.object(central,'save_state'),mock.patch.object(central,'read_state',return_value={}):
            central.reconcile_source(offline=True)
            central.verify_source('ns8_mfa','password_totp:fixture-epoch',True,registration)
            check('native source explicit skip and epoch required claim readback',True)
            with mock.patch.object(central,'mfa_metadata',side_effect=RuntimeError('outage')):
                central.reconcile_source(offline=True)
            central.verify_source('ns8-central-blocked','never-accepted',False)
            check('native source outage installs impossible claim and unsets skip',True)
        cli(['admin','user','change-password','--username','ns8-recovery-admin','--password',secrets.token_urlsafe(40),'--must-change-password=false'])
        check('out-of-band recovery CLI works with password gates closed',api('/admin/users',automation)[0],200)
        # Revoke the exact owned automation token: format alone must not pass.
        state=json.loads(private.read_text())
        sqlite('DELETE FROM access_token WHERE uid='+str(uid)+';')
        try:
            central.automation_credentials(uid,cli=cli,path=private)
        except RuntimeError:
            check('revoked automation PAT fails verification',True)
        else:
            check('revoked automation PAT fails verification',False)
finally:
    for owned_name in owned_cli_names:
        run('podman','rm','-f','--ignore',owned_name,check=False)
    run('podman','rm','-f','--ignore',NAME+'-cli',check=False)
    run('podman','rm','-f','--ignore',NAME+'-discovery',check=False)
    run('podman','rm','-f','--ignore',NAME,check=False)
    run('podman','pod','rm','-f',POD,check=False)
    run('podman','volume','rm',VOL,check=False)
    containers = run('podman','ps','-a','--filter','label='+LABEL,'--format','{{.Names}}')
    volumes = run('podman','volume','ls','--filter','label='+LABEL,'--format','{{.Name}}')
    pods = run('podman','pod','ps','--filter','label='+LABEL,'--format','{{.Name}}')
    remaining_cli = [name for name in owned_cli_names if REAL_SUBPROCESS_RUN(['podman','container','exists',name]).returncode != 1]
    (EVIDENCE/'cleanup.json').write_text(json.dumps({'containers':containers,'volumes':volumes,'pods':pods,'remaining_cli':remaining_cli},indent=2)+'\n')
    if containers or volumes or pods or remaining_cli:
        raise RuntimeError('Owned fixture cleanup incomplete')
