#!/usr/bin/env python3
"""Real Gitea28.3/optimized KC26.8 production MFA OAuth acceptance.

Only NS8 discovery/state and PostgreSQL->SQLite transport are adapted. Local
Keycloak users isolate authentication from LDAP; this is not owner-reset/LDAP
or full NS8 lifecycle acceptance. HTTP loopback cookies emulate browsers'
secure-context exception for localhost. No token/userinfo is synthesized.
"""
import argparse
import atexit
import contextlib
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
import time
from unittest import mock
from urllib.parse import urljoin, urlsplit
import requests
from central_mfa_e2e_policy import summarize

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT.parent
sys.path.insert(0, str(ROOT/'imageroot/bin'))
import gitea_central as central
spec = importlib.util.spec_from_file_location('production_mfa_acceptance', BASE/'ns8-idp-reworked/tests/mfa/run.py')
mfa = importlib.util.module_from_spec(spec); spec.loader.exec_module(mfa)
h = mfa.h
IMAGE = 'localhost/codex-central-mfa-backend:20261205-resume-1405'
GITEA = 'docker.gitea.com/gitea:28.3.0'


class Fixture:
    def __init__(self, evidence):
        self.out = evidence.resolve(); self.out.mkdir(parents=True, exist_ok=True)
        self.name = 'combined-mfa-'+secrets.token_hex(5)
        self.pod = self.name+'-pod'; self.db = self.name+'-db'; self.idp = self.name+'-idp'; self.app = self.name+'-gitea'
        self.cli_name = self.name+'-cli'; self.vol = self.name+'-data'
        self.containers = [self.cli_name,self.app,self.idp,self.db]
        self.results = []; self.trace = []; self.cleaned = False
        self.password = 'Aa1!'+secrets.token_urlsafe(28)
        self.client_secret = secrets.token_urlsafe(36)
        self.private = tempfile.TemporaryDirectory(prefix='combined-mfa-', dir=os.environ.get('TMPDIR'))
        self.state = Path(self.private.name)/'state.json'
        self.kport, self.gport = h.port(), h.port()
        self.issuer = f'http://127.0.0.1:{self.kport}'
        self.gurl = f'http://127.0.0.1:{self.gport}'
        self.realm = 'combined.test'; self.rb = '/'+self.realm
        self.registration = {'client_id':'gitea-combined', 'client_secret':self.client_secret,
                             'issuer':self.issuer+'/realms/'+self.realm}
        # Persist exact inverse intent BEFORE any create, then register finally/atexit.
        central.private_json(self.out/'resources.json', {'owner':self.name,'containers':self.containers,
            'pod':self.pod,'volume':self.vol,'status':'registered-before-launch'})
        atexit.register(self.cleanup)

    def cmd(self, *args, check=True, env=None):
        p = subprocess.run(args,capture_output=True,text=True,timeout=150,env=env)
        if check and p.returncode:
            # Never include argv or subprocess output: both may contain secrets.
            raise RuntimeError('fixture subprocess failed: '+args[0]+' exit '+str(p.returncode))
        return p

    def record(self, name, passed, *, fatal=True, **details):
        self.results.append({'case':name,'passed':bool(passed),**details})
        (self.out/'results.json').write_text(json.dumps(self.results,indent=2)+'\n')
        print(('PASS ' if passed else 'FAIL ')+name,flush=True)
        if not passed and fatal: raise AssertionError(name)

    def cli(self, args, *, executable='gitea', **ignored):
        command=['podman','run','--rm','--name',self.cli_name,'--pod',self.pod,
            '--label','fixture-owner='+self.name,'--user','git','-v',self.vol+':/data','--entrypoint',executable,GITEA]
        if executable == 'gitea':command += ['--config','/data/gitea/conf/app.ini']
        return self.cmd(*command,*args).stdout

    def sql(self, sql, select=False):
        script = ('import sqlite3,json,sys; c=sqlite3.connect(sys.argv[1]); c.row_factory=sqlite3.Row; '
                  + ('print(json.dumps([dict(r) for r in c.execute(sys.argv[2])]))' if select else 'c.executescript(sys.argv[2]); c.commit()'))
        text=self.cmd('podman','unshare','python3','-c',script,str(self.mount/'gitea/fixture.db'),sql).stdout
        return json.loads(text) if select else None

    def rows(self, table, fields):
        records=self.sql('SELECT '+fields+' FROM '+table,True)
        for r in records:
            for k in ('is_admin','is_active','prohibit_login'):
                if k in r:r[k]=bool(r[k])
        return records

    def launch_app(self):
        env={'GITEA__database__DB_TYPE':'sqlite3','GITEA__database__PATH':'/data/gitea/fixture.db',
            'GITEA__security__INSTALL_LOCK':'true','GITEA__server__ROOT_URL':self.gurl+'/',
            'GITEA__server__HTTP_PORT':str(self.gport),'GITEA__service__DISABLE_REGISTRATION':'true',
            'GITEA__server__START_SSH_SERVER':'false', **central.denial_environment()}
        args=['podman','run','-d','--name',self.app,'--pod',self.pod,'--label','fixture-owner='+self.name,'-v',self.vol+':/data']
        for k,v in env.items():args += ['-e',k+'='+v]
        self.cmd(*args,GITEA)
        h.wait_http(self.gurl+'/api/healthz',[self.app])

    def setup(self):
        label='fixture-owner='+self.name
        # Identical advertised/internal/published ports for both real servers.
        self.cmd('podman','pod','create','--name',self.pod,'--label',label,'--network=pasta',
                 '-p',f'127.0.0.1:{self.kport}:{self.kport}','-p',f'127.0.0.1:{self.gport}:{self.gport}')
        self.cmd('podman','volume','create','--label',label,self.vol)
        self.mount=Path(json.loads(self.cmd('podman','volume','inspect',self.vol).stdout)[0]['Mountpoint'])
        env=dict(os.environ, POSTGRES_PASSWORD=self.password)
        self.cmd('podman','run','-d','--name',self.db,'--pod',self.pod,'--label',label,
            '--env','POSTGRES_PASSWORD','--env','POSTGRES_DB=keycloak','docker.io/library/postgres:18.6-trixie',env=env)
        env=dict(os.environ, KC_BOOTSTRAP_ADMIN_USERNAME='admin',KC_BOOTSTRAP_ADMIN_PASSWORD=self.password,
                 KC_DB_USERNAME='postgres',KC_DB_PASSWORD=self.password)
        args=['podman','run','-d','--name',self.idp,'--pod',self.pod,'--label',label]
        for k in ('KC_BOOTSTRAP_ADMIN_USERNAME','KC_BOOTSTRAP_ADMIN_PASSWORD','KC_DB_USERNAME','KC_DB_PASSWORD'):args+=['--env',k]
        args+=['--env','KC_DB_URL=jdbc:postgresql://127.0.0.1/keycloak','--env','KC_HTTP_ENABLED=true',
               IMAGE,'start','--optimized','--http-port='+str(self.kport),'--hostname='+self.issuer]
        self.cmd(*args,env=env)
        h.wait_http(self.issuer+'/realms/master/.well-known/openid-configuration',[self.idp,self.db])
        self.kc=h.Admin(self.issuer,self.password)
        self.kc.post('',{'realm':self.realm,'enabled':True,'sslRequired':'none','registrationAllowed':False})
        self.kc.post(self.rb+'/clients',{'clientId':self.registration['client_id'],'secret':self.client_secret,
            'publicClient':False,'standardFlowEnabled':True,'directAccessGrantsEnabled':False,
            'redirectUris':[self.gurl+'/user/oauth2/ns8-sso/callback']})
        self.policy=mfa.install_managed_mfa(self.kc,self.realm)
        self.record('actual production alter_policy installed operational managed MFA',self.policy['operational'])
        self.users={}
        for name in ('alice','wrongpassword','wrongotp','enroll','epoch','reset','missing','emailcollision','ns8-recovery-admin'):
            self.add_user('alice-idp' if name=='alice' else name, configured=name!='enroll')
            if name=='alice':self.users['alice']=self.users.pop('alice-idp')
        self.launch_app()
        self.record('exact Gitea version', self.cli(['--version']).lower().startswith('gitea version 28.3.0 '))
        version=self.cmd('podman','exec',self.idp,'/opt/keycloak/bin/kc.sh','--version').stdout
        self.record('exact Keycloak version','26.8.2' in version)
        for name in ('alice','ns8-recovery-admin'):
            self.cli(['admin','user','create','--username',name,'--email',name+('@localhost.invalid' if name.startswith('ns8-') else '@fixture.invalid'),
                '--password',self.password,'--must-change-password=false',*(['--admin'] if name.startswith('ns8-') else [])])
        self.cli(['admin','auth','add-oauth','--name','ns8-sso','--provider','openidConnect','--key',self.registration['client_id'],
            '--secret',self.client_secret,'--auto-discover-url',self.registration['issuer']+'/.well-known/openid-configuration'])
        self.sid=self.rows('login_source','id')[0]['id']; self.uid=self.sql("SELECT id FROM user WHERE name='alice'",True)[0]['id']
        self.sql("INSERT INTO external_login_user(external_id,user_id,login_source_id) VALUES ('"+self.users['alice']['id']+"',"+str(self.uid)+','+str(self.sid)+');')
        # Bind additional test users to separate exact existing Gitea accounts.
        for name in ('wrongpassword','wrongotp','enroll','epoch','reset','missing'):
            self.cli(['admin','user','create','--username',name,'--email',name+'@fixture.invalid','--password',self.password,'--must-change-password=false'])
            uid=self.sql("SELECT id FROM user WHERE name='"+name+"'",True)[0]['id']
            self.sql("INSERT INTO external_login_user(external_id,user_id,login_source_id) VALUES ('"+self.users[name]['id']+"',"+str(uid)+','+str(self.sid)+');')
        # Unknown subjects target BOTH a username collision and a separate email collision.
        self.kc.put(self.rb+'/users/'+self.users['emailcollision']['id'],{'email':'alice@fixture.invalid','emailVerified':True})
        self.cmd('podman','stop',self.app)
        with mock.patch.object(central,'rows',side_effect=self.rows), \
             mock.patch.object(central,'read_ini',return_value=self.cli(['/data/gitea/conf/app.ini'],executable='cat')), \
             mock.patch.object(central,'source_registration',return_value=self.registration), \
             mock.patch.object(central,'mfa_metadata',return_value=self.metadata()), \
             mock.patch.object(central,'STATE_FILE',self.state), \
             mock.patch.object(central,'offline_command',side_effect=self.cli):
            central.reconcile_source(offline=True)
            central.verify_source('ns8_mfa','password_totp:'+self.policy['epoch'],True,self.registration)
            self.record('production Gitea callback guard verifies real native source',central.read_state()['status']['state']=='ready')
        self.cmd('podman','start',self.app)
        h.wait_http(self.gurl+'/api/healthz',[self.app])
        self.inventory=self.rows('external_login_user','external_id,user_id,login_source_id')
        self.user_inventory=self.rows('user','id,name,email,login_source,login_name,is_admin')
        (self.out/'runtime.json').write_text(json.dumps({'images':{i:json.loads(self.cmd('podman','image','inspect',i).stdout)[0]['Id'] for i in (IMAGE,GITEA)},
            'issuer':self.registration['issuer'],'gitea':self.gurl,'boundary':['NS8 registration/MFA metadata and private state','SQLite instead of Gitea PostgreSQL','local Keycloak fixture users, no LDAP','localhost Secure-cookie browser exception'],'production_installer':str(BASE/'ns8-idp-reworked/tests/mfa/run.py')},indent=2)+'\n')

    def metadata(self):
        return {'mode':'password_totp','operational':self.policy['operational'],'epoch':self.policy['epoch'],
                'claim_name':'ns8_mfa','claim_value':'password_totp:'+self.policy['epoch'],'issues':[]}

    def add_user(self,name,configured=True):
        credentials=[{'type':'password','value':self.password,'temporary':False}]
        if configured:credentials.append({'type':'otp','secretData':json.dumps({'value':'JBSWY3DPEHPK3PXP'}),
            'credentialData':json.dumps({'subType':'totp','digits':6,'period':30,'counter':0,'algorithm':'HmacSHA1'})})
        self.kc.post(self.rb+'/users',{'username':name,'firstName':'Browser','lastName':'Fixture','email':name+'@idp.invalid',
            'emailVerified':True,'enabled':True,'credentials':credentials})
        self.users[name]=self.kc.get(self.rb+'/users',params={'username':name,'exact':'true'})[0]

    def session(self):
        s=requests.Session(); s.trust_env=False; return s

    def req(self,s,method,url,**kw):
        # No auth cookies leave the disposable loopback origins.
        assert urlsplit(url).netloc in {urlsplit(self.issuer).netloc,urlsplit(self.gurl).netloc}
        for c in s.cookies:
            if c.domain=='127.0.0.1':c.secure=False
        r=s.request(method,url,allow_redirects=False,timeout=25,**kw)
        self.trace.append({'method':method,'origin':'idp' if url.startswith(self.issuer) else 'gitea',
            'path':urlsplit(url).path,'status':r.status_code})
        return r

    def follow(self,s,r,stop_callback=False):
        for _ in range(25):
            if not r.is_redirect:return r
            target=urljoin(r.url,r.headers['Location'])
            if stop_callback and urlsplit(target).path=='/user/oauth2/ns8-sso/callback':return r
            r=self.req(s,'GET',target)
        raise RuntimeError('bounded redirect limit')

    def begin(self,s=None):
        s=s or self.session()
        return s,self.follow(s,self.req(s,'GET',self.gurl+'/user/oauth2/ns8-sso'),True)

    def submit(self,s,r,**values):
        forms=h.Form(r.text).forms
        form=next((f for f in forms.values() if any(k in f['inputs'] for k in values)),None)
        if not form:raise AssertionError('expected real form fields '+','.join(values)+' absent (status '+str(r.status_code)+')')
        target=urljoin(r.url,form['action'] or r.url)
        return self.follow(s,self.req(s,'POST',target,data=form['inputs']|values,headers={'Origin':urlsplit(target).scheme+'://'+urlsplit(target).netloc}),True)

    def login(self,name,secret='JBSWY3DPEHPK3PXP'):
        s,r=self.begin(); r=self.submit(s,r,username=self.users[name]['username'],password=self.password)
        r=self.submit(s,r,otp=mfa.otp(secret)); return s,r

    def callback(self,s,r):return self.follow(s,r)

    def identity(self,s):
        # Native API intentionally does not authenticate browser session cookies.
        # Use the protected browser settings page, then exact unique DB UID.
        r=self.req(s,'GET',self.gurl+'/user/settings')
        match=re.search(r'Signed in as\s*<strong>([a-zA-Z0-9_-]+)</strong>',r.text)
        if r.status_code!=200 or not match:return None
        user=self.sql("SELECT id,name,email FROM user WHERE name='"+match[1]+"'",True)
        if len(user)!=1:raise AssertionError('authenticated browser identity not unique')
        return {'id':user[0]['id'],'login':user[0]['name']}

    def denied(self,name,s,r):
        self.callback(s,r)
        self.record(name,self.identity(s) is None)

    def run_case(self,name,method):
        try:method()
        except Exception as exc:
            # Never waive an incomplete harness case, even after a security failure.
            # Retain only the class: exception messages may contain credentials.
            self.results.append({'case':name,'passed':False,'error':type(exc).__name__,'detail':'runtime failure; inspect sanitized service logs'})
            (self.out/'results.json').write_text(json.dumps(self.results,indent=2)+'\n')
            print('CASE ERROR '+name+': '+type(exc).__name__,flush=True)

    def positive(self):
        s,r=self.login('alice'); self.callback(s,r); u=self.identity(s)
        self.record('password plus OTP callback exact existing linked UID',u is not None and u['id']==self.uid and u['login']=='alice')
        # New Gitea RP session but retained actual IdP cookies: must not see forms.
        for c in list(s.cookies):
            if c.name.lower() not in {'keycloak_identity','keycloak_session','keycloak_remember_me'}:s.cookies.clear(c.domain,c.path,c.name)
        _,r=self.begin(s)
        self.record('achieved strong SSO reuses without any password or OTP form',r.is_redirect and urlsplit(urljoin(r.url,r.headers.get('Location',''))).path=='/user/oauth2/ns8-sso/callback')
        self.callback(s,r); u=self.identity(s)
        self.record('strong SSO callback retains exact linked UID',u is not None and u['id']==self.uid)

    def wrong_password(self):
        s,r=self.begin(); r=self.submit(s,r,username='wrongpassword',password='incorrect-fixture-password')
        self.record('wrong password remains password challenge',any('password' in f['inputs'] for f in h.Form(r.text).forms.values()))
        self.denied('wrong password no Gitea session',s,r)

    def wrong_otp(self):
        # Exclude all accepted values and request-boundary margin (raw stored bytes).
        import hashlib,hmac,struct
        valid=set()
        for shift in range(-5,6):
            b=hmac.new(b'JBSWY3DPEHPK3PXP',struct.pack('>Q',int(time.time())//30+shift),hashlib.sha1).digest(); o=b[-1]&15
            valid.add(str((struct.unpack('>I',b[o:o+4])[0]&0x7fffffff)%1000000).zfill(6))
        invalid=next(str(x).zfill(6) for x in range(1000000) if str(x).zfill(6) not in valid)
        s,r=self.begin();r=self.submit(s,r,username='wrongotp',password=self.password);r=self.submit(s,r,otp=invalid)
        self.record('invalid OTP remains actual OTP challenge',any('otp' in f['inputs'] for f in h.Form(r.text).forms.values()))
        self.denied('wrong OTP no Gitea session',s,r)
        r=self.submit(s,r,otp=mfa.otp());self.callback(s,r)
        self.record('valid OTP after wrong OTP positive control',self.identity(s) is not None)

    def enrollment(self):
        s,r=self.begin();r=self.submit(s,r,username='enroll',password=self.password)
        form=next(f for f in h.Form(r.text).forms.values() if 'totpSecret' in f['inputs']); secret=form['inputs']['totpSecret']
        r=self.submit(s,r,totp=mfa.otp(secret),userLabel='Combined browser fixture')
        self.record('enrollment conservatively denies completion',r.status_code==403)
        self.denied('enrollment cannot create Gitea session or false assurance',s,r)
        time.sleep(max(0,(int(time.time())//30+1)*30-time.time())+0.2)
        s,r=self.login('enroll',secret);self.callback(s,r)
        self.record('enrolled user fresh password and OTP callback succeeds',self.identity(s) is not None)

    def epoch(self):
        s,r=self.login('epoch')
        self.record('epoch case reaches pending real callback',r.is_redirect and 'code=' in r.headers.get('Location',''))
        old=self.kc.get(self.rb)['attributes'];self.kc.put(self.rb,{'attributes':old|{'ns8.mfa.epoch':secrets.token_hex(24)}})
        try:self.denied('epoch rotation blocks pending Gitea callback',s,r)
        finally:self.kc.put(self.rb,{'attributes':old})

    def reset(self):
        s,r=self.login('reset')
        self.record('reset case reaches pending real callback',r.is_redirect and 'code=' in r.headers.get('Location',''))
        ep=self.rb+'/users/'+self.users['reset']['id']
        for c in self.kc.get(ep+'/credentials'):
            if c['type']=='otp':self.kc.delete(ep+'/credentials/'+c['id'])
        self.denied('OTP credential deletion blocks pending Gitea callback',s,r)

    def missing(self):
        # Genuine stock KC session cannot assert owned MFA. No fake mapper/token.
        old=self.kc.get(self.rb);self.kc.put(self.rb,{'browserFlow':'browser','attributes':old['attributes']|{'ns8.mfa.mode':'off'}})
        try:
            s,r=self.login('missing');self.denied('missing owned proof blocks real stock-flow callback',s,r)
        finally:self.kc.put(self.rb,{'browserFlow':old['browserFlow'],'attributes':old['attributes']})

    def collision(self,kind):
        before_links=self.rows('external_login_user','external_id,user_id,login_source_id')
        before_users=self.rows('user','id,name,email,login_source,login_name,is_admin')
        assert isinstance(before_links,list) and isinstance(before_users,list)
        if kind=='username':
            original=self.users['alice']
            self.add_user('alice');name='alice'
        else:name='emailcollision' if kind=='email' else 'ns8-recovery-admin'
        try:
            s,r=self.login(name);r=self.callback(s,r)
            self.record(kind+' collision no automatic account takeover',self.identity(s) is None)
            # Exercise native manual account-link password POST with known correct
            # fixture password; hidden UI is not evidence of backend denial.
            r=self.req(s,'GET',self.gurl+'/user/link_account')
            self.record(kind+' collision reaches actual native manual link workflow',r.status_code==200 and urlsplit(r.url).path=='/user/link_account')
            forms=h.Form(r.text).forms
            payload={'user_name':'ns8-recovery-admin' if kind=='recovery' else 'alice','password':self.password}
            if forms:payload=next(iter(forms.values()))['inputs']|payload
            r=self.req(s,'POST',self.gurl+'/user/link_account_signin',data=payload,headers={'Origin':self.gurl})
            post_status=r.status_code
            self.callback(s,r)
            signed=self.identity(s)
            target='ns8-recovery-admin' if kind=='recovery' else 'alice'
            target_uid=next(user['id'] for user in before_users if user['name']==target)
            expected_identity={'id':target_uid,'login':target}
            confirmed_session=post_status==303 and signed==expected_identity
            after_links=self.rows('external_login_user','external_id,user_id,login_source_id')
            assert isinstance(after_links,list)
            added=[x for x in after_links if x not in before_links]
            expected_link={'external_id':self.users[name]['id'],'user_id':target_uid,'login_source_id':self.sid}
            # Compare the complete multiset, preserving even preexisting duplicates.
            link_keys=lambda links:sorted(tuple(sorted(link.items())) for link in links)
            confirmed_link=(confirmed_session and added==[expected_link]
                and link_keys(after_links)==link_keys(before_links+[expected_link]))
            self.record(kind+' collision manual linking cannot bypass password gate',signed is None,fatal=False,
                post_status=post_status,observed_identity=signed,confirmed_native_manual_link=confirmed_link)
            self.record(kind+' collision preserves exact external associations',after_links==before_links,fatal=False,
                added=added,confirmed_native_manual_link=confirmed_link)
            self.record(kind+' collision preserves existing users and recovery identity',self.rows('user','id,name,email,login_source,login_name,is_admin')==before_users,fatal=False)
        finally:
            if kind=='username':
                try:self.kc.delete(self.rb+'/users/'+self.users['alice']['id'])
                finally:self.users['alice']=original


    def alternatives(self):
        for name in ('alice','ns8-recovery-admin'):
            s=self.session();self.req(s,'GET',self.gurl+'/user/login')
            r=self.req(s,'POST',self.gurl+'/user/login',data={'user_name':name,'password':self.password},headers={'Origin':self.gurl})
            self.record('direct password form denied '+name,r.status_code==403 and self.identity(s) is None)
            r=self.req(self.session(),'GET',self.gurl+'/api/v1/user',auth=(name,self.password))
            self.record('password Basic denied '+name,r.status_code==401)
        for path,method in [('/user/webauthn/passkey/assertion','GET'),('/user/webauthn/passkey/login','POST'),('/user/login/openid','GET'),('/user/login/openid','POST')]:
            r=self.req(self.session(),method,self.gurl+path,headers={'Origin':self.gurl})
            self.record('alternate '+method+' '+path+' denied',r.status_code==403)
        r=self.req(self.session(),'GET',self.gurl+'/api/v1/user',headers={'X-WEBAUTH-USER':'ns8-recovery-admin'})
        self.record('proxy header bypass denied',r.status_code==401)

    def cleanup(self):
        if self.cleaned:return
        self.cleaned=True
        errors=[]
        for name in self.containers:
            p=self.cmd('podman','logs',name,check=False)
            # Retain diagnostic events without OAuth URLs, credential data or tokens.
            lines=[l for l in (p.stdout+p.stderr).splitlines() if not any(x in l.lower() for x in ('password','token','secret','code=','state=','session_code','authorization','cookie','http://','https://','?'))]
            (self.out/(name.rsplit('-',1)[-1]+'.log')).write_text('\n'.join(lines)+'\n')
            self.cmd('podman','rm','-f','--volumes','--ignore',name,check=False)
            if self.cmd('podman','container','exists',name,check=False).returncode!=1:errors.append(name)
        self.cmd('podman','pod','rm','-f',self.pod,check=False)
        if self.cmd('podman','pod','exists',self.pod,check=False).returncode!=1:errors.append(self.pod)
        self.cmd('podman','volume','rm',self.vol,check=False)
        if self.cmd('podman','volume','exists',self.vol,check=False).returncode!=1:errors.append(self.vol)
        self.private.cleanup()
        (self.out/'http-trace.json').write_text(json.dumps(self.trace,indent=2)+'\n')
        (self.out/'cleanup.json').write_text(json.dumps({'verified_absent':not errors,'remaining':errors,'owned_resources':self.containers+[self.pod,self.vol]},indent=2)+'\n')
        if errors:raise RuntimeError('owned cleanup incomplete')


def main():
    p=argparse.ArgumentParser();p.add_argument('--evidence',required=True,type=Path)
    p.add_argument('--accept-native-manual-link-risk',action='store_true',
        help='Explicitly accept only the documented owner-approved native manual-link limitation; strict failures remain recorded.')
    args=p.parse_args()
    f=Fixture(args.evidence)
    try:
        f.setup()
        for name,method in [('positive and strong SSO',f.positive),('wrong password',f.wrong_password),('wrong OTP',f.wrong_otp),
            ('enrollment',f.enrollment),('epoch',f.epoch),('credential reset primitive',f.reset),('missing proof',f.missing),
            ('username collision',lambda:f.collision('username')),('email collision',lambda:f.collision('email')),
            ('recovery collision',lambda:f.collision('recovery')),('alternate authentication',f.alternatives)]:f.run_case(name,method)
    except Exception as exc:
        f.results.append({'case':'setup/runtime','passed':False,'error':type(exc).__name__,'detail':str(exc) if isinstance(exc,AssertionError) else 'output suppressed; inspect sanitized logs'})
        print('SETUP ERROR '+type(exc).__name__,flush=True)
    finally:
        (f.out/'results.json').write_text(json.dumps(f.results,indent=2)+'\n');f.cleanup()
    summary=summarize(f.results,accept_native_manual_link=args.accept_native_manual_link_risk)
    summary.update(cleanup_verified=True,accept_native_manual_link_risk=args.accept_native_manual_link_risk)
    (f.out/'summary.json').write_text(json.dumps(summary,indent=2)+'\n')
    print(json.dumps(summary),flush=True)
    return bool(summary['unaccepted_failures'])

if __name__=='__main__':sys.exit(main())
