#!/usr/bin/env python3
"""Native-only central authentication. No password recovery exception."""
import json
import os
import re
import subprocess
import secrets
from pathlib import Path

STATE_FILE = Path('gitea-central-state.json')
AUTOMATION_FILE = Path('gitea-automation.json')


def private_json(path, value):
    temporary = path.with_name(path.name + '.' + secrets.token_hex(8) + '.tmp')
    try:
        with open(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'w') as stream:
            json.dump(value, stream)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        temporary.unlink(missing_ok=True)


def database(sql):
    result = subprocess.run(['podman','exec','-i','postgresql-app','sh','-ceu',
        'exec psql -v ON_ERROR_STOP=1 -At -U "$POSTGRES_USER" -d "$POSTGRES_DB"'],
        input=sql, capture_output=True, text=True, timeout=60)
    if result.returncode:
        raise RuntimeError('Central authentication database operation failed.')
    return result.stdout.strip()


def rows(table, fields):
    return json.loads(database(f"SELECT COALESCE(json_agg(t), '[]'::json) FROM (SELECT {fields} FROM {table}) t;"))


def recovery_uid():
    users = rows('"user"', 'id,name,email,login_type,login_source,login_name,type,is_admin,is_active,prohibit_login')
    links = rows('external_login_user', 'user_id,login_source_id,external_id')
    selected = [u for u in users if u['name'].casefold() == 'ns8-recovery-admin']
    pinned = json.loads(STATE_FILE.read_text()).get('recovery_uid') if STATE_FILE.exists() else None
    if len(selected) != 1:
        raise RuntimeError('Reserved recovery identity missing or ambiguous.')
    u = selected[0]
    if (u.get('email','').casefold() != 'ns8-recovery-admin@localhost.invalid'
            or u['login_type'] != 0 or u['login_source'] != 0 or u['type'] != 0
            or not u['is_admin'] or not u['is_active'] or u['prohibit_login']
            or (pinned is not None and pinned != u['id'])
            or any(e['user_id'] == u['id'] for e in links)):
        raise RuntimeError('Reserved recovery UID/source0/admin invariant failed.')
    return u['id']


def verify_automation(state):
    """Verify native 28.3.0 PAT hash and exact least-privilege DB scope.

    CLI success/format alone cannot prove a restored credential still exists.
    No token/hash is logged; this does not authenticate a browser or mint MFA.
    """
    import hashlib
    import hmac
    records = rows('access_token', 'uid,name,scope,token_hash,token_salt')
    matches = [r for r in records if r['uid'] == state['uid'] and r['name'] == state['name']]
    if len(matches) != 1 or matches[0]['scope'] != 'write:admin':
        raise RuntimeError('Private automation PAT identity/scope verification failed.')
    record = matches[0]
    digest = hashlib.pbkdf2_hmac('sha256', state['token'].encode(), record['token_salt'].encode(), 10000, 50).hex()
    if not hmac.compare_digest(digest, record['token_hash']):
        raise RuntimeError('Private automation PAT was revoked or replaced; use authorized CLI recovery.')


def automation_credentials(uid, *, cli=None, path=AUTOMATION_FILE):
    if path.exists():
        path.chmod(0o600)
        state = json.loads(path.read_text())
        if state.get('uid') != uid or not re.fullmatch('[a-f0-9]{40}', state.get('token','')):
            raise RuntimeError('Private automation token identity or format is invalid.')
        verify_automation(state)
        return {'username':'ns8-recovery-admin', 'token':state['token']}
    if cli is None:
        from gitea_auth import run_gitea
        cli = run_gitea
    name = 'ns8-private-automation-' + secrets.token_hex(8)
    output = cli(['admin','user','generate-access-token','--username','ns8-recovery-admin',
                  '--token-name',name,'--scopes','write:admin','--raw'], sensitive_stdout=True)
    token = output.strip().splitlines()[-1]
    if not re.fullmatch('[a-f0-9]{40}', token):
        raise RuntimeError('CLI did not return a valid private automation token.')
    state = {'uid':uid,'name':name,'scope':'write:admin','token':token}
    verify_automation(state)
    private_json(path, state)
    return {'username':'ns8-recovery-admin', 'token':token}


CENTRAL_KEY = 'GITEA_CENTRAL_AUTH'


def denial_environment():
    flags = {'GITEA__service__'+name: 'false' for name in (
        'ENABLE_PASSWORD_SIGNIN_FORM', 'ENABLE_BASIC_AUTHENTICATION',
        'ENABLE_PASSKEY_AUTHENTICATION', 'ENABLE_REVERSE_PROXY_AUTHENTICATION',
        'ENABLE_REVERSE_PROXY_AUTHENTICATION_API')}
    flags.update({'GITEA__session__PROVIDER':'file',
                  'GITEA__session__PROVIDER_CONFIG':'/data/gitea/sessions',
                  'GITEA__openid__ENABLE_OPENID_SIGNIN':'false',
                  'GITEA__openid__ENABLE_OPENID_SIGNUP':'false',
                  'GITEA__oauth2_client__ACCOUNT_LINKING':'disabled'})
    return flags


def callback_guard(meta, *, installed):
    if (installed and isinstance(meta, dict) and meta.get('mode') == 'password_totp'
            and meta.get('operational') is True and isinstance(meta.get('epoch'), str)
            and meta['epoch'] and meta.get('claim_name') == 'ns8_mfa'
            and meta.get('claim_value') == 'password_totp:'+meta['epoch']
            and meta.get('issues') == []):
        return 'ns8_mfa', meta['claim_value'], True, []
    return 'ns8-central-blocked', 'never-accepted', False, ['Central MFA proof metadata or installed native guard is unavailable.']



def session_path(ini):
    import configparser
    config = configparser.ConfigParser(interpolation=None, strict=False)
    # Gitea emits root-level APP_NAME/RUN_USER before any INI section.
    config.read_string('[DEFAULT]\n' + ini)
    if config.get('security', 'TWO_FACTOR_AUTH', fallback='').lower() == 'enforced':
        raise RuntimeError('Global enforced local 2FA is incompatible; it was not disabled.')
    provider = config.get('session', 'PROVIDER', fallback='file')
    default_path = config.get('server', 'APP_DATA_PATH', fallback='/data/gitea').rstrip('/') + '/sessions'
    path = config.get('session', 'PROVIDER_CONFIG', fallback=default_path)
    if provider != 'file' or path != '/data/gitea/sessions':
        raise RuntimeError('Unsupported session provider/namespace; no state was deleted.')
    return path


def preflight_inventory(users, links, sources, pinned_uid):
    recovery = [u for u in users if u['name'].casefold() == 'ns8-recovery-admin']
    if len(recovery) != 1:
        raise RuntimeError('Reserved local recovery identity missing or ambiguous.')
    user = recovery[0]
    uid = user['id']
    if (user.get('email','').casefold() != 'ns8-recovery-admin@localhost.invalid'
            or any(u['id'] != uid and u.get('email','').casefold() == 'ns8-recovery-admin@localhost.invalid' for u in users)
            or user.get('login_type') != 0 or user.get('login_source') != 0
            or user.get('type') != 0 or user.get('is_admin') is not True
            or user.get('is_active') is not True or user.get('prohibit_login', False)
            or (pinned_uid is not None and uid != pinned_uid)
            or any(e['user_id'] == uid for e in links)):
        raise RuntimeError('Reserved recovery UID/source0/admin invariant failed; no adoption allowed.')
    trusted = [s for s in sources if s['name'] == 'ns8-sso' and s['type'] == 'OAuth2']
    if len(trusted) != 1:
        raise RuntimeError('Exactly one trusted ns8-sso source must already exist.')
    unmanaged = [s for s in sources if s['enabled'] == 'true' and s['name'] != 'ns8-sso']
    if unmanaged:
        raise RuntimeError('Active unmanaged authentication sources must be removed explicitly.')
    sid = int(trusted[0]['id'])
    associations = [(e['user_id'],e['external_id']) for e in links
                    if e['login_source_id'] == sid and e.get('external_id')]
    associations += [(u['id'],u['login_name']) for u in users
                     if u['login_type'] == 6 and u['login_source'] == sid and u.get('login_name')]
    subjects = {}
    for user_id, subject in associations:
        if subject in subjects and subjects[subject] != user_id:
            raise RuntimeError('Trusted SSO subject collision between existing UIDs; explicit audit required.')
        subjects[subject] = user_id
    linked = {user_id for user_id, _ in associations}
    blockers = [str(u['id']) for u in users if u['type'] == 0 and u['id'] != uid and u['id'] not in linked]
    if blockers:
        raise RuntimeError('Existing human UIDs require explicit trusted SSO links: '+', '.join(blockers))
    return uid


def read_state():
    return json.loads(STATE_FILE.read_text()) if STATE_FILE.exists() else {}


def save_state(**updates):
    private_json(STATE_FILE, read_state() | updates)


def desired():
    if not Path('gitea-setup.env').exists():
        return False
    import agent
    mode = agent.read_envfile('gitea-setup.env').get(CENTRAL_KEY, 'legacy')
    if mode not in {'legacy', 'idp_mfa'}:
        raise RuntimeError('Invalid persisted central_auth; refusing startup.')
    return mode == 'idp_mfa'


def offline_command(arguments, *, executable='gitea', sensitive_stdout=False):
    """Owned one-shot CLI, cleanup registered before launch, no public listener."""
    name = 'gitea-central-cli-' + secrets.token_hex(8)
    image = os.environ.get('GITEA_IMAGE', '')
    if not image:
        raise RuntimeError('GITEA_IMAGE is missing.')
    # PostgreSQL uses the module pod's loopback; the CLI must be a pod member.
    command = ['podman','run','--rm','--name',name,'--label','ns8.gitea.central-cli=true',
               '--pod','gitea','--user','git','--volume','gitea-app:/data:Z',
               '--env-file','gitea-db.env','--env-file','gitea.env',
               '--entrypoint',executable,image]
    if executable == 'gitea':
        command += ['--config','/data/gitea/conf/app.ini']
    try:
        result = subprocess.run(command+arguments, capture_output=True, text=True, timeout=120)
        if result.returncode:
            raise RuntimeError('Offline Gitea administration failed (output suppressed).')
        return result.stdout
    finally:
        subprocess.run(['podman','rm','-f','--ignore',name], capture_output=True, timeout=30)
        remaining = subprocess.run(['podman','container','exists',name], capture_output=True, timeout=30)
        if remaining.returncode != 1:
            raise RuntimeError('Owned Gitea administration container cleanup could not be verified.')


def read_ini(*, offline=False):
    if offline:
        return offline_command(['/data/gitea/conf/app.ini'], executable='cat')
    result = subprocess.run(['podman','exec','--user','git','gitea-app','cat','/data/gitea/conf/app.ini'],
                            capture_output=True, text=True, timeout=30)
    if result.returncode:
        raise RuntimeError('Could not inspect Gitea configuration.')
    return result.stdout


def verify_version(output):
    if not re.match(r'^gitea version 28\.3\.0(?:\s|$)', output, re.IGNORECASE):
        raise RuntimeError('Central authentication requires verified Gitea 28.3.0.')


def preflight(*, offline=False):
    import agent
    from gitea_auth import read_sso_config, read_auth_config, read_setup_mode, parse_auth_sources, list_auth_sources
    config = read_sso_config()
    validate_mode(agent.read_envfile('gitea-setup.env'), read_setup_mode(), config.enabled, read_auth_config().enabled)
    cli = offline_command if offline else __import__('gitea_auth').run_gitea
    verify_version(cli(['--version']))
    ini = read_ini(offline=offline)
    path = session_path(ini)
    # Environment can override app.ini at the next startup; reject that too.
    env = agent.read_envfile('gitea.env')
    if env.get('GITEA__security__TWO_FACTOR_AUTH','').lower() == 'enforced':
        raise RuntimeError('Global enforced local 2FA is incompatible.')
    for key, wanted in [('GITEA__session__PROVIDER','file'),('GITEA__session__PROVIDER_CONFIG',path)]:
        if env.get(key,wanted) != wanted:
            raise RuntimeError('Unsupported session provider/namespace override.')
    users = rows('"user"', 'id,name,email,login_type,login_source,login_name,type,is_admin,is_active,prohibit_login')
    links = rows('external_login_user', 'user_id,login_source_id,external_id')
    sources = parse_auth_sources(cli(['admin','auth','list','--vertical-bars','--min-width','1','--padding','1']))
    state = read_state()
    if desired():
        if state.get('binding') != {'idp_module':config.idp_module,'domain':config.domain} or not state.get('source'):
            raise RuntimeError('Central IdP/source binding is missing or changed; use authorized maintenance.')
        trusted_source(pinned=state['source'])
    uid = preflight_inventory(users, links, sources, state.get('recovery_uid'))
    return uid, path


def persist_denial():
    import agent
    env = agent.read_envfile('gitea.env')
    agent.write_envfile('gitea.env', env | denial_environment())
    Path('gitea.env').chmod(0o600)
    offline_command(['config','edit-ini','--apply-env','--in-place'])


def invalidate_browser_state(path):
    if path != '/data/gitea/sessions':
        raise RuntimeError('Unsupported session namespace.')
    # Only the exact instance file-provider directory, never keys/SECRET_KEY.
    offline_command(['-ceu','test ! -L /data/gitea/sessions; if [ -d /data/gitea/sessions ]; then find /data/gitea/sessions -mindepth 1 -delete; fi'], executable='sh')
    database('BEGIN; DELETE FROM auth_token; COMMIT;')
    if database('SELECT count(*) FROM auth_token;') != '0':
        raise RuntimeError('Remember-token invalidation readback failed.')


def source_rows():
    return rows('login_source', 'id,type,name,is_active,two_factor_policy,cfg')


def trusted_source(*, registration=None, pinned=None):
    matches = [s for s in source_rows() if s['name'] == 'ns8-sso']
    if len(matches) != 1 or matches[0]['type'] != 6 or not matches[0]['is_active']:
        raise RuntimeError('Trusted SSO source missing, renamed or incompatible.')
    source = matches[0]
    cfg = json.loads(source['cfg'])
    identity = {'id':source['id'], 'client_id':cfg.get('ClientID'),
                'discovery':cfg.get('OpenIDConnectAutoDiscoveryURL')}
    if cfg.get('Provider') != 'openidConnect' or not identity['client_id'] or not identity['discovery']:
        raise RuntimeError('Trusted SSO source provider identity is invalid.')
    if pinned is not None and pinned != identity:
        raise RuntimeError('Trusted SSO source identity drift; no automatic adoption.')
    if registration is not None and (identity['client_id'] != registration['client_id'] or
            identity['discovery'] != registration['issuer'].rstrip('/')+'/.well-known/openid-configuration'):
        raise RuntimeError('Existing SSO source is not the registered IdP client; no automatic adoption.')
    return identity


def mfa_metadata():
    import agent.tasks
    from gitea_auth import read_sso_config
    config = read_sso_config()
    response = agent.tasks.run(agent_id='module/'+config.idp_module,
        action='get-client-access', data={'domain':config.domain},
        extra={'isNotificationHidden':True})
    if response.get('exit_code') != 0:
        raise RuntimeError('IdP MFA metadata unavailable.')
    output = response.get('output')
    output = json.loads(output) if isinstance(output, str) else output
    if not isinstance(output, dict) or output.get('enforced') is not True:
        raise RuntimeError('IdP client access policy unavailable.')
    return output.get('mfa')


def source_registration():
    from gitea_auth import read_sso_config, register_sso_client, application_host
    config = read_sso_config()
    return register_sso_client(config, application_host()) | {'admin_group':config.admin_group}


def installed_guard(*, offline=False):
    import configparser
    config = configparser.ConfigParser(interpolation=None, strict=False)
    ini = read_ini(offline=offline)
    config.read_string('[DEFAULT]\n' + ini)
    try:
        session_path(ini)
        return all(config.get(key.split('__')[1], key.split('__')[2], fallback='') == value
                   for key, value in denial_environment().items())
    except (RuntimeError, ValueError):
        return False


def verify_source(name, value, skip, registration=None):
    matches = [s for s in source_rows() if s['name'] == 'ns8-sso']
    if len(matches) != 1 or matches[0]['type'] != 6 or not matches[0]['is_active']:
        raise RuntimeError('Trusted SSO source readback failed.')
    source = matches[0]
    cfg = json.loads(source['cfg'])
    if (cfg.get('RequiredClaimName') != name or cfg.get('RequiredClaimValue') != value
            or source['two_factor_policy'] != ('skip' if skip else '')):
        raise RuntimeError('SSO required-claim/2FA guard readback failed.')
    if registration and any(cfg.get(field) != wanted for field, wanted in {
            'ClientID':registration['client_id'], 'ClientSecret':registration['client_secret'],
            'OpenIDConnectAutoDiscoveryURL':registration['issuer'].rstrip('/')+'/.well-known/openid-configuration'}.items()):
        raise RuntimeError('SSO issuer/client identity readback failed.')


def reconcile_source(*, offline=False):
    import hashlib
    from gitea_auth import run_gitea
    sources = source_rows()
    matches = [s for s in sources if s['name'] == 'ns8-sso']
    if len(matches) != 1 or matches[0]['type'] != 6 or not matches[0]['is_active']:
        raise RuntimeError('Trusted SSO source missing, renamed or incompatible.')
    source = matches[0]
    registration = None
    try:
        registration = source_registration()
        trusted_source(registration=registration, pinned=read_state().get('source'))
        meta = mfa_metadata()
    except Exception:
        registration = None
        meta = None  # IdP failure never restores any legacy path.
    name, value, skip, issues = callback_guard(meta, installed=installed_guard(offline=offline))
    args = ['admin','auth','update-oauth','--id',str(source['id']),
            '--required-claim-name',name,'--required-claim-value',value,
            '--skip-local-2fa='+str(skip).lower()]
    if registration:
        args += ['--name','ns8-sso','--provider','openidConnect','--key',registration['client_id'],
                 '--secret',registration['client_secret'],'--auto-discover-url',
                 registration['issuer'].rstrip('/')+'/.well-known/openid-configuration',
                 '--scopes','profile email','--group-claim-name','groups' if registration.get('admin_group') else '',
                 '--admin-group',registration.get('admin_group','')]
    fingerprint = hashlib.sha256(json.dumps(args).encode()).hexdigest()
    if not offline and read_state().get('fingerprint') == fingerprint:
        verify_source(name, value, skip, registration)
        save_state(status={'state':'ready' if skip else 'blocked','issues':issues})
        return
    cli = offline_command if offline else run_gitea
    cli(args, **({'sensitive_stdout':True} if offline else {'secrets':(registration['client_secret'],) if registration else ()}))
    verify_source(name, value, skip, registration)
    if offline:
        save_state(fingerprint=fingerprint, status={'state':'ready' if skip else 'blocked','issues':issues})
    else:
        save_state(status={'state':'blocked','issues':['Authentication restart pending.']})
        # Do not wait under the auth lock: ExecStartPost also takes that lock.
        subprocess.run(['systemctl','--user','--no-block','restart','gitea-app.service'], check=True)


def install_source(*, offline=False):
    return reconcile_source(offline=offline)


def prestart():
    if not desired():
        return
    uid, path = preflight(offline=True)
    automation_credentials(uid, cli=offline_command)
    persist_denial()
    if not installed_guard(offline=True):
        raise RuntimeError('Native denial readback failed; refusing startup.')
    if not read_state().get('cutover_done'):
        invalidate_browser_state(path)
        save_state(recovery_uid=uid, cutover_done=True)
    install_source(offline=True)


def heal_epoch_drift():
    """Follow an IdP MFA epoch rotation (restore, policy change) that left the source with a stale claim.

    Only acts on a readable, operational IdP policy that differs from the installed source; an IdP
    outage never reaches reconcile_source, so there is no restart loop and no weakening.
    """
    if not desired():
        return False
    try:
        preflight()
        name, value, skip, issues = callback_guard(mfa_metadata(), installed=installed_guard())
    except Exception:
        return False
    if issues:
        return False
    try:
        verify_source(name, value, skip)
        return False
    except RuntimeError:
        pass
    reconcile_source()
    return True


def prepare_configuration(mode, previous, idp_module, domain):
    from gitea_auth import read_sso_config
    if previous == 'idp_mfa' and mode != previous:
        raise RuntimeError('Central policy removal requires out-of-band maintenance; no password fallback.')
    if mode != 'idp_mfa':
        return
    config = read_sso_config()
    if (config.idp_module, config.domain) != (idp_module, domain):
        raise RuntimeError('Migrate and verify the trusted SSO identity before central cutover; no automatic adoption.')
    uid, _ = preflight()
    pin = trusted_source(registration=source_registration(), pinned=read_state().get('source'))
    automation_credentials(uid)
    if previous != 'idp_mfa':
        save_state(recovery_uid=uid, cutover_done=False, source=pin,
                   binding={'idp_module':idp_module,'domain':domain},
                   status={'state':'blocked','issues':['Maintenance cutover pending.']})
    subprocess.run(['systemctl','--user','stop','gitea-app.service'], check=True)


def status(mode):
    if mode == 'legacy':
        return {'state':'legacy','issues':[]}
    try:
        preflight()
        name, value, skip, issues = callback_guard(mfa_metadata(), installed=installed_guard())
        if issues:
            return {'state':'blocked','issues':issues}
        verify_source(name, value, skip)
        state = read_state().get('status', {})
        if state.get('state') != 'ready':
            return {'state':'blocked','issues':['Authentication restart or cutover pending.']}
        return {'state':'ready','issues':[]}
    except Exception:
        return {'state':'blocked','issues':['Native guard, trusted identity, or IdP MFA readiness could not be verified.']}


def main(argv=None):
    import sys
    from gitea_auth import authentication_lock
    args = sys.argv[1:] if argv is None else argv
    with authentication_lock():
        try:
            if '--restored' in args:
                if desired():
                    save_state(cutover_done=False, status={'state':'blocked','issues':['Restored browser state must be invalidated.']})
            elif '--prestart' in args:
                prestart()
            else:
                raise RuntimeError('Expected --prestart or --restored.')
        except Exception as exc:
            print('Central authentication blocked startup: '+type(exc).__name__+'. Use authorized NS8/CLI recovery.', file=sys.stderr)
            return 1
    return 0


def validate_mode(setup, setup_mode, sso_enabled, ad_enabled):
    mode = setup.get(CENTRAL_KEY, 'legacy')
    if mode not in {'legacy', 'idp_mfa'}:
        raise RuntimeError('Invalid central_auth mode.')
    if mode == 'idp_mfa' and (setup_mode != 'managed' or not sso_enabled or ad_enabled):
        raise RuntimeError('Central MFA requires managed setup, SSO enabled and AD disabled.')
    return mode
