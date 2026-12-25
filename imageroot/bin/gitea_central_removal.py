#!/usr/bin/env python3
"""Removal of the central IdP MFA mode (GITEA_CENTRAL_AUTH=idp_mfa) of releases up to 0.4.31.

Two-factor authentication belongs to Gitea itself: every user enables it in
the own account settings. The central mode left behind persisted settings
(sign-in switches, session provider, account linking), a required claim and
skip-local-2fa on the ns8-sso source, a pinned-identity state file and a
write:admin automation token. This module returns the instance to the normal
managed configuration; both steps are idempotent.
"""
import json
import re
import subprocess
from pathlib import Path

CENTRAL_KEY = 'GITEA_CENTRAL_AUTH'
STATE_FILE = Path('gitea-central-state.json')
AUTOMATION_FILE = Path('gitea-automation.json')
TOKEN_NAME = re.compile(r'ns8-private-automation-[0-9a-f]{16}')


def remove_settings():
    """Rewrite the environment files. Return True if anything was changed."""
    import agent
    changed = False
    setup = agent.read_envfile('gitea-setup.env') if Path('gitea-setup.env').exists() else {}
    central = CENTRAL_KEY in setup
    if central:
        setup.pop(CENTRAL_KEY)
        if Path('gitea.env').exists():
            gitea = agent.read_envfile('gitea.env')
            # Gitea persists these values in app.ini: write the defaults
            # explicitly instead of only dropping the denial.
            gitea.update({
                'GITEA__service__ENABLE_PASSWORD_SIGNIN_FORM': 'true',
                'GITEA__service__ENABLE_BASIC_AUTHENTICATION': 'true',
                'GITEA__service__ENABLE_PASSKEY_AUTHENTICATION': 'true',
                'GITEA__service__ENABLE_REVERSE_PROXY_AUTHENTICATION': 'false',
                'GITEA__service__ENABLE_REVERSE_PROXY_AUTHENTICATION_API': 'false',
            })
            for key in ('GITEA__session__PROVIDER', 'GITEA__session__PROVIDER_CONFIG'):
                gitea.pop(key, None)
            if setup.get('GITEA_SETUP_MODE') == 'managed':
                gitea['GITEA__oauth2_client__ACCOUNT_LINKING'] = 'auto'
            agent.write_envfile('gitea.env', gitea)
            Path('gitea.env').chmod(0o600)
        agent.write_envfile('gitea-setup.env', setup)
        Path('gitea-setup.env').chmod(0o600)
        if Path('gitea-sso.env').exists():
            # Force the next reconciliation to rewrite the ns8-sso source
            # without the required claim and without skip-local-2fa.
            sso = agent.read_envfile('gitea-sso.env')
            sso['GITEA_SSO_APPLIED'] = ''
            agent.write_envfile('gitea-sso.env', sso)
            Path('gitea-sso.env').chmod(0o600)
        changed = True
    if STATE_FILE.exists():
        STATE_FILE.unlink()
        changed = True
    return changed


def database(sql):
    result = subprocess.run(['podman', 'exec', '-i', 'postgresql-app', 'sh', '-ceu',
        'exec psql -v ON_ERROR_STOP=1 -At -U "$POSTGRES_USER" -d "$POSTGRES_DB"'],
        input=sql, capture_output=True, text=True, timeout=60)
    if result.returncode:
        raise RuntimeError('Database operation failed.')
    return result.stdout.strip()


def revoke_automation_token(run=database):
    """Delete the private write:admin token and its file. Return True if one existed."""
    if not AUTOMATION_FILE.exists():
        return False
    name = json.loads(AUTOMATION_FILE.read_text()).get('name', '')
    if not TOKEN_NAME.fullmatch(name):
        raise RuntimeError('Automation token name is invalid; nothing was deleted.')
    run(f"DELETE FROM access_token WHERE name = '{name}';")
    if run(f"SELECT count(*) FROM access_token WHERE name = '{name}';") != '0':
        raise RuntimeError('Automation token deletion could not be verified.')
    AUTOMATION_FILE.unlink()
    return True
