# Central MFA authentication (opt-in)

## Policy and prerequisites

`configure-module.central_auth` accepts `legacy` or `idp_mfa`. The default is
`legacy`; omitting the field preserves the stored choice. Installing/updating
this module does not enable MFA, change existing authentication settings or
remove factors. `get-configuration` reports the desired mode and a freshly
checked `central_auth_status: {state: legacy|blocked|ready, issues: [...]}`.
Readiness never chooses a permissive fallback.

Central mode requires all of the following **before** cutover:

- Existing NS8-managed setup, enabled managed IdP SSO, disabled direct AD login.
  Disable/reconcile every other active Gitea authentication source first.
- The already registered `ns8-sso` OAuth2 source must be OpenID Connect and
  match the managed IdP client and discovery issuer. Its numeric source ID,
  client ID and issuer are pinned. Changing the IdP/domain/source is an
  owner-assisted migration, not automatic adoption of a matching name.
- Every existing individual account except the reserved recovery administrator
  must already have an explicit trusted source/subject association: either a
  native OAuth-primary account (`login_type=6`, matching source, nonempty
  `login_name`) or an `external_login_user` link. The audit reports blocking
  numeric UIDs. It never copies passwords or links by username/email. Ordinary
  individual service accounts are not guessed to be machines from their names.
- `ns8-recovery-admin` must already be an active, unprohibited individual local
  administrator, source/type 0, with its reserved
  `ns8-recovery-admin@localhost.invalid` address and **no** external links.
  The UID is pinned; neither a recreated reserved name nor an external account
  is adopted after cutover. Resolve username/email collisions explicitly.
- Exactly supported native Gitea **28.3.0**, an instance-owned file session
  provider at `/data/gitea/sessions`, and no global
  `[security] TWO_FACTOR_AUTH=enforced`. Unsupported/shared session stores and
  incompatible global local-2FA enforcement are rejected, not silently changed.

Establish and verify trusted account links under the existing policy before
requesting central mode. Merely changing an account's primary source does not
remove its stored password: native OAuth password authentication can fall back
to the local password database. The global backend gates below close that path.

## Backend cutover and callback assurance

Configuration stages/pins the audited identities, issues and verifies the
private automation PAT, and stops the application for maintenance. Desired
policy and denial environment are then persisted. Every application startup
has a mandatory `ExecStartPre` that repeats the inventory/version/session
checks and persists the native gates into both `gitea.env` and `app.ini` before
starting the normal container/listener:

```ini
[service]
ENABLE_PASSWORD_SIGNIN_FORM = false
ENABLE_BASIC_AUTHENTICATION = false
ENABLE_PASSKEY_AUTHENTICATION = false
ENABLE_REVERSE_PROXY_AUTHENTICATION = false
ENABLE_REVERSE_PROXY_AUTHENTICATION_API = false
[openid]
ENABLE_OPENID_SIGNIN = false
ENABLE_OPENID_SIGNUP = false
[oauth2_client]
ACCOUNT_LINKING = disabled
[session]
PROVIDER = file
PROVIDER_CONFIG = /data/gitea/sessions
```

These are backend gates, not hidden form controls. They apply to the recovery
administrator too. Legacy OpenID is not OIDC: the managed OIDC source remains.
An ineligible/missing IdP never re-enables any password, passkey or proxy path.

The module reads `get-client-access` from the configured IdP module. It requires
an enforced client access policy and operational `password_totp` metadata with
an exact current epoch and `claim_name=ns8_mfa`,
`claim_value=password_totp:<epoch>`, and no issues. The IdP must emit that value
in **actual achieved-MFA userinfo**, not via an enrollment flag, generic LoA,
certificate, static mapper or this module's metadata. Gitea's native callback
checks the required claim before resolving or linking the account.

Only after installed native gates are read back does the module set that exact
required claim and explicitly `--skip-local-2fa=true` on **only** `ns8-sso`.
Every update specifies this flag, including `false` in blocked state. Local
TOTP/WebAuthn factor records are preserved; global enforced local 2FA is an
explicit incompatibility instead of silently turning it off.

When metadata is missing, weak, stale/not operational, or the installed guard
cannot be verified, the source receives an unprovided blocking claim
`ns8-central-blocked=never-accepted` and `--skip-local-2fa=false`.
The CLI writes are read back. Online source changes require an asynchronous
application restart because Gitea caches provider configuration; `ready` is
not published until the next successful prestart. The restart is not awaited
under the authentication lock.

**Known, owner-accepted native limitation:** in unmodified Gitea 28.3.0,
`ACCOUNT_LINKING=disabled` prevents automatic collision adoption, but does not
remove manual account linking. After completing MFA for their own IdP account,
a user who also knows another Gitea account's password can manually link and
access that target, including the local recovery administrator. This does not
prove MFA for the target identity. The normal password-form and password-Basic
gates do not close this separate workflow; changing an account to an OAuth
primary source also leaves native DB-password fallback available.

The owner explicitly accepts this residual risk for the intended private server
with known family/friends. It remains unfixed: there is no Gitea fork, backend
overlay, password deletion or new recovery exception. Do not describe this mode
as complete same-identity enforcement or use that acceptance as a general
security recommendation for untrusted users. Keep recovery credentials private;
a later source/UID audit can detect drift but cannot prevent the first link.

The real combined acceptance runner keeps the six strict manual-link failures
in `results.json`. Its default remains strict/nonzero. Only the explicit
`--accept-native-manual-link-risk` test option classifies exact observed target
sessions and association additions as accepted risk. `summary.json` reports
passed, failed, accepted-risk and unaccepted-failure counts separately; unrelated
failures still fail the run. The option changes test accounting, not Gitea
behavior or production policy.

## Browser state, update, restore and outages

First cutover removes only this instance's file-provider session contents and
`auth_token` remember-me rows. Remember tokens are **not** PATs. It never deletes
`access_token`, SSH/deploy keys, local factors, or rotates `SECRET_KEY`. Cleanup
runs while the normal app is stopped. A private fsynced atomic state file marks
successful invalidation; interrupted cutovers retry. Ordinary restarts preserve
post-cutover sessions instead of logging everybody out on each reconcile.

The restore hook clears the invalidation-complete marker **before** services
start. The same mandatory prestart removes restored browser/remember sessions,
verifies restored PATs and pinned identities, and rebuilds the callback guard.
Missing policy state, changed identities, incompatible upgrades or failed guard
writes stop startup. Removing central mode through normal configuration is
rejected; there is no automatic password fallback. The backup include list
explicitly selects private `gitea-sso.env`, `gitea-central-state.json` and
`gitea-automation.json` alongside setup/environment, recovery credentials, the
database dump and application volume. Preserve their mode-0600 permissions;
protect the backup repository because it contains recovery and PAT secrets.

An IdP outage prevents new SSO authentication. It is not instantaneous revocation
of every existing RP session or machine credential: existing sessions retain
Gitea's normal lifetime while the app remains running. If a required source CLI
update/discovery cannot complete during restart, prestart fails closed and the
application remains unavailable (including machine transports) until repaired.
This deliberately trades availability for no unguarded startup. Do not bypass
prestart or remove denial flags to resolve an IdP outage.

## Automation, machine credentials and out-of-band recovery

Before Basic denial, the module generates its own PAT using Gitea's native CLI
for the pinned local recovery UID with **only `write:admin`**. That is the scope
needed to list users and update `prohibit_login`; it does not grant repository
API scopes. A private, atomically written mode-0600 `gitea-automation.json` stores
the credential, name, scope and UID. Each use/start verifies the exact native
PAT hash, owner, token name and stored scope against `access_token`. A revoked,
replaced or mismatched restored PAT is a blocker, not a reason to use Basic.
The module's API automation uses the token header under central policy; legacy
mode retains its existing password Basic behavior.

Native 28.3.0 verifies PAT/OAuth tokens before its Basic-password gate. Thus a PAT
used as the Basic *password* is still token authentication, not an account
password bypass. Private Git HTTP PAT access, user SSH and repository deploy
keys remain independent machine-credential policies. This module does **not**
claim MFA-per-push, revoke all PATs at cutover, or turn SSH keys into interactive
MFA. Manage scopes, expiry, key ownership and revocation separately. Existing
SSO group revocation still uses `prohibit_login`: it blocks that user's browser,
PAT and user-SSH use; repository deploy keys are independent and require their
own revocation. A prohibited browser page may return HTTP 200: inspect content.

There is **no public password-based recovery exemption**. The existing recovery
password display/reset actions remain administrative credential maintenance;
resetting that password does not enable form/Basic login in central mode.
Ambiguous reset failures never probe password Basic when central policy is on.
Use an authorized NS8 module shell and native offline CLI for repair:

- Restore the managed IdP policy/client or repair the audited association under
  maintenance; retain the pinned source/UID rather than recreating the name.
- The module-local Python helper `gitea_central.offline_command([...])` runs the
  configured Gitea image as `git` against its data volume, sharing only the
  module PostgreSQL container network namespace. It has no web listener and
  cleans up its unique labelled one-shot container. Invoke it through the
  authorized module environment, under `gitea_auth.authentication_lock()`.
  For example, `offline_command(['admin','user','list'])` lists native users
  without opening a recovery web path. Never print PAT-generation output or
  pass passwords through chat/logs.
- If the automation PAT was revoked/lost, audit/revoke only the exact old owned
  PAT record, remove only its private automation file during authorized
  maintenance, and let prestart provision/verify a replacement. Do not bulk
  delete PATs. Keep secrets in private module state; do not export them to
  another account or store them in evidence.
- Restart normally and verify fresh `central_auth_status=ready`. Policy removal
  is an explicit out-of-band maintenance/migration operation, not a supported
  availability fallback or a request to edit random INI flags.

## Verification boundaries

Run the unit suite with `python3 -m unittest discover -s tests -v`. The real
Restic backup-selection/fresh-state restore regression in
`tests/test_central_backup.py` requires `restic` on PATH or
`RESTIC_BINARY=/absolute/path/to/restic`; otherwise that fixture is skipped.
It uses the production include file, preserves private file modes, and exercises
the production restore marker, preflight, source/owner pins and native-format
PAT hash verification against a restored SQLite fixture. NS8 environment and
CLI transports are adapters; this is **not** native NS8/PostgreSQL restore
acceptance or evidence of CLI-minted credentials. The primary-account revoker
regression also executes the actual selection SQL against SQLite, with explicit
LDAP/API seams. The opt-in native fixture is:

```sh
python3 tests/native_gitea_central.py --evidence /absolute/private/evidence-dir
```

It uses the actual 28.3.0 image, unique labelled containers/volume, no host ports
or firewall changes, a network-none namespace and a discovery-only local
sidecar. It executes the production prestart with NS8 env/IdP metadata and
PostgreSQL transport adapted to fixture state/SQLite, and real native CLI/API,
PAT scopes, browser/remember invalidation, direct backend denial and independent
machine transports. The discovery server implements **no** authentication,
token or userinfo endpoint. Claim/epoch/skip readback is a configuration-contract
probe, **not** proof that a real IdP issued an achieved-MFA callback. Full managed
PostgreSQL/NS8 lifecycle and real IdP browser acceptance remain separate gates.
Fixture secrets stay in disposable private state; cleanup asserts no owned
containers or volumes remain. No test requires a live NS8 node or deployment.
