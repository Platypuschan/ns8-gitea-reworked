# Gitea for NethServer 8

This repository packages [Gitea](https://about.gitea.com/) as a NethServer 8
application for a private Git service on a local or trusted network.

The module provides Gitea over HTTPS through the NS8 Traefik instance, Git over
SSH on a second NS8 TCP port, PostgreSQL 15 with persistent volumes, backup
through the NS8 framework and optional mail through the NS8 smarthost.

## Runtime versions

Runtime images are pinned in `build-images.sh` and updated through reviewed
Renovate pull requests: Gitea 28.5.0, PostgreSQL 15.20 (Alpine 3.25) and
Node.js for the UI build. PostgreSQL stays on major version 15 so that an
ordinary module update never needs a database migration. The module requires
NS8 core 3.26.2 or newer.

`runtime/gitea/` rebuilds the same Gitea release with fixed Go dependencies and
replaces only the binary in the upstream image. The `gitea-runtime` workflow
publishes it; the module uses it once its digest is the default of
`gitea_runtime_image` in `build-images.sh`. A Gitea update changes base image,
source commit, checksum and patch together (a test checks tag and digest), or
removes the directory when the upstream image passes the scan itself.

## Install

```bash
add-module ghcr.io/platypuschan/gitea-reworked:latest 1
```

## Modes

The first configuration chooses one mode. It is permanent: a later change is
not possible, and requests that name another mode are rejected.

- `sso`: users sign in through the NS8 IdP (`idp-reworked`). Requires `domain`
  and exactly one OIDC provider module in the cluster. Optional
  `sso_admin_group` and `sso_auto_registration`.
- `ad`: users come from an NS8 Active Directory domain through an LDAP source.
  Requires `domain`; optional `ad_user_group`, `ad_admin_group`,
  `ad_user_search_base`, `ad_nested_groups`. Gitea synchronizes the users
  every five minutes and deactivates those who left the group.
  Every user, administrators included, must be a member of the user group
  (`gitea-user`); membership in the admin group (`gitea-admin`) additionally
  grants Gitea administrator rights. Disabled AD accounts are rejected.
- `local`: Gitea users are created in Gitea. No directory is needed.
- `manual`: Gitea's own web installer. The module manages neither login nor
  mail. Open Gitea immediately after saving and finish the installation.

`sso`, `ad` and `local` are managed modes: the installer is locked, new
registration is off, sign-in is required, new repositories are private, and a
recovery administrator `ns8-recovery-admin` exists (see the *Recovery
administrator* section of the settings page). Two-factor authentication is
handled by Gitea alone.

```bash
api-cli run module/gitea1/configure-module --data '{
  "host": "gitea.example.org", "http2https": true, "lets_encrypt": true,
  "mode": "sso", "domain": "ad.example.org", "sso_admin_group": "gitea-admin"
}'
```

In `sso` mode a timer runs every minute and locks Gitea accounts whose IdP
access has been withdrawn.

### Access group in the IdP (sso mode)

The IdP only lets a user sign in to a client once an administrator has
restricted the client to an LDAP group. The module cannot do that itself (its
IdP role may only register its own client). It declares the group it expects,
`sso_access_group` (default `services_gitea`; the group must exist in the
domain; changing it needs the IdP administrator to assign the new group), and shows the state on the
settings page:

- `ok`: the IdP enforces the expected group.
- `pending`: no group is assigned yet and nobody can sign in. In the IdP module
  open the Access page, or run
  `api-cli run module/idp-reworked1/alter-realm-client --data '{"domain":"ad.example.org","client_id":"gitea1","access_group":"services_gitea"}'`.
- `mismatch`: the IdP restricts the client to another group; nobody can sign in
  until the expected group is set.

Instances of earlier versions keep the group the IdP already enforces.
The timer that locks accounts refuses to act if the IdP group is not the
expected one.

### Which account is judged (identity, not the local name)

The timer decides per *sign-in identity*, never by the local Gitea account name.
Each account is looked up through the `ns8-sso` source as primary source and by
every external link (counted once). The stable key is the IdP `ldap_uuid` claim
of the very subject, which Gitea keeps in the link record at every sign-in; it
is compared with the object GUID of the current directory members. Consequences:

- Renamed accounts, aliases and a reused local name follow their directory user.
- A subject without a stored `ldap_uuid` first falls back to the GUID the timer
  recorded for that subject earlier (`state/gitea-sso-identities.json`, part of the
  backup): this resolves primary-only accounts whose link record is gone.
- Only if no GUID was ever seen, the last `preferred_username` claim is used, and
  only AGAINST membership: a name that left the group locks (weak, listed as
  `weak_identity`); a name that is still in the group proves nothing, because
  directory names can be reused. Such a subject is `unresolved`: nothing is
  locked or released.
- A subject with neither (a primary-only account that was never observed) is
  listed as `unresolved` and left unchanged until the user signs in once. This
  is a limit, not a guarantee: the timer cannot revoke what it cannot identify.
- An account that more than one subject can sign in to is `multiple_identities`;
  if one of them is outside the group, or one of them cannot be resolved while
  another is a member, or **none of them** can be resolved (cold state: no claim
  on record, no recorded subject-to-GUID), the account is locked (fail-closed)
  with a diagnosis in the revoke status, and released only when all identities
  are provable members. A single never-observed identity stays `unresolved`
  (not locked), see above.
- A lock placed by an administrator is never released by the module. The ledger
  `state/gitea-sso-locks.json` (Gitea user ids) is part of the backup, so locks
  placed by the module can be released after a restore.
- Administrator group: Gitea applies it at sign-in. The timer additionally removes
  `is_admin` from accounts it has seen as administrator **while in the group**, or
  whose last sign-in carried the administrator group claim (so a removal before the
  timer's first observation, or right after an upgrade, is covered)
  once their identity has left that group (existing sessions and tokens lose the
  rights immediately). Administrators made by hand (never seen in the group, no group claim at their last sign-in) are never demoted; an empty
  administrator group disables this.
- Account linking stays `auto`: a second subject with the same e-mail address or
  name as an existing account is linked to it by Gitea itself. Verified on a real
  Gitea: that links both subjects to one account. The timer then reports it and
  judges fail-closed, it does not prevent it. Choosing `ACCOUNT_LINKING=login`
  (password prompt before linking) instead is an owner decision.

## Git over SSH

The pod uses Podman's default rootless network (pasta), which keeps the client
address of published ports. Gitea and its SSH server therefore see the real
client address without a helper process.

## Updates

Updates keep the data. The first start of a new version converts the settings of
versions up to 0.5.2 (`update-module.d/05migrate_mode`): manual and pending
stay, a managed instance becomes `sso` if single sign-on was on, else `ad` if
the directory login was on, else `local`. Files of the removed SSH wrapper and
central MFA removal are deleted. Do not mix state of the removed modes by hand.

A direct jump from a release that still had the central IdP MFA mode (before
0.5.0) is refused by the update with a clear message: update to 0.5.2 first,
which removes that state, then to this release. The account domain and the mode
are fixed after the first configuration; the backend refuses another domain.

## Backup consistency

The NS8 backup contains a validated PostgreSQL custom-format dump, the Gitea
configuration, and the persistent Gitea data volume. The database dump is
written atomically, and restore aborts on archive or SQL errors.

The database and file volume are separate resources, so they cannot form one
cross-resource transactional snapshot while Gitea is writing. Gitea upstream
therefore requires the application process to be stopped for a fully consistent
backup. Leave PostgreSQL running so the module can create its database dump:

```bash
runagent -m gitea-reworked1 systemctl --user stop gitea-app.service
```

Start and wait for the on-demand NS8 application backup, then start Gitea again
even if the backup failed:

```bash
runagent -m gitea-reworked1 systemctl --user start gitea-app.service
```

Do not stop `gitea.service` for this procedure because that also stops the
PostgreSQL service required by the backup hook. If downtime is not acceptable,
at minimum schedule backups for a period with no repository pushes, attachment
uploads, package writes, or administrative changes.


## Mail and smarthost

In the managed modes Gitea sends mail only if **Send Gitea email through the
NS8 smarthost** is enabled; the sender address is configurable. In `manual`
mode the module does not change Gitea's mail settings.

## Uninstall

```bash
remove-module --no-preserve gitea1
```

`--no-preserve` removes the instance data permanently. Verify your backups
first.

## Testing

The repository runs:

- syntax validation for Python, JSON, shell scripts, and current systemd state
  paths
- unit tests for AD filters, safe source adoption, configuration handling,
  and recovery-account handling
- deterministic Yarn install, UI lint, and production UI build
- the NS8 install scenario on supported test nodes
- an update scenario from the last published release to the tested image,
  without `force`, as the Software Center performs it.
  `.github/scripts/previous-release` looks that release up in GHCR: the newest
  stable tag that is not newer than `CATALOG_VERSION`.
- HTTPS health checks and an SSH protocol-banner check on the allocated port

To run the Robot Framework tests against a live NS8 leader, install
`run-ns8-tests` as documented by
[ns8-github-actions](https://github.com/NethServer/ns8-github-actions/blob/v1/README.md#running-tests-locally),
then run:

```bash
run-ns8-tests NS8_LEADER ghcr.io/platypuschan/gitea-reworked:latest
```

Dependency updates are proposed through the shared NS8 Renovate preset and
require manual review; they are not auto-merged.

## Releases

[`CATALOG_VERSION`](CATALOG_VERSION) holds the SemVer version of the next
catalog release. Every change to `imageroot/`, `ui/` or `build-images.sh`
must raise it; the Validate workflow fails otherwise. Documentation and test
changes do not need a new version.

After a push to `main` passes all image tests, the *Publish tested catalog
version* workflow copies exactly the tested image digest to the tag named in
`CATALOG_VERSION`. An existing version tag is never overwritten. The
[catalog](https://github.com/Platypuschan/ns8-modules) picks up new SemVer
tags automatically. `:latest` always follows `main` and is meant only for
development and tests.
