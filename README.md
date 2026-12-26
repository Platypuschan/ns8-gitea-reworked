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
