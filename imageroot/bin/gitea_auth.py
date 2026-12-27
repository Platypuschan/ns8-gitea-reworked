#!/usr/bin/env python3

#
# Copyright (C) 2026
# SPDX-License-Identifier: GPL-3.0-or-later
#

"""Reconcile the authentication of a Gitea instance according to its mode.

Modes (fixed at the first configuration): sso, ad, local, manual. Only the
first three are managed by this module; manual belongs to Gitea."""

from __future__ import annotations

import base64
import contextlib
import fcntl
import hashlib
import ipaddress
import json
import os
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, replace
from pathlib import Path


import gitea_idp_access

AUTH_ENV_FILE = "gitea-auth.env"
SETUP_ENV_FILE = "gitea-mode.env"
MODES = {"sso", "ad", "local", "manual"}
MANAGED_MODES = {"sso", "ad", "local"}
DEFAULT_ACCESS_GROUP = gitea_idp_access.DEFAULT_ACCESS_GROUP
RECOVERY_ENV_FILE = "gitea-recovery.env"
LOCK_FILE = ".gitea-auth.lock"
MANAGED_SOURCE_NAME = "NS8 Active Directory"
SSO_ENV_FILE = "gitea-sso.env"
SSO_SOURCE_NAME = "ns8-sso"
SSO_SCOPES = "profile email"
SSO_GROUPS_CLAIM = "groups"
REVOKE_LOCKS_FILE = "gitea-sso-locks.json"
REVOKE_STATUS_FILE = "gitea-sso-revoke-status.json"
IDENTITY_MAP_FILE = "gitea-sso-identities.json"
# Written before a restart that Gitea needs to load a changed source, removed
# once Gitea is known to have started after it.
RESTART_PENDING_FILE = "gitea-sso-restart.pending"
RECOVERY_USERNAME = "ns8-recovery-admin"
RECOVERY_EMAIL = "ns8-recovery-admin@localhost.invalid"
RECOVERY_PASSWORD_KEY = "GITEA_RECOVERY_PASSWORD"
RECOVERY_USERNAME_KEY = "GITEA_RECOVERY_USERNAME"
# The core adds this name to the node /etc/hosts file (VPN address of the node);
# Podman copies it into the container. It reaches the LDAP proxy of the node.
CONTAINER_LDAP_HOST = "cluster-localnode"
LDAP_MATCHING_RULE_IN_CHAIN = "1.2.840.113556.1.4.1941"
LDAP_BITWISE_AND = "1.2.840.113556.1.4.803"


class ReconcileError(RuntimeError):
    """A safe-to-log reconciliation error."""


class DomainUnavailableError(ReconcileError):
    """The configured NS8 account domain no longer exists."""


@dataclass(frozen=True)
class AuthConfig:
    domain: str
    user_group: str
    admin_group: str
    user_search_base: str
    nested_groups: bool


def parse_bool(value: object, default: bool = False) -> bool:
    if value is None:
        return default
    return str(value).strip().lower() in {"1", "true", "yes", "on"}


def default_auth_environment() -> dict[str, str]:
    return {
        "GITEA_AUTH_DOMAIN": "",
        "GITEA_AUTH_USER_GROUP": "gitea-user",
        "GITEA_AUTH_ADMIN_GROUP": "gitea-admin",
        "GITEA_AUTH_USER_SEARCH_BASE": "",
        "GITEA_AUTH_NESTED_GROUPS": "false",
    }


def config_from_environment(values: dict[str, str]) -> AuthConfig:
    merged = default_auth_environment() | values
    return AuthConfig(
        domain=merged["GITEA_AUTH_DOMAIN"].strip(),
        user_group=merged["GITEA_AUTH_USER_GROUP"].strip(),
        admin_group=merged["GITEA_AUTH_ADMIN_GROUP"].strip(),
        user_search_base=merged["GITEA_AUTH_USER_SEARCH_BASE"].strip(),
        nested_groups=parse_bool(merged["GITEA_AUTH_NESTED_GROUPS"]),
    )


def read_auth_config() -> AuthConfig:
    import agent

    try:
        values = agent.read_envfile(AUTH_ENV_FILE)
    except FileNotFoundError:
        values = {}
    return config_from_environment(values)


def read_mode() -> str:
    import agent

    values = agent.read_envfile(SETUP_ENV_FILE)
    mode = values.get("GITEA_MODE", "").strip().lower()
    if mode not in MODES | {"pending"}:
        raise ReconcileError("The stored Gitea mode is invalid.")
    return mode


def sanitize(message: object, secrets: tuple[str, ...] = ()) -> str:
    sanitized = str(message)
    for secret in secrets:
        if secret:
            sanitized = sanitized.replace(secret, "[redacted]")
    return sanitized


@contextlib.contextmanager
def authentication_lock():
    """Serialize all operations that modify managed Gitea authentication."""

    lock_path = Path(LOCK_FILE)
    lock_path.touch(mode=0o600, exist_ok=True)
    lock_path.chmod(0o600)
    with lock_path.open("r+", encoding="utf-8") as lock:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        yield


def run_gitea(
    arguments: list[str],
    *,
    secrets: tuple[str, ...] = (),
    redact_stdout: bool = False,
) -> str:
    command = [
        "podman",
        "exec",
        "--user",
        "git",
        "gitea-app",
        "gitea",
        "--config",
        "/data/gitea/conf/app.ini",
        *arguments,
    ]
    try:
        result = subprocess.run(
            command,
            check=False,
            capture_output=True,
            text=True,
            timeout=120,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ReconcileError(
            f"Could not execute the Gitea administration command: "
            f"{sanitize(exc, secrets)}"
        ) from None

    if result.returncode != 0:
        detail = result.stderr.strip()
        if not redact_stdout and result.stdout.strip():
            detail = f"{detail}\n{result.stdout.strip()}".strip()
        detail = sanitize(detail, secrets) or f"exit status {result.returncode}"
        raise ReconcileError(f"Gitea administration command failed: {detail}")

    if redact_stdout:
        return ""
    return result.stdout


def wait_for_gitea(timeout: int = 120) -> None:
    port = os.environ.get("TCP_PORT", "").strip()
    if not port.isdigit():
        raise ReconcileError("TCP_PORT is missing or invalid.")

    deadline = time.monotonic() + timeout
    url = f"http://127.0.0.1:{port}/api/healthz"
    last_error = "service is not ready"
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=3) as response:
                if 200 <= response.status < 300:
                    return
                last_error = f"HTTP status {response.status}"
        except (OSError, urllib.error.URLError) as exc:
            last_error = str(exc)
        time.sleep(2)
    raise ReconcileError(
        f"Gitea did not become healthy within {timeout} seconds: {last_error}"
    )


def parse_auth_sources(output: str) -> list[dict[str, str]]:
    rows = []
    for line in output.splitlines():
        cells = [cell.strip() for cell in line.split("|")]
        if len(cells) < 4 or not cells[0].isdigit():
            continue
        rows.append(
            {
                "id": cells[0],
                # Source names can contain a vertical bar. The type and
                # enabled columns are fixed and are therefore consumed from
                # the right-hand side of the table.
                "name": "|".join(cells[1:-2]).strip(),
                "type": cells[-2],
                "enabled": cells[-1].lower(),
            }
        )
    return rows


def parse_users(output: str) -> list[dict[str, str]]:
    rows = []
    for line in output.splitlines():
        cells = line.split()
        if len(cells) < 6 or not cells[0].isdigit():
            continue
        rows.append(
            {
                "id": cells[0],
                "username": cells[1],
                "email": cells[2],
                "active": cells[3].lower(),
                "admin": cells[4].lower(),
                "two_factor": cells[5].lower(),
            }
        )
    return rows


def list_auth_sources() -> list[dict[str, str]]:
    output = run_gitea(
        [
            "admin",
            "auth",
            "list",
            "--vertical-bars",
            "--min-width",
            "1",
            "--padding",
            "1",
        ]
    )
    return parse_auth_sources(output)


def managed_source(
    sources: list[dict[str, str]], *, allow_other_ldap: bool
) -> dict[str, str] | None:
    matches = [source for source in sources if source["name"] == MANAGED_SOURCE_NAME]
    if len(matches) > 1:
        raise ReconcileError(
            f"More than one authentication source is named {MANAGED_SOURCE_NAME!r}."
        )
    if matches:
        source = matches[0]
        if not source["type"].startswith("LDAP") or "BindDN" not in source["type"]:
            raise ReconcileError(
                f"Authentication source {MANAGED_SOURCE_NAME!r} exists with an "
                "incompatible type. It was not modified."
            )
        return source

    if not allow_other_ldap:
        unmanaged = [source for source in sources if source["type"].startswith("LDAP")]
        if unmanaged:
            names = ", ".join(repr(source["name"]) for source in unmanaged)
            raise ReconcileError(
                "An unmanaged LDAP authentication source already exists "
                f"({names}). Rename the intended source to "
                f"{MANAGED_SOURCE_NAME!r} or remove it before enabling managed AD."
            )
    return None


def read_recovery_credentials() -> dict[str, str] | None:
    """Read the module-owned recovery credentials, if they exist."""

    import agent

    credentials_path = Path(RECOVERY_ENV_FILE)
    try:
        credentials_path.chmod(0o600)
        values = agent.read_envfile(RECOVERY_ENV_FILE)
    except FileNotFoundError:
        return None

    username = values.get(RECOVERY_USERNAME_KEY, "").strip()
    password = values.get(RECOVERY_PASSWORD_KEY, "")
    if username != RECOVERY_USERNAME or not 32 <= len(password) <= 128:
        raise ReconcileError("The stored recovery credentials are invalid.")
    return {"username": username, "password": password}


def generate_recovery_password() -> str:
    """Return a secure URL-safe password satisfying all Gitea classes."""

    while True:
        password = secrets.token_urlsafe(36)
        if (
            any(character.islower() for character in password)
            and any(character.isupper() for character in password)
            and any(character.isdigit() for character in password)
            and any(character in "-_" for character in password)
        ):
            return password


def stage_recovery_credentials(password: str) -> Path:
    """Write new credentials to a protected temporary file."""

    import agent

    if not 32 <= len(password) <= 128:
        raise ReconcileError("Refusing to store an invalid recovery password.")
    temporary_path = Path(f"{RECOVERY_ENV_FILE}.tmp")
    temporary_path.unlink(missing_ok=True)
    try:
        # Pre-create the file so the secret is owner-only from its first byte,
        # rather than relying on the process umask until chmod runs.
        temporary_path.touch(mode=0o600, exist_ok=False)
        agent.write_envfile(
            str(temporary_path),
            {
                RECOVERY_USERNAME_KEY: RECOVERY_USERNAME,
                RECOVERY_PASSWORD_KEY: password,
            },
        )
        temporary_path.chmod(0o600)
    except Exception:
        temporary_path.unlink(missing_ok=True)
        raise
    return temporary_path


def commit_recovery_credentials(temporary_path: Path) -> None:
    """Atomically publish staged credentials with owner-only permissions."""

    os.replace(temporary_path, RECOVERY_ENV_FILE)
    Path(RECOVERY_ENV_FILE).chmod(0o600)


def recovery_admin_user() -> dict[str, str] | None:
    users = parse_users(run_gitea(["admin", "user", "list"]))
    matches = [
        user
        for user in users
        if user["username"].casefold() == RECOVERY_USERNAME.casefold()
    ]
    if len(matches) > 1:
        raise ReconcileError(
            f"More than one user matches the reserved name {RECOVERY_USERNAME!r}."
        )
    if matches:
        user = matches[0]
        if user["active"] != "true" or user["admin"] != "true":
            raise ReconcileError(
                f"The reserved recovery user {RECOVERY_USERNAME!r} already exists "
                "but is not an active administrator; it was not modified."
            )
        return user
    return None


def ensure_recovery_admin() -> None:
    if recovery_admin_user() is not None:
        return

    credentials = read_recovery_credentials()
    password = (
        credentials["password"] if credentials else generate_recovery_password()
    )
    staged_credentials = None
    if credentials is None:
        staged_credentials = stage_recovery_credentials(password)

    try:
        run_gitea(
            [
                "admin",
                "user",
                "create",
                "--username",
                RECOVERY_USERNAME,
                "--email",
                RECOVERY_EMAIL,
                "--password",
                password,
                "--admin",
                "--must-change-password=false",
            ],
            secrets=(password,),
            redact_stdout=True,
        )
        if staged_credentials is not None:
            commit_recovery_credentials(staged_credentials)
    finally:
        if staged_credentials is not None:
            staged_credentials.unlink(missing_ok=True)


def recovery_password_is_active(password: str) -> bool:
    """Resolve an ambiguous CLI failure without exposing the password in logs."""

    port = os.environ.get("TCP_PORT", "").strip()
    if not port.isdigit():
        return False
    credential = base64.b64encode(
        f"{RECOVERY_USERNAME}:{password}".encode("utf-8")
    ).decode("ascii")
    request = urllib.request.Request(f"http://127.0.0.1:{port}/api/v1/user")
    request.add_header("Authorization", f"Basic {credential}")
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            user = json.load(response)
        return (
            isinstance(user, dict)
            and str(user.get("login", "")).casefold() == RECOVERY_USERNAME.casefold()
        )
    except (OSError, urllib.error.URLError, ValueError, TypeError):
        return False


def reset_recovery_password() -> None:
    """Replace and persist the managed recovery administrator password."""

    if read_mode() not in MANAGED_MODES:
        raise ReconcileError(
            "Recovery credentials are available only in the sso, ad and local modes."
        )

    wait_for_gitea()
    ensure_recovery_admin()
    password = generate_recovery_password()
    staged_credentials = stage_recovery_credentials(password)
    try:
        try:
            run_gitea(
                [
                    "admin",
                    "user",
                    "change-password",
                    "--username",
                    RECOVERY_USERNAME,
                    "--password",
                    password,
                    "--must-change-password=false",
                ],
                secrets=(password,),
                redact_stdout=True,
            )
        except ReconcileError as exc:
            # The command can time out after Gitea has committed the change.
            # Verify the new credential before deciding whether to discard it.
            if not recovery_password_is_active(password):
                raise ReconcileError(
                    f"{exc} If the old password no longer works, repeat the "
                    "reset once Gitea is reachable."
                ) from None
        commit_recovery_credentials(staged_credentials)
    finally:
        staged_credentials.unlink(missing_ok=True)


def _escape_filter_literal(value: str) -> str:
    # Gitea applies Go's fmt.Sprintf to the complete filter. Literal percent
    # signs therefore need doubling in addition to RFC 4515 escaping.
    replacements = {
        "\\": r"\5c",
        "*": r"\2a",
        "(": r"\28",
        ")": r"\29",
        "\x00": r"\00",
        "%": "%%",
    }
    return "".join(replacements.get(character, character) for character in value)


def membership_filter(group_dn: str, nested: bool) -> str:
    escaped_dn = _escape_filter_literal(group_dn)
    if nested:
        return f"(memberOf:{LDAP_MATCHING_RULE_IN_CHAIN}:={escaped_dn})"
    return f"(memberOf={escaped_dn})"


def build_user_filter(
    user_group_dn: str, *, nested: bool, hidden_users_clause: str = ""
) -> str:
    hidden = hidden_users_clause.replace("%", "%%")
    return "".join(
        [
            "(&",
            "(objectCategory=person)",
            "(objectClass=user)",
            "(sAMAccountName=%[1]s)",
            membership_filter(user_group_dn, nested),
            f"(!(userAccountControl:{LDAP_BITWISE_AND}:=2))",
            hidden,
            ")",
        ]
    )


def build_admin_filter(admin_group_dn: str, *, nested: bool) -> str:
    return membership_filter(admin_group_dn, nested)


def _validate_loopback_host(host: str) -> None:
    if host == "localhost":
        return
    try:
        is_loopback = ipaddress.ip_address(host).is_loopback
    except ValueError:
        is_loopback = False
    if not is_loopback:
        raise ReconcileError(
            "NS8 returned a non-loopback LDAP proxy endpoint; refusing to expose "
            "the generated bind credentials to it."
        )


def resolve_ad_settings(config: AuthConfig) -> dict[str, object]:
    from agent.ldapproxy import Ldapproxy

    if not config.domain:
        raise ReconcileError("An NS8 account domain must be selected for AD login.")
    if not config.user_group or not config.admin_group:
        raise ReconcileError("Both AD group names are required.")
    if config.user_group.casefold() == config.admin_group.casefold():
        raise ReconcileError("The AD user and administrator groups must be different.")

    proxy = Ldapproxy()
    domain = proxy.get_domain(config.domain)
    if domain is None:
        raise DomainUnavailableError(
            f"The selected NS8 account domain {config.domain!r} is not available."
        )
    if domain.get("schema") != "ad":
        raise ReconcileError(
            f"The selected account domain {config.domain!r} is not Active Directory."
        )

    host = str(domain.get("host", ""))
    _validate_loopback_host(host)
    try:
        port = int(domain["port"])
    except (KeyError, TypeError, ValueError):
        raise ReconcileError("NS8 returned an invalid LDAP proxy port.") from None
    if not 1 <= port <= 65535:
        raise ReconcileError("NS8 returned an invalid LDAP proxy port.")

    base_dn = str(domain.get("base_dn", "")).strip()
    bind_dn = str(domain.get("bind_dn", "")).strip()
    bind_password = str(domain.get("bind_password", ""))
    if not base_dn or not bind_dn or not bind_password:
        raise ReconcileError("The selected NS8 AD domain is missing bind parameters.")
    user_base = config.user_search_base or f"CN=Users,{base_dn}"

    try:
        from ldap3 import BASE, NONE, SUBTREE, Connection, Server
        from ldap3.utils.conv import escape_filter_chars

        server = Server(host, port=port, connect_timeout=10, get_info=NONE)
        connection = Connection(
            server,
            user=bind_dn,
            password=bind_password,
            auto_bind=True,
            receive_timeout=15,
            raise_exceptions=True,
        )
        try:
            connection.search(
                search_base=user_base,
                search_filter="(objectClass=*)",
                search_scope=BASE,
                attributes=["distinguishedName"],
                size_limit=1,
            )
            if len(connection.entries) != 1:
                raise ReconcileError(
                    f"The AD user search base {user_base!r} does not exist or is "
                    "not readable."
                )

            def find_group(group_name: str) -> str:
                search_filter = "".join(
                    [
                        "(&",
                        "(objectCategory=group)",
                        f"(sAMAccountName={escape_filter_chars(group_name)})",
                        ")",
                    ]
                )
                connection.search(
                    search_base=base_dn,
                    search_filter=search_filter,
                    search_scope=SUBTREE,
                    attributes=["distinguishedName"],
                    size_limit=2,
                )
                if len(connection.entries) != 1:
                    raise ReconcileError(
                        f"AD group {group_name!r} was not found exactly once below "
                        f"{base_dn!r}."
                    )
                return str(connection.entries[0].entry_dn)

            user_group_dn = find_group(config.user_group)
            admin_group_dn = find_group(config.admin_group)
        finally:
            connection.unbind()
    except ReconcileError:
        raise
    except Exception as exc:
        raise ReconcileError(
            "Could not query the selected Active Directory domain: "
            f"{sanitize(exc, (bind_password,))}"
        ) from None

    if user_group_dn.casefold() == admin_group_dn.casefold():
        raise ReconcileError(
            "The AD user and administrator groups resolve to the same DN."
        )

    return {
        "port": port,
        "bind_dn": bind_dn,
        "bind_password": bind_password,
        "user_base": user_base,
        "user_filter": build_user_filter(
            user_group_dn,
            nested=config.nested_groups,
            hidden_users_clause=proxy.get_ldap_users_search_filter_clause(
                config.domain
            ),
        ),
        "admin_filter": build_admin_filter(
            admin_group_dn, nested=config.nested_groups
        ),
    }


def ldap_source_arguments(settings: dict[str, object]) -> list[str]:
    return [
        "--name",
        MANAGED_SOURCE_NAME,
        "--active",
        "--security-protocol",
        "Unencrypted",
        "--host",
        CONTAINER_LDAP_HOST,
        "--port",
        str(settings["port"]),
        "--user-search-base",
        str(settings["user_base"]),
        "--user-filter",
        str(settings["user_filter"]),
        "--admin-filter",
        str(settings["admin_filter"]),
        "--restricted-filter",
        "",
        "--username-attribute",
        "sAMAccountName",
        "--firstname-attribute",
        "givenName",
        "--surname-attribute",
        "sn",
        "--email-attribute",
        "mail",
        "--public-ssh-key-attribute",
        "",
        "--avatar-attribute",
        "",
        "--bind-dn",
        str(settings["bind_dn"]),
        "--bind-password",
        str(settings["bind_password"]),
        "--synchronize-users",
        "--page-size",
        "1000",
        "--skip-tls-verify=false",
        "--attributes-in-bind=false",
        "--allow-deactivate-all=false",
        "--enable-groups=false",
        "--ssh-keys-are-verified=false",
        "--group-team-map-removal=false",
    ]


def apply_managed_source(
    sources: list[dict[str, str]], settings: dict[str, object]
) -> None:
    source = managed_source(sources, allow_other_ldap=False)
    arguments = ldap_source_arguments(settings)
    if source is None:
        command = ["admin", "auth", "add-ldap", *arguments]
    else:
        command = [
            "admin",
            "auth",
            "update-ldap",
            "--id",
            source["id"],
            *arguments,
        ]
    bind_password = str(settings["bind_password"])
    run_gitea(command, secrets=(bind_password,))

    verified = managed_source(list_auth_sources(), allow_other_ldap=True)
    if verified is None or verified["enabled"] != "true":
        raise ReconcileError("The managed AD authentication source is not active.")


def reconcile_ad(config: AuthConfig) -> None:
    sources = list_auth_sources()
    try:
        settings = resolve_ad_settings(config)
    except DomainUnavailableError as exc:
        # A restored or cloned module can refer to a domain that is not
        # installed in the target cluster yet. Keep the recovery account and
        # the web route usable; the user-domain-changed event retries.
        print(f"Gitea AD login is inactive: {exc}", file=sys.stderr)
        return
    apply_managed_source(sources, settings)


@dataclass(frozen=True)
class SsoConfig:
    domain: str
    applied: str
    admin_group: str = ""
    # The LDAP group the module expects for its IdP client. The IdP lets only
    # an administrator assign it, the module declares it and reports the state.
    access_group: str = ""


def read_sso_config() -> SsoConfig:
    import agent

    try:
        values = agent.read_envfile(SSO_ENV_FILE)
    except FileNotFoundError:
        values = {}
    return SsoConfig(
        domain=values.get("GITEA_SSO_DOMAIN", "").strip(),
        applied=values.get("GITEA_SSO_APPLIED", "").strip(),
        admin_group=values.get("GITEA_SSO_ADMIN_GROUP", "").strip(),
        access_group=values.get("GITEA_SSO_ACCESS_GROUP", "").strip(),
    )


def write_sso_applied(config: SsoConfig, applied: str) -> None:
    import agent

    agent.write_envfile(
        SSO_ENV_FILE,
        {
            "GITEA_SSO_DOMAIN": config.domain,
            "GITEA_SSO_ADMIN_GROUP": config.admin_group,
            "GITEA_SSO_ACCESS_GROUP": config.access_group,
            "GITEA_SSO_APPLIED": applied,
        },
    )
    os.chmod(SSO_ENV_FILE, 0o600)


def discover_idp() -> str:
    """Module ID of the one OIDC provider of the cluster (service discovery)."""

    import agent

    rdb = agent.redis_connect(use_replica=True)
    providers = agent.list_service_providers(rdb, "oidc", "http")
    ids = sorted({str(p.get("module_id", "")) for p in providers if p.get("module_id")})
    if len(ids) != 1:
        raise ReconcileError(
            "Exactly one OIDC provider module is required, found "
            f"{len(ids)}. Install the idp-reworked module first."
        )
    return ids[0]


def application_host() -> str:
    import agent

    host = os.environ.get("TRAEFIK_HOST", "").strip()
    if not host:
        host = agent.read_envfile("environment").get("TRAEFIK_HOST", "").strip()
    if not host:
        raise ReconcileError("The application host name is not configured.")
    return host


def adopt_access_group(config: SsoConfig, idp_module: str) -> SsoConfig:
    """Instances of earlier versions stored no access group. Keep the group the
    IdP enforces for them, so that the update never locks users out; without
    any group the default is declared."""

    if config.access_group:
        return config
    group = DEFAULT_ACCESS_GROUP
    try:
        state = idp_client_access(config, idp_module)
        if state.get("enforced") and isinstance(state.get("group"), str) and state["group"]:
            group = state["group"]
    except ReconcileError:
        pass
    adopted = replace(config, access_group=group)
    write_sso_applied(adopted, adopted.applied)
    return adopted


def register_sso_client(config: SsoConfig, host: str, idp_module: str) -> dict[str, str]:
    """Create or update this module's OIDC client; the IdP keeps its secret."""

    import agent.tasks

    callback = f"https://{host}/user/oauth2/{SSO_SOURCE_NAME}/callback"
    try:
        response = agent.tasks.run(
            agent_id="module/" + idp_module,
            action="register-client",
            data={
                "domain": config.domain,
                "redirect_uris": [callback],
                "post_logout_redirect_uris": [f"https://{host}/"],
                "web_origins": [f"https://{host}"],
                # Fail closed: nobody signs in until an IdP administrator
                # assigns the LDAP group on the IdP access page. The module
                # declares the group it expects; the IdP then rejects any
                # other group (state "mismatch"). The IdP never clears this
                # flag, so a client that is deleted and registered again
                # cannot lose its restriction.
                "access_required": True,
                "expected_access_group": config.access_group,
                # Current LDAP memberships in the administrator group, read
                # live by the IdP at every token. An IdP without this feature
                # ignores the attribute.
                "groups_claim": [config.admin_group] if config.admin_group else [],
            },
            extra={"isNotificationHidden": True},
        )
    except Exception as exc:
        raise ReconcileError(
            f"The IdP register-client task could not run: {type(exc).__name__}."
        ) from None
    if response.get("exit_code") != 0:
        raise ReconcileError(
            f"The IdP {idp_module} rejected register-client for domain "
            f"{config.domain}. Check that the module is bound to the domain and "
            f"that the LDAP group {config.access_group!r} exists in it."
        )
    output = response.get("output")
    registration = json.loads(output) if isinstance(output, str) else output
    for key in ("client_id", "client_secret", "issuer"):
        if not isinstance(registration.get(key), str) or not registration[key]:
            raise ReconcileError(f"The IdP registration lacks {key}.")
    return registration


def restart_gitea() -> None:
    subprocess.run(["systemctl", "--user", "restart", "gitea.service"], check=True)
    wait_for_gitea()


def gitea_started_at() -> float | None:
    """Start time (epoch) of the running gitea-app container, if it can be read."""

    try:
        result = subprocess.run(
            ["podman", "inspect", "gitea-app", "--format", "{{.State.StartedAt}}"],
            capture_output=True, text=True, timeout=30, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if result.returncode != 0:
        return None
    # "2026-12-27 15:04:05.123456789 +0000 UTC"
    parts = result.stdout.split()
    if len(parts) < 3:
        return None
    try:
        from datetime import datetime

        clock, _, fraction = parts[1].partition(".")
        stamp = datetime.strptime(
            f"{parts[0]} {clock}.{(fraction + '000000')[:6]} {parts[2]}", "%Y-%m-%d %H:%M:%S.%f %z"
        )
        return stamp.timestamp()
    except ValueError:
        return None


def settle_pending_restart() -> None:
    """Finish a restart that an earlier run could not complete.

    The restart that applies a changed source can end the process that asked for
    it (the start hook of gitea-app). The applied fingerprint and this marker are
    therefore stored before the restart; a later run only has to see that Gitea
    started after the marker, or to restart once more."""

    try:
        pending = float(Path(RESTART_PENDING_FILE).read_text(encoding="utf-8").strip())
    except (FileNotFoundError, ValueError):
        return
    started = gitea_started_at()
    if started is None or started <= pending:
        restart_gitea()
    Path(RESTART_PENDING_FILE).unlink(missing_ok=True)


def reconcile_sso() -> None:
    """Keep the OIDC source of the IdP in sync with the module settings."""

    config = read_sso_config()
    sources = list_auth_sources()
    matches = [s for s in sources if s["name"] == SSO_SOURCE_NAME]
    if len(matches) > 1:
        raise ReconcileError(f"More than one authentication source is named {SSO_SOURCE_NAME!r}.")
    source = matches[0] if matches else None
    if source is not None and not source["type"].startswith("OAuth2"):
        raise ReconcileError(
            f"Authentication source {SSO_SOURCE_NAME!r} exists with an incompatible type. "
            "It was not modified."
        )

    host = application_host()
    idp_module = discover_idp()
    config = adopt_access_group(config, idp_module)
    registration = register_sso_client(config, host, idp_module)
    discovery = registration["issuer"].rstrip("/") + "/.well-known/openid-configuration"
    fingerprint = hashlib.sha256(
        "\0".join(
            [
                registration["client_id"], registration["client_secret"], discovery,
                SSO_SCOPES, config.admin_group,
            ]
        ).encode()
    ).hexdigest()
    if source is not None and config.applied == fingerprint:
        settle_pending_restart()
        return

    arguments = [
        "--name", SSO_SOURCE_NAME,
        "--provider", "openidConnect",
        "--key", registration["client_id"],
        "--secret", registration["client_secret"],
        "--auto-discover-url", discovery,
        "--scopes", SSO_SCOPES,
        # Two-factor authentication is the user's own choice in Gitea.
        "--skip-local-2fa=false",
    ]
    if config.admin_group:
        arguments += ["--group-claim-name", SSO_GROUPS_CLAIM, "--admin-group", config.admin_group]
    elif source is not None:
        arguments += ["--group-claim-name", "", "--admin-group", ""]
    secret = registration["client_secret"]
    if source is None:
        run_gitea(["admin", "auth", "add-oauth", *arguments], secrets=(secret,))
    else:
        run_gitea(
            ["admin", "auth", "update-oauth", "--id", source["id"], *arguments],
            secrets=(secret,),
        )
    verified = [s for s in list_auth_sources() if s["name"] == SSO_SOURCE_NAME]
    if len(verified) != 1 or verified[0]["enabled"] != "true":
        raise ReconcileError("The SSO authentication source is not active.")
    if source is None:
        write_sso_applied(config, fingerprint)
        return
    # Gitea keeps the old provider settings in memory until it restarts. When
    # this runs in the start hook of gitea-app the restart ends this very
    # process: remember the need and the applied state first, then restart.
    Path(RESTART_PENDING_FILE).write_text(f"{time.time():.6f}\n", encoding="utf-8")
    write_sso_applied(config, fingerprint)
    restart_gitea()
    Path(RESTART_PENDING_FILE).unlink(missing_ok=True)


def reconcile(strict: bool = False) -> None:
    """Apply the mode. Manual and pending instances belong to Gitea."""

    mode = read_mode()
    if mode not in MANAGED_MODES:
        return
    wait_for_gitea()
    ensure_recovery_admin()
    try:
        if mode == "ad":
            reconcile_ad(read_auth_config())
        elif mode == "sso":
            reconcile_sso()
    except ReconcileError as exc:
        # Restore, clone and domain events must not fail because the IdP or
        # the domain is temporarily missing; configure-module passes --strict.
        print(f"Gitea {mode} reconciliation failed: {exc}", file=sys.stderr)
        if strict:
            raise


# ---------------------------------------------------------------------------
# Access revocation: the IdP stops new SSO logins of users outside its access
# group, but Gitea keeps their sessions, tokens and SSH keys. A timer locks
# the Gitea account (prohibit_login) of SSO users who left the group and
# unlocks the accounts it locked itself when they return. Nothing is deleted.
# ---------------------------------------------------------------------------


def idp_client_access(config: SsoConfig, idp_module: str) -> dict:
    """The raw access state of this module's client, as the IdP reports it."""

    try:
        return gitea_idp_access.client_access(config.domain, idp_module)
    except gitea_idp_access.AccessError as exc:
        raise ReconcileError(str(exc)) from None


classify_access = gitea_idp_access.classify_access


def idp_access_group(config: SsoConfig, idp_module: str) -> str:
    """The LDAP group of the IdP policy, only if it is the expected one."""

    state = idp_client_access(config, idp_module)
    group = state.get("group")
    if classify_access(state, config.access_group) != "ok" or not isinstance(group, str) or not group:
        raise ReconcileError(
            "The IdP client has no active access group "
            f"{config.access_group!r}; no account was changed."
        )
    return group


@dataclass(frozen=True)
class DirectoryMembers:
    """Enabled direct members of a directory group: stable object GUIDs (the
    IdP ldap_uuid claim) and case-folded sAMAccountNames (weak, mutable)."""

    names: frozenset[str] = frozenset()
    guids: frozenset[str] = frozenset()


def normalize_guid(value: object) -> str:
    """objectGUID / ldap_uuid text in one comparable form (no braces, lower case)."""

    if isinstance(value, bytes):
        try:
            import uuid

            return str(uuid.UUID(bytes_le=value))
        except ValueError:
            return ""
    return str(value or "").strip().strip("{}").casefold()


def ldap_group_members(domain_name: str, group_name: str) -> DirectoryMembers:
    """Enabled direct members of a group (GUIDs and case-folded names)."""

    from agent.ldapproxy import Ldapproxy

    proxy = Ldapproxy()
    domain = proxy.get_domain(domain_name)
    if domain is None:
        raise ReconcileError(f"The account domain {domain_name!r} is not available.")
    host = str(domain.get("host", ""))
    _validate_loopback_host(host)
    base_dn = str(domain.get("base_dn", "")).strip()
    bind_dn = str(domain.get("bind_dn", "")).strip()
    bind_password = str(domain.get("bind_password", ""))
    try:
        port = int(domain["port"])
    except (KeyError, TypeError, ValueError):
        raise ReconcileError("NS8 returned an invalid LDAP proxy port.") from None
    if not base_dn or not bind_dn or not bind_password:
        raise ReconcileError("The account domain is missing LDAP bind parameters.")
    try:
        from ldap3 import NONE, SUBTREE, Connection, Server
        from ldap3.utils.conv import escape_filter_chars

        connection = Connection(
            Server(host, port=port, connect_timeout=10, get_info=NONE),
            user=bind_dn,
            password=bind_password,
            auto_bind=True,
            receive_timeout=15,
            raise_exceptions=True,
        )
        try:
            escaped = escape_filter_chars(group_name)
            connection.search(
                search_base=base_dn,
                search_filter=(
                    "(&(objectCategory=group)"
                    f"(|(sAMAccountName={escaped})(cn={escaped})))"
                ),
                search_scope=SUBTREE,
                attributes=["distinguishedName"],
                size_limit=2,
            )
            if len(connection.entries) != 1:
                raise ReconcileError(
                    f"The group {group_name!r} was not found exactly once in the directory."
                )
            group_dn = str(connection.entries[0].entry_dn)
            members: set[str] = set()
            guids: set[str] = set()
            entries = connection.extend.standard.paged_search(
                base_dn,
                "".join(
                    [
                        "(&(objectCategory=person)(objectClass=user)",
                        membership_filter(group_dn, False),
                        f"(!(userAccountControl:{LDAP_BITWISE_AND}:=2))",
                        proxy.get_ldap_users_search_filter_clause(domain_name),
                        ")",
                    ]
                ),
                search_scope=SUBTREE,
                attributes=["sAMAccountName", "objectGUID"],
                paged_size=500,
                generator=True,
            )
            for entry in entries:
                name = (entry.get("attributes") or {}).get("sAMAccountName")
                if isinstance(name, list):
                    name = name[0] if name else None
                guid = (entry.get("attributes") or {}).get("objectGUID")
                if isinstance(guid, list):
                    guid = guid[0] if guid else None
                if name:
                    members.add(str(name).casefold())
                if guid:
                    guids.add(normalize_guid(guid))
            return DirectoryMembers(frozenset(members), frozenset(guids))
        finally:
            connection.unbind()
    except ReconcileError:
        raise
    except Exception as exc:
        raise ReconcileError(
            "Could not read the group members from the directory: "
            f"{sanitize(exc, (bind_password,))}"
        ) from None


@dataclass(frozen=True)
class SsoIdentity:
    """One way an account signs in through the ns8-sso source."""

    subject: str  # OIDC sub as Gitea stores it (external_id / primary login_name)
    claims: dict  # claims of the last sign-in (external_login_user.raw_data)
    primary: bool = False
    linked: bool = False


@dataclass(frozen=True)
class LinkedAccount:
    user_id: int
    name: str
    identities: tuple[SsoIdentity, ...]


LINKED_ACCOUNTS_SQL = (
    "select json_build_object('id', u.id, 'name', u.name, "
    "'primary_subject', case when u.login_source = s.id then u.login_name end, "
    "'links', coalesce((select json_agg(json_build_object('external_id', e.external_id, "
    "'raw_data', e.raw_data) order by e.external_id) from external_login_user e "
    "where e.user_id = u.id and e.login_source_id = s.id), '[]'::json))::text "
    'from "user" u join login_source s on s.name = \'' + SSO_SOURCE_NAME + "' "
    "where u.login_source = s.id or exists (select 1 from external_login_user e "
    "where e.user_id = u.id and e.login_source_id = s.id) order by u.id;"
)


def parse_linked_accounts(output: str) -> list[LinkedAccount]:
    accounts = []
    for line in output.splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        identities: dict[str, SsoIdentity] = {}
        for link in row.get("links") or []:
            claims = link.get("raw_data")
            if isinstance(claims, str):
                try:
                    claims = json.loads(claims) if claims.strip() else {}
                except ValueError:
                    claims = {}
            subject = str(link.get("external_id") or "")
            identities[subject] = SsoIdentity(subject, claims if isinstance(claims, dict) else {}, linked=True)
        primary = row.get("primary_subject")
        if primary:
            known = identities.get(str(primary))
            identities[str(primary)] = SsoIdentity(
                str(primary), known.claims if known else {}, primary=True, linked=known is not None
            )
        accounts.append(LinkedAccount(int(row["id"]), str(row["name"]), tuple(identities.values())))
    return accounts


def linked_sso_accounts() -> list[LinkedAccount]:
    """Accounts that sign in through ns8-sso as primary source or by an external link, once each."""

    try:
        result = subprocess.run(
            [
                "podman", "exec", "-i", "postgresql-app", "sh", "-ceu",
                'exec psql -At -U "$POSTGRES_USER" -d "$POSTGRES_DB"',
            ],
            input=LINKED_ACCOUNTS_SQL, capture_output=True, text=True, timeout=60, check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ReconcileError(f"The database query failed: {type(exc).__name__}.") from None
    if result.returncode != 0:
        raise ReconcileError("The database query for SSO users failed.")
    return parse_linked_accounts(result.stdout)


def identity_membership(identity: SsoIdentity, members: DirectoryMembers) -> tuple[bool | None, bool]:
    """(is member / None if unknown, weak) for one subject.

    The stable key is the IdP ldap_uuid claim (the directory object GUID) of that
    very subject. Without it only the preferred_username claim of the subject's
    last sign-in is known: weak, because directory names can be reused. A weak
    name can only argue AGAINST membership (the name left the group); a name
    that is still in the group proves nothing (the name may belong to somebody
    else now), so it is unknown. The local Gitea account name is never used."""

    guid = normalize_guid(identity.claims.get("ldap_uuid"))
    if guid:
        return guid in members.guids, False
    username = identity.claims.get("preferred_username")
    if isinstance(username, str) and username.strip():
        if username.strip().casefold() in members.names:
            return None, True
        return False, True
    return None, False


def judge_account(account: LinkedAccount, members: DirectoryMembers) -> tuple[str, list[str]]:
    """member / revoked / unresolved for all identities of an account.

    Any identity that is provably outside the group revokes the account (an
    account that two people can reach is not kept open by the other one);
    unknown identities never count as members."""

    notes = []
    states = []
    for identity in account.identities:
        state, weak = identity_membership(identity, members)
        states.append(state)
        if state is None:
            notes.append(f"subject {identity.subject or '?'} has no ldap_uuid or preferred_username on record")
        elif weak:
            notes.append(f"subject {identity.subject} is only known by its last username claim")
    if any(state is False for state in states):
        if any(state is True for state in states):
            notes.append("identities of different directory state share this account")
        return "revoked", notes
    if not states:
        return "unresolved", notes
    if any(state is None for state in states):
        if any(state is True for state in states):
            # A known member and an identity that cannot be tied to the directory
            # reach the same account: nobody can prove who is behind it.
            notes.append(
                "locked fail-closed: an identity of this account cannot be resolved to a directory "
                "user while another one can; remove the unknown external link or have that subject "
                "sign in once so that its ldap_uuid is recorded"
            )
            return "revoked", notes
        if len(account.identities) > 1:
            # Two or more subjects reach one account and NONE can be tied to the directory (cold
            # state: link claims gone, no recorded GUID). Nobody can prove who is behind it, and
            # each of them can use the account's sessions and tokens: fail closed, not "unresolved".
            # A single unknown identity stays unresolved (a historic, never observed account).
            notes.append(
                "locked fail-closed: %d identities share this account and none can be resolved to a "
                "directory user (no ldap_uuid on record); remove the external links that are not "
                "the owner's in the Gitea administration, or let the owner sign in again once the "
                "lock is lifted by an administrator so that the ldap_uuid is recorded" % len(account.identities)
            )
            return "revoked", notes
        return "unresolved", notes
    return "member", notes


def read_identity_map() -> dict[str, str]:
    """subject -> directory object GUID, as seen in earlier sign-ins (Gitea keeps
    raw claims only while an external link exists)."""

    try:
        with open(IDENTITY_MAP_FILE, encoding="utf-8") as handle:
            data = json.load(handle)
    except (FileNotFoundError, ValueError):
        return {}
    known = data.get("subjects", {}) if isinstance(data, dict) else {}
    return {str(k): normalize_guid(v) for k, v in known.items() if normalize_guid(v)}


def write_identity_map(mapping: dict[str, str]) -> None:
    temporary = IDENTITY_MAP_FILE + ".tmp"
    with open(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8") as handle:
        json.dump({"version": 1, "subjects": dict(sorted(mapping.items()))}, handle)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, IDENTITY_MAP_FILE)


def resolve_identities(accounts: list[LinkedAccount], mapping: dict[str, str]) -> tuple[list[LinkedAccount], dict[str, str]]:
    """Remember every subject->GUID seen and use it where the link record has no
    claim (primary-only accounts, links created before the claim existed).
    A recorded GUID never overrides a fresh claim."""

    updated = dict(mapping)
    resolved = []
    for account in accounts:
        identities = []
        for identity in account.identities:
            guid = normalize_guid(identity.claims.get("ldap_uuid"))
            if guid and identity.subject:
                updated[identity.subject] = guid
            elif identity.subject and identity.subject in updated:
                identity = SsoIdentity(
                    identity.subject, dict(identity.claims, ldap_uuid=updated[identity.subject]),
                    primary=identity.primary, linked=identity.linked,
                )
            identities.append(identity)
        resolved.append(LinkedAccount(account.user_id, account.name, tuple(identities)))
    return resolved, updated


def group_claim_evidence(identity: SsoIdentity, group: str) -> bool:
    """Did the last sign-in of this subject carry the administrator group? Then
    Gitea itself made the account administrator from that claim."""

    groups = identity.claims.get("groups")
    if not isinstance(groups, list) or not group:
        return False
    wanted = group.strip().strip("/").casefold()
    return any(isinstance(g, str) and g.strip().strip("/").casefold() == wanted for g in groups)


class GiteaApi:
    """Administration API of the local Gitea, as the recovery administrator."""

    def __init__(self, credentials: dict[str, str]):
        port = os.environ.get("TCP_PORT", "").strip()
        if not port.isdigit():
            raise ReconcileError("TCP_PORT is missing or invalid.")
        self.base = f"http://127.0.0.1:{port}/api/v1"
        token = base64.b64encode(f"{credentials['username']}:{credentials['password']}".encode()).decode()
        authorization = f"Basic {token}"
        self.headers = {"Authorization": authorization, "Content-Type": "application/json"}

    def request(self, method: str, path: str, body: object = None) -> object:
        data = None if body is None else json.dumps(body).encode()
        request = urllib.request.Request(
            self.base + path, data=data, headers=self.headers, method=method
        )
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                payload = response.read()
        except urllib.error.HTTPError as exc:
            raise ReconcileError(f"Gitea API {method} {path.split('?')[0]}: HTTP {exc.code}") from None
        except (OSError, urllib.error.URLError) as exc:
            raise ReconcileError(f"Gitea API {method} {path.split('?')[0]} failed: {type(exc).__name__}") from None
        return json.loads(payload) if payload else None

    def users(self) -> dict[str, dict]:
        found: dict[str, dict] = {}
        page = 1
        while True:
            chunk = self.request("GET", f"/admin/users?limit=50&page={page}")
            if not chunk:
                return found
            for user in chunk:
                found[user["login"]] = user
            page += 1

    def set_admin(self, user: dict, value: bool) -> None:
        self.request(
            "PATCH",
            "/admin/users/" + urllib.parse.quote(user["login"], safe=""),
            {
                "login_name": user.get("login_name", ""),
                "source_id": user.get("source_id", 0),
                "admin": value,
            },
        )

    def set_prohibit_login(self, user: dict, value: bool) -> None:
        # The edit endpoint requires the account's current login source, so
        # the account is edited with exactly its own values.
        self.request(
            "PATCH",
            "/admin/users/" + urllib.parse.quote(user["login"], safe=""),
            {
                "login_name": user.get("login_name", ""),
                "source_id": user.get("source_id", 0),
                "prohibit_login": value,
            },
        )


@dataclass
class RevokeLedger:
    """What this module changed itself, by Gitea user id (stable across renames).

    locks:  accounts locked because they left the access group
    admins: SSO accounts seen as administrator while in the administrator group;
            only these may lose is_admin again, administrators made by hand never do
    """

    locks: set[int]
    admins: set[int]


def read_revoke_ledger(accounts: dict[str, dict] | None = None) -> RevokeLedger:
    try:
        with open(REVOKE_LOCKS_FILE, encoding="utf-8") as handle:
            data = json.load(handle)
    except FileNotFoundError:
        return RevokeLedger(set(), set())
    if isinstance(data, list):
        # Version 1 kept account names of the locks
        ids = {a.get("login"): int(a["id"]) for a in (accounts or {}).values() if "id" in a}
        return RevokeLedger({ids[str(n)] for n in data if str(n) in ids}, set())
    return RevokeLedger({int(i) for i in data.get("locks", [])}, {int(i) for i in data.get("admins", [])})


def write_revoke_ledger(ledger: RevokeLedger) -> None:
    temporary = REVOKE_LOCKS_FILE + ".tmp"
    with open(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8") as handle:
        json.dump({"version": 2, "locks": sorted(ledger.locks), "admins": sorted(ledger.admins)}, handle)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(temporary, REVOKE_LOCKS_FILE)


def write_revoke_status(**values: object) -> None:
    temporary = REVOKE_STATUS_FILE + ".tmp"
    values["time"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    with open(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8") as handle:
        json.dump(values, handle)
    os.replace(temporary, REVOKE_STATUS_FILE)


def revoke_sso_access() -> dict[str, object]:
    """Lock SSO accounts outside the IdP access group; unlock returning ones."""

    if read_mode() != "sso":
        return {"skipped": "not in sso mode"}
    config = read_sso_config()
    if not config.domain:
        return {"skipped": "no domain"}
    idp_module = discover_idp()
    if subprocess.run(
        ["systemctl", "--user", "is-active", "--quiet", "gitea-app.service"], check=False
    ).returncode != 0:
        return {"skipped": "gitea is not running"}
    credentials = read_recovery_credentials()
    if credentials is None:
        raise ReconcileError("The recovery administrator is not available.")

    group = idp_access_group(config, idp_module)
    members = ldap_group_members(config.domain, group)
    admin_members = ldap_group_members(config.domain, config.admin_group) if config.admin_group else None
    api = GiteaApi(credentials)
    accounts = api.users()
    by_id = {int(a["id"]): a for a in accounts.values() if "id" in a}
    identity_map = read_identity_map()
    linked, new_map = resolve_identities(linked_sso_accounts(), identity_map)
    if new_map != identity_map:
        write_identity_map(new_map)
    ledger = read_revoke_ledger(accounts)
    blocked: list[str] = []
    unblocked: list[str] = []
    demoted: list[str] = []
    failed: list[str] = []
    unresolved: dict[str, list[str]] = {}
    shared: dict[str, int] = {}
    weak: dict[str, list[str]] = {}
    verdicts: dict[int, str] = {}

    for item in linked:
        account = by_id.get(item.user_id)
        if account is None or account["login"] == RECOVERY_USERNAME:
            continue
        verdict, notes = judge_account(item, members)
        verdicts[item.user_id] = verdict
        name = account["login"]
        if len(item.identities) > 1:
            shared[name] = len(item.identities)
        if verdict == "unresolved":
            unresolved[name] = notes
        elif notes:
            weak[name] = notes
        if verdict != "revoked":
            continue
        if account.get("prohibit_login"):
            # Locked by an administrator or by an earlier run: keep it, and
            # only own the lock if this module placed it.
            continue
        try:
            api.set_prohibit_login(account, True)
        except ReconcileError:
            failed.append(name)
            continue
        account["prohibit_login"] = True
        ledger.locks.add(item.user_id)
        write_revoke_ledger(ledger)
        blocked.append(name)

    for user_id in sorted(ledger.locks):
        account = by_id.get(user_id)
        if account is None or not account.get("prohibit_login"):
            ledger.locks.discard(user_id)  # deleted, or an administrator unlocked it
        elif verdicts.get(user_id) == "member":
            try:
                api.set_prohibit_login(account, False)
            except ReconcileError:
                failed.append(account["login"])
                continue
            ledger.locks.discard(user_id)
            unblocked.append(account["login"])

    if admin_members is not None:
        # The administrator group is authoritative only for the administrators it
        # granted itself: Gitea applies it at sign-in, this keeps it true later.
        for item in linked:
            account = by_id.get(item.user_id)
            if account is None or account["login"] == RECOVERY_USERNAME or not account.get("is_admin"):
                continue
            states = [identity_membership(i, admin_members)[0] for i in item.identities]
            # Ownership: seen as administrator while in the group, or the last
            # sign-in carried the group claim (Gitea made this administrator
            # itself, even if this timer never observed the account).
            granted_by_group = any(group_claim_evidence(i, config.admin_group) for i in item.identities)
            if any(state is True for state in states):
                ledger.admins.add(item.user_id)
            elif (
                (item.user_id in ledger.admins or granted_by_group)
                and states and all(state is False for state in states)
            ):
                try:
                    api.set_admin(account, False)
                except ReconcileError:
                    failed.append(account["login"])
                    continue
                ledger.admins.discard(item.user_id)
                demoted.append(account["login"])
    ledger.admins &= set(by_id)
    write_revoke_ledger(ledger)

    report = {
        "group": group, "blocked": blocked, "unblocked": unblocked, "demoted": demoted,
        "failed": failed, "unresolved": unresolved, "weak_identity": weak,
        # accounts that more than one directory subject can sign in to (e.g. linked
        # automatically by e-mail): visible for the owner, judged fail-closed
        "multiple_identities": shared,
    }
    write_revoke_status(**report, error="")
    if failed:
        raise ReconcileError(f"{len(failed)} account(s) could not be updated.")
    return report


def revoke_main() -> int:
    with authentication_lock():
        try:
            report = revoke_sso_access()
        except ReconcileError as exc:
            write_revoke_status(error=str(exc))
            print(f"Gitea SSO access revocation failed: {exc}", file=sys.stderr)
            return 1
        except Exception as exc:
            write_revoke_status(error=type(exc).__name__)
            print(
                f"Gitea SSO access revocation failed with an unexpected {type(exc).__name__}.",
                file=sys.stderr,
            )
            return 1
    print("Gitea SSO access revocation: " + json.dumps(report), file=sys.stderr)
    return 0


def main(argv: list[str] | None = None) -> int:
    strict = "--strict" in (sys.argv[1:] if argv is None else argv)
    with authentication_lock():
        try:
            reconcile(strict)
        except ReconcileError as exc:
            print(f"Gitea authentication reconciliation failed: {exc}", file=sys.stderr)
            return 1
        except Exception as exc:  # Do not risk logging secrets from object reprs.
            print(
                "Gitea authentication reconciliation failed with an unexpected "
                f"{type(exc).__name__}.",
                file=sys.stderr,
            )
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
