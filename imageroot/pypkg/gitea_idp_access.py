# SPDX-License-Identifier: GPL-3.0-or-later
"""State of the IdP access policy of this module's OIDC client.

Shared by the actions (settings page) and the reconciler. The IdP lets only an
administrator assign the LDAP group; the module declares the group it expects
(``expected_access_group``) and reports whether the IdP enforces it.
"""

import json

DEFAULT_ACCESS_GROUP = "services_gitea"


class AccessError(Exception):
    """The access state could not be read; the message is safe to log."""


def client_access(domain: str, idp_module: str) -> dict:
    import agent.tasks

    try:
        response = agent.tasks.run(
            agent_id="module/" + idp_module,
            action="get-client-access",
            data={"domain": domain},
            extra={"isNotificationHidden": True},
        )
    except Exception as exc:
        raise AccessError(
            f"The IdP access state could not be read: {type(exc).__name__}."
        ) from None
    if response.get("exit_code") != 0:
        raise AccessError("The IdP refused to report the client access state.")
    output = response.get("output")
    state = json.loads(output) if isinstance(output, str) else output
    if not isinstance(state, dict):
        raise AccessError("The IdP returned an invalid client access state.")
    return state


def classify_access(state: dict, expected: str) -> str:
    """ok: the expected group is enforced; pending: no group assigned yet;
    mismatch: another group is assigned; broken: the policy is incomplete."""

    group = state.get("group")
    issues = state.get("issues") or []
    if state.get("enforced") and group == expected:
        return "ok"
    if issues == ["required_policy_missing"]:
        return "pending"
    if "expected_group_mismatch" in issues or (
        state.get("enforced") and isinstance(group, str) and group != expected
    ):
        return "mismatch"
    return "broken"
