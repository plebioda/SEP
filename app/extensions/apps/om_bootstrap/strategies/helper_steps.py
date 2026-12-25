# Copyright (C) 2026 Percona LLC
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program. If not, see <https://www.gnu.org/licenses/>.

"""Render privileged step work as calls to the host's Operations helper.

On a host whose admin set up ``pmm-operations``, the agent's account may run only
the helper's fixed command lines as root. A step then runs as the account, and each
privileged action is one JSON request to ``helper run <group>``. A value too large
or too secret for a request, a config or a keyFile, travels as a ``0600`` file in
the account's spool named by its SHA-256, and the request names the digest. The
helper checks every request against the grants on the host.
"""

import base64
import hashlib
import json
import shlex
from enum import StrEnum

from app.extensions.apps.om_bootstrap.strategy import RunElevation
from app.extensions.apps.shared.om.capability import (
    DROP_EXIT_KEY,
    DROP_OUTPUT_KEY,
    OPERATIONS_HELPER_PATH,
    permissions_report_script,
)

__all__ = [
    "HELPER_PATH",
    "KEPT_PREFIX",
    "PAYLOAD_DIR",
    "PMM_USER_MAX_LENGTH",
    "REQUEST_DIR",
    "HelperGroup",
    "call",
    "drop_script",
    "kept_notes",
    "payload",
    "preamble",
    "request_script",
    "soft_call",
]

#: The helper's fixed path, as the capability probe reads it.
HELPER_PATH = OPERATIONS_HELPER_PATH
#: The longest PMM user name the helper records with a drop, in characters.
PMM_USER_MAX_LENGTH = 128
#: Where the account leaves payloads the helper reads by digest.
PAYLOAD_DIR = "/var/spool/pmm-operations/agent/payloads"
#: Where the account leaves a plan for the host admin to approve by its code.
REQUEST_DIR = "/var/spool/pmm-operations/agent/requests"
#: The helper's exit code for a request it refused.
EXIT_REFUSED = 77
#: Starts the line a step prints for something it left on the host.
KEPT_PREFIX = "om-kept: "


class HelperGroup(StrEnum):
    """Name the helper's permission groups, as its command line takes them."""

    SERVICE = "mongodb-service"
    CONFIG = "mongodb-config"
    PACKAGES = "mongodb-packages"
    REMOVE = "mongodb-remove"


def _front(elevation: RunElevation) -> str:
    """Return the command prefix that reaches the helper.

    :param elevation: How the helper is reached on the host.
    :return: ``"sudo -n "`` or an empty prefix.
    :raises ValueError: If ``elevation`` does not route through the helper.
    """
    if elevation is RunElevation.SUDO:
        raise ValueError("a sudo run does not call the helper")
    return "sudo -n " if elevation is RunElevation.HELPER_SUDO else ""


def preamble(elevation: RunElevation) -> str:
    """Return the shell functions a helper-routed step calls.

    ``om_helper`` sends one request and fails the step with the helper's own
    message when it refuses; payloads the step wrote are removed when it exits,
    killed or not.

    :param elevation: How the helper is reached on the host.
    :return: The shell lines, ending with a newline.
    """
    return (
        "umask 077\n"
        "om_payloads=\n"
        "trap 'for f in $om_payloads; do rm -f \"$f\"; done' EXIT\n"
        "trap 'exit 143' HUP INT TERM\n"
        "om_helper() {\n"
        f'  printf \'%s\' "$2" | {_front(elevation)}{HELPER_PATH} run "$1" >/dev/null\n'
        "}\n"
    )


def call(group: HelperGroup, action: str, operation_id: str, **args: str) -> str:
    """Return the shell line that asks the helper for one action.

    :param group: The group the action belongs to.
    :param action: The helper action, e.g. ``"service.restart"``.
    :param operation_id: The operation the action belongs to.
    :param args: The action's values.
    :return: One shell line.
    """
    body: dict[str, object] = {"action": action, "operation_id": operation_id}
    if args:
        body["args"] = args
    request = json.dumps(body, separators=(",", ":"), sort_keys=True)
    return f"om_helper {group.value} {shlex.quote(request)}"


def soft_call(
    group: HelperGroup, action: str, operation_id: str, note: str, **args: str
) -> str:
    """Return a helper call whose refusal is reported without failing the step.

    For rollback work the helper may rightly refuse, such as a folder it did not
    create; any other failure still fails the step.

    :param group: The group the action belongs to.
    :param action: The helper action.
    :param operation_id: The operation the action belongs to.
    :param note: What the step says it kept when the helper refuses, which
        :func:`kept_notes` reads back.
    :param args: The action's values.
    :return: The shell lines.
    """
    return (
        f"rc=0; {call(group, action, operation_id, **args)} || rc=$?\n"
        f'case "$rc" in 0) ;; {EXIT_REFUSED}) echo {shlex.quote(KEPT_PREFIX + note)} >&2 ;; '
        '*) exit "$rc" ;; esac'
    )


def kept_notes(stderr: str) -> str | None:
    """Return what a finished step said it left on the host.

    :param stderr: The step's error stream, or the end of it.
    :return: The notes :func:`soft_call` printed, joined, or ``None`` without any.
    """
    notes = [
        line.removeprefix(KEPT_PREFIX)
        for line in stderr.splitlines()
        if line.startswith(KEPT_PREFIX)
    ]
    return "; ".join(notes) or None


def payload(content: str) -> tuple[str, str]:
    """Return a value's digest and the shell lines that write it to the spool.

    The value travels base64-encoded through ``printf``, so it never appears in an
    argv or ends a heredoc early; the file is ``0600`` under the preamble's umask
    and is removed when the step exits.

    :param content: The value, such as a config or a keyFile.
    :return: The SHA-256 the helper request names, and the shell lines.
    """
    data = content.encode()
    digest = hashlib.sha256(data).hexdigest()
    path = f"{PAYLOAD_DIR}/{digest}"
    encoded = base64.b64encode(data).decode("ascii")
    return digest, (
        f"printf '%s' {shlex.quote(encoded)} | base64 -d > {path}\n"
        f'om_payloads="$om_payloads {path}"'
    )


def request_script(code: str, plan: dict[str, object]) -> str:
    """Return the script that leaves an operation's plan for the host admin.

    It runs as the account and writes ``<code>.json`` into the account's own spool,
    where ``pmm-operations approve <code>`` reads it.

    :param code: The plan's approval code.
    :param plan: The plan, as the helper reads it.
    :return: The shell script body.
    """
    data = json.dumps(plan, separators=(",", ":"), sort_keys=True).encode()
    encoded = base64.b64encode(data).decode("ascii")
    target = f"{REQUEST_DIR}/{code}.json"
    return (
        "umask 077\n"
        f"printf '%s' {shlex.quote(encoded)} | base64 -d > {target}.tmp\n"
        f"mv -f {target}.tmp {target}\n"
    )


def _pmm_user_for_helper(username: str) -> str | None:
    """Return a PMM user's name as the host's helper accepts it with a drop.

    The helper refuses a drop whose name holds a character it cannot show or runs
    past :data:`PMM_USER_MAX_LENGTH` characters, so those are cut here instead.

    :param username: The PMM user's login.
    :return: The name to send, or ``None`` when nothing printable is left.
    """
    shown = "".join(ch for ch in username if ch.isprintable())
    return shown[:PMM_USER_MAX_LENGTH] or None


def drop_script(
    elevation: RunElevation,
    selector: dict[str, str | bool],
    codes: list[str],
    pmm_user: str | None = None,
    *,
    confirm_permanent: bool = False,
) -> str:
    """Return the script that drops grants and an operation's requests.

    Dropping only narrows what the agent may do, so the helper accepts it even
    without a usable policy. The script then prints the drop's exit code, its
    output and, last, the helper's ``check`` answer, so the host's grants can be
    recorded without a scan, and exits with the drop's code.

    :param elevation: How the helper is reached on the host.
    :param selector: The helper's drop filter: an operation, a grant, or all.
    :param codes: The operation's approval codes, whose spool requests are removed.
    :param pmm_user: The PMM user who asked for the drop, which the helper's audit
        records beside the agent's account; ``None`` for PMM's own drops.
    :param confirm_permanent: Whether the drop may remove a permanent grant,
        which the helper otherwise refuses.
    :return: The shell script body.
    """
    request: dict[str, str | bool] = dict(selector)
    if pmm_user is not None and (name := _pmm_user_for_helper(pmm_user)) is not None:
        request["pmm_user"] = name
    if confirm_permanent:
        request["confirm_permanent"] = True
    drop = json.dumps(request, separators=(",", ":"))
    lines = [
        "rc=0",
        (
            f"out=$(printf '%s' {shlex.quote(drop)} | {_front(elevation)}{HELPER_PATH} "
            "drop 2>&1) || rc=$?"
        ),
        'printf "%s\\n" "$out" >&2',
    ]
    lines += [f"rm -f {REQUEST_DIR}/{shlex.quote(code)}.json" for code in codes]
    lines.append(f'echo "{DROP_EXIT_KEY}=$rc"')
    lines.append(f'echo "{DROP_OUTPUT_KEY}=$(printf "%s" "$out" | tr "\\n" " ")"')
    return (
        "\n".join(lines)
        + "\n"
        + permissions_report_script(HELPER_PATH)
        + 'exit "$rc"\n'
    )
