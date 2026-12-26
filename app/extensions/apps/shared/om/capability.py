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

"""Probe and read a host's agent capabilities, as E0-SP1's shell capability step.

A shell step reports what the host lets the agent do before any fact payload runs,
because fapolicyd's default rules stop the Python payload's ``python3 -m venv`` for
root and non-root alike, so a Python-only scan fails at ``prepare-env`` on a
hardened host. It measures ``agent.elevation`` - replacing PMM's ``can_elevate``
euid/``which sudo`` heuristic, which reports yes where nothing elevates - and the
derived capability each privileged step maps its privilege to.

Classification reads euid first: a root agent (euid 0) controls the host regardless,
even under ``NoNewPrivileges``. For a non-root agent the live ``NoNewPrivs`` flag,
read from ``/proc/self/status``, wins over ``sudo``: a unit under it lets ``sudo``
report only "effective uid is not 0 ... nosuid" and cannot read sudoers, so a ``sudo``
answer alone would misread it as elevatable.

This module builds the probe script and reads its key-value report into classified
facts for ``ingest_observation``; it is the one place the capability facts are
derived, and carries no secret.
"""

import re
import shlex
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, ValidationError

from app.core.utils.fields import UTCDatetime
from app.extensions.apps.shared.om.classification import FactClass
from app.extensions.apps.shared.om.step_contract import AgentElevation

__all__ = [
    "CAPABILITY_FACT_CLASSES",
    "DROP_EXIT_KEY",
    "DROP_OUTPUT_KEY",
    "OPERATIONS_HELPER_PATH",
    "PERMISSIONS_FACT",
    "PERMISSIONS_REPORT_KEY",
    "DerivedCapability",
    "PermissionsState",
    "PermissionsSummary",
    "build_capability_script",
    "capability_facts",
    "elevation_runs_anything",
    "parse_capability_report",
    "permissions_report_script",
    "permissions_summary",
]


#: The Operations helper's fixed path, which a host admin installs with
#: ``pmm-operations``; the host's sudo rules name it and nothing else.
OPERATIONS_HELPER_PATH = "/usr/libexec/pmm-operations/helper"

#: The fact that carries the helper's ``check`` answer, as :class:`PermissionsSummary` JSON.
PERMISSIONS_FACT = "agent.permissions"

#: The report key a drop step prints its helper drop's exit code under.
DROP_EXIT_KEY = "drop_rc"

#: The report key a drop step prints its helper drop's output under, on one line.
DROP_OUTPUT_KEY = "drop_out"

#: The report key a script prints the helper's ``check`` answer under.
PERMISSIONS_REPORT_KEY = "permissions"

#: Longest helper answer the probe carries; a larger one reads as unanswered.
_MAX_PERMISSIONS_REPORT = 32768


class PermissionsState(StrEnum):
    """Name what a host's Operations helper reported, as ``agent.permissions`` carries it.

    :cvar ABSENT: No helper is installed; the agent's own elevation applies.
    :cvar UNANSWERED: The helper is installed but gave no readable answer.
    :cvar NO_POLICY: The helper answered, but the host admin has not set it up.
    :cvar REFUSED: The helper refused the agent's account.
    :cvar READY: The helper is set up for the agent's account.
    """

    ABSENT = "absent"
    UNANSWERED = "unanswered"
    NO_POLICY = "no_policy"
    REFUSED = "refused"
    READY = "ready"


class _HelperGrant(BaseModel):
    """Represent one grant as the helper's ``check`` reports it.

    :param id: The grant's id on the host.
    :param groups: The permission groups it covers.
    :param kind: ``once``, ``for``, ``default`` or ``permanent``.
    :param ends: When it ends; ``None`` for a permanent grant.
    :param operation_id: The operation a ``once`` grant is bound to.
    :param created: When it was made.
    :param by: Who made it on the host, e.g. ``"root"``.
    """

    model_config = ConfigDict(extra="ignore")

    id: str
    groups: list[str]
    kind: str
    ends: UTCDatetime | None = None
    operation_id: str | None = None
    created: UTCDatetime | None = None
    by: str | None = None


class _HelperEvent(BaseModel):
    """Represent one entry of the host's audit history, as the helper folds it.

    :param time: When it happened, the newest time for a folded entry.
    :param event: What happened, e.g. ``approve``, ``grant``, ``use`` or ``drop``.
    :param by: Who did it: a host admin, a PMM user, or the agent's account.
    :param grant_id: The grant it concerns.
    :param operation_id: The PMM operation it concerns.
    :param action: The helper action a refusal names.
    :param detail: The helper's own words about it.
    :param count: How many uses or refusals the entry stands for.
    :param failed: How many of those uses did not succeed.
    :param kept: How many of those uses left a folder the helper did not create.
    """

    model_config = ConfigDict(extra="ignore")

    time: UTCDatetime
    event: str
    by: str | None = None
    grant_id: str | None = None
    operation_id: str | None = None
    action: str | None = None
    detail: str | None = None
    count: int = 0
    failed: int = 0
    kept: int = 0


class _HelperCheck(BaseModel):
    """Represent the helper's ``check`` result, the part the fact keeps.

    :param version: The helper's version.
    :param helper_sha256: The helper binary's checksum.
    :param policy_error: Why the host's policy is unusable, when it is.
    :param account: The account the host admin set the helper up for.
    :param elevation: ``sudo`` or ``socket``, the one path the helper accepts.
    :param ceilings: Each group's ceiling on the host.
    :param longest: Each group's longest grant on the host.
    :param path_roots: The folders data and log paths must sit under.
    :param granted: The groups a standing grant covers now.
    :param grants: Every active grant.
    :param unrecorded: Whether an Operations install is on the host that the
        helper's records do not hold.
    :param history: The host's recent audit history, newest first.
    """

    model_config = ConfigDict(extra="ignore")

    version: str
    helper_sha256: str | None = None
    policy_error: str | None = None
    account: str | None = None
    elevation: str | None = None
    ceilings: dict[str, str] = {}
    longest: dict[str, str] = {}
    path_roots: list[str] = []
    granted: list[str] | None = None
    grants: list[_HelperGrant] | None = None
    unrecorded: bool = False
    history: list[_HelperEvent] | None = None


class _HelperResponse(BaseModel):
    """Represent the helper's answer envelope.

    :param ok: Whether the helper answered the request.
    :param error: Why it did not.
    :param check: The ``check`` result.
    """

    model_config = ConfigDict(extra="ignore")

    ok: bool
    error: str | None = None
    check: _HelperCheck | None = None


class PermissionsSummary(BaseModel):
    """Carry what a host's Operations helper allows the agent, as one public fact.

    Serialized to JSON as the ``agent.permissions`` fact value. It names groups,
    grant kinds and end times, never a secret.

    :param state: What the helper reported.
    :param version: The helper's version, when it answered.
    :param account: The account the helper is set up for.
    :param elevation: ``sudo`` or ``socket``, the one path the helper accepts.
    :param helper_sha256: The helper binary's checksum.
    :param ceilings: Each group's ceiling on the host.
    :param longest: Each group's longest grant on the host.
    :param path_roots: The folders data and log paths must sit under.
    :param granted: The groups a standing grant covers now.
    :param grants: Every active grant, standing or bound to one operation.
    :param unrecorded: Whether an Operations install is on the host that the
        helper's records do not hold, so the helper would not remove it.
    :param history: The host's recent audit history, newest first.
    :param error: Why the helper is unusable, when it is.
    """

    state: PermissionsState
    version: str | None = None
    account: str | None = None
    elevation: str | None = None
    helper_sha256: str | None = None
    ceilings: dict[str, str] = {}
    longest: dict[str, str] = {}
    path_roots: list[str] = []
    granted: list[str] = []
    grants: list[_HelperGrant] = []
    unrecorded: bool = False
    history: list[_HelperEvent] = []
    error: str | None = None


class DerivedCapability(StrEnum):
    """Name whether the agent can perform a privileged action, and by what path.

    Each ``host``/``member`` capability fact carries one of these; a step whose
    privilege maps to :attr:`NO` is refused before any job is submitted.

    :cvar DIRECT: The agent performs it as its own user, needing no elevation.
    :cvar VIA_ELEVATION: The agent performs it only through a granted elevation.
    :cvar NO: No path performs it.
    """

    DIRECT = "direct"
    VIA_ELEVATION = "via_elevation"
    NO = "no"


#: The class of every capability fact. All public: a capability names what the agent
#: may do, never a credential. ``agent.elevation`` carries an
#: :class:`~app.extensions.apps.shared.om.step_contract.AgentElevation` value; the
#: rest a :class:`DerivedCapability`.
CAPABILITY_FACT_CLASSES: dict[str, FactClass] = {
    "agent.elevation": FactClass.PUBLIC,
    "agent.user": FactClass.PUBLIC,
    PERMISSIONS_FACT: FactClass.PUBLIC,
    "host.unit_control": FactClass.PUBLIC,
    "host.config_writable": FactClass.PUBLIC,
    "host.package_install": FactClass.PUBLIC,
    "member.keyfile_readable": FactClass.PUBLIC,
}

#: A single sudoers user token: the wizard substitutes ``agent.user`` into a root-run
#: sudoers rule, so a username carrying whitespace, a comment, a newline, ``=``, or
#: ``!`` is refused rather than injected. The agent's ``id -un`` on a healthy host is
#: one such token; a tampered report that is not is dropped.
_SUDOERS_USER = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$")

#: The elevation states under which a granted ``sudo`` runs any command, so a
#: derived capability needing elevation is reachable without a per-command check.
_ELEVATION_RUNS_ANYTHING = frozenset({AgentElevation.ROOT, AgentElevation.SUDO_ALL})

#: ``awk`` program that exits ``0`` when ``sudo -n -l`` grants ``NOPASSWD: ALL`` as
#: root. It reads each rule's runas spec and requires ``(root)`` or ``(ALL)``, then
#: strips the ``TAG:`` prefixes (``NOPASSWD:``, ``SETENV:``, ...) and requires one to
#: be ``NOPASSWD`` and the command to be exactly ``ALL`` - so a grant to another user
#: (``(mongodb) NOPASSWD: ALL``), an exclusion (``ALL, !/bin/sh``), or a password rule
#: does not read as full elevation, which a substring match for ``NOPASSWD: ALL`` would.
_SUDO_ALL_AWK = (
    r"/\((root|ALL)([ \t]*:[^)]*)?\)/ {"
    r" line = $0;"
    r' sub(/^[^)]*\)[ \t]*/, "", line);'
    r" nopass = 0;"
    r" while (match(line, /^[A-Za-z_]+:[ \t]*/)) {"
    r" if (substr(line, 1, RLENGTH) ~ /^NOPASSWD:/) nopass = 1;"
    r" line = substr(line, RLENGTH + 1);"
    r" }"
    r' if (nopass && line == "ALL") found = 1;'
    r" }"
    r" END { exit(found ? 0 : 1) }"
)


def build_capability_script(*, config_path: str, keyfile_path: str) -> str:
    """Build the POSIX shell capability probe for one member's paths.

    The script emits ``key=value`` lines :func:`parse_capability_report` reads: the
    ``NoNewPrivileges`` flag from ``/proc/self/status`` first, the effective uid and
    username, whether ``sudo -n`` runs anything and whether a ``LANG=C sudo -n -l`` rule
    grants ``NOPASSWD: ALL`` as root, per-command ``sudo -n -l`` for ``systemctl`` and
    the package managers, and the agent's own read of the keyFile and write of the
    config file. ``LANG=C`` pins ``sudo``'s output so the parse is locale-independent.

    :param config_path: The member's mongod config file, tested for a direct write.
    :param keyfile_path: The member's keyFile, tested for a direct read.
    :return: The shell script's full text, including the shebang.
    """
    config = shlex.quote(config_path)
    keyfile = shlex.quote(keyfile_path)
    return (
        "#!/bin/sh\n"
        "nnp=$(awk '/^NoNewPrivs:/{print $2}' /proc/self/status 2>/dev/null)\n"
        'echo "nnp=${nnp:-0}"\n'
        'echo "euid=$(id -u)"\n'
        'echo "user=$(id -un)"\n'
        'if LANG=C sudo -n -l >/dev/null 2>&1; then echo "sudo_any=1"; '
        'else echo "sudo_any=0"; fi\n'
        f"if LANG=C sudo -n -l 2>/dev/null | awk '{_SUDO_ALL_AWK}'; "
        'then echo "sudo_all=1"; else echo "sudo_all=0"; fi\n'
        "if LANG=C sudo -n -l systemctl >/dev/null 2>&1; "
        'then echo "sudo_systemctl=1"; else echo "sudo_systemctl=0"; fi\n'
        "if LANG=C sudo -n -l dnf >/dev/null 2>&1 "
        "|| LANG=C sudo -n -l apt-get >/dev/null 2>&1; "
        'then echo "sudo_package=1"; else echo "sudo_package=0"; fi\n'
        f'if [ -w {config} ]; then echo "direct_config_writable=1"; '
        'else echo "direct_config_writable=0"; fi\n'
        f'if [ -r {keyfile} ]; then echo "direct_keyfile_readable=1"; '
        'else echo "direct_keyfile_readable=0"; fi\n'
        f"{permissions_report_script()}"
    )


def permissions_report_script(helper_path: str = OPERATIONS_HELPER_PATH) -> str:
    """Return the shell line that prints the helper's ``check`` answer as ``permissions=``.

    It prints ``absent`` when the helper is not installed and ``unanswered`` when it
    gives no answer; :func:`permissions_summary` reads the value.

    :param helper_path: The helper to ask.
    :return: One shell line, ending with a newline.
    """
    return (
        f"if [ -x {helper_path} ]; then "
        f"perms=$({helper_path} check </dev/null 2>/dev/null | tr -d '\\n'); "
        f'echo "{PERMISSIONS_REPORT_KEY}=${{perms:-unanswered}}"; '
        f'else echo "{PERMISSIONS_REPORT_KEY}=absent"; fi\n'
    )


def parse_capability_report(output: str) -> dict[str, str]:
    """Read the probe's ``key=value`` lines into a mapping.

    Ignore a line without a ``=``, so a stray diagnostic the host wrote does not
    break the read; a repeated key keeps the last value.

    :param output: The capability script's stdout.
    :return: The reported values keyed by name, as raw strings.
    """
    report: dict[str, str] = {}
    for line in output.splitlines():
        key, sep, value = line.partition("=")
        if sep:
            report[key.strip()] = value.strip()
    return report


def _elevation(report: dict[str, str]) -> AgentElevation:
    """Derive ``agent.elevation`` from the probe report.

    Read euid first: a root agent (euid 0) controls services and installs packages
    regardless, even under ``no_new_privs``. For a non-root agent the live
    ``NoNewPrivs`` flag then wins over every ``sudo`` signal - while it is set ``sudo``
    cannot escalate and cannot read its own rules to say so.

    :param report: The parsed capability report.
    :return: The measured elevation capability.
    """
    if report.get("euid") == "0":
        return AgentElevation.ROOT
    if report.get("nnp") == "1":
        return AgentElevation.BLOCKED_NO_NEW_PRIVILEGES
    if report.get("sudo_all") == "1":
        return AgentElevation.SUDO_ALL
    if report.get("sudo_any") == "1":
        return AgentElevation.SUDO_LIMITED
    return AgentElevation.NONE


def _sudoers_user(report: dict[str, str]) -> str | None:
    """Return the agent's username when it is a single sudoers user token.

    The wizard substitutes ``agent.user`` into a root-run sudoers rule, so a value
    that is not one token - absent, empty, or carrying whitespace, ``#``, ``=`` or
    ``!`` - is dropped rather than carried, and the fact is simply omitted.

    :param report: The parsed capability report.
    :return: The username, or ``None`` when it is absent or not a sudoers token.
    """
    user = report.get("user", "")
    return user if _SUDOERS_USER.match(user) else None


def _derived(
    *, direct: bool, elevation: AgentElevation, sudo_grants: bool
) -> DerivedCapability:
    """Map one capability's signals to whether and how the agent can perform it.

    :param direct: Whether the agent performs the action as its own user.
    :param elevation: The measured elevation capability.
    :param sudo_grants: Whether a per-command ``sudo`` rule grants the action, which
        elevates only under ``AgentElevation.SUDO_LIMITED``.
    :return: The derived capability.
    """
    if direct:
        return DerivedCapability.DIRECT
    if elevation in _ELEVATION_RUNS_ANYTHING:
        return DerivedCapability.VIA_ELEVATION
    if elevation is AgentElevation.SUDO_LIMITED and sudo_grants:
        return DerivedCapability.VIA_ELEVATION
    return DerivedCapability.NO


def elevation_runs_anything(elevation: str) -> bool:
    """Return whether a measured elevation runs any command without a per-command grant.

    ``root`` and ``sudo_all`` run anything; ``sudo_limited`` runs only the commands it
    is granted, and ``blocked_no_new_privileges`` and ``none`` run nothing elevated.

    :param elevation: The ``agent.elevation`` wire value a scan observed.
    :return: Whether a privileged step needing no per-command grant can run.
    """
    return elevation in {member.value for member in _ELEVATION_RUNS_ANYTHING}


def capability_facts(output: str) -> dict[str, str]:
    """Read the capability probe's output into the facts a scan observes.

    Derive ``agent.elevation`` and the ``host``/``member`` capability facts as the
    wire values a check set's privilege precondition reads, and ``agent.user`` when the
    probe reported a valid username. Unit control and package install are direct only
    as root; config write and keyFile read are direct when the agent's own test passed.
    Pair the result with :data:`CAPABILITY_FACT_CLASSES` when ingesting, so every fact
    is stored public.

    :param output: The capability script's stdout.
    :return: The capability facts keyed by name, with string wire values; ``agent.user``
        is present only when the probe reported a valid sudoers user token.
    """
    report = parse_capability_report(output)
    elevation = _elevation(report)
    is_root = elevation is AgentElevation.ROOT
    user = _sudoers_user(report)
    facts = {
        "agent.elevation": elevation.value,
        "host.unit_control": _derived(
            direct=is_root,
            elevation=elevation,
            sudo_grants=report.get("sudo_systemctl") == "1",
        ).value,
        "host.config_writable": _derived(
            direct=report.get("direct_config_writable") == "1",
            elevation=elevation,
            sudo_grants=False,
        ).value,
        "host.package_install": _derived(
            direct=is_root,
            elevation=elevation,
            sudo_grants=report.get("sudo_package") == "1",
        ).value,
        "member.keyfile_readable": _derived(
            direct=report.get("direct_keyfile_readable") == "1",
            elevation=elevation,
            sudo_grants=False,
        ).value,
    }
    if user is not None:
        facts["agent.user"] = user
    facts[PERMISSIONS_FACT] = permissions_summary(
        report.get(PERMISSIONS_REPORT_KEY)
    ).model_dump_json(exclude_defaults=True)
    return facts


def permissions_summary(raw: str | None) -> PermissionsSummary:
    """Read the helper's ``check`` answer from the probe into the public summary.

    The answer comes from the host, so it is parsed strictly and anything that does
    not parse reads as unanswered rather than as a grant.

    :param raw: The probe's ``permissions`` value: ``absent``, ``unanswered``, or the
        helper's JSON answer; ``None`` when an older probe did not report it.
    :return: The summary.
    """
    if raw is None or raw == PermissionsState.ABSENT.value:
        return PermissionsSummary(state=PermissionsState.ABSENT)
    if len(raw) > _MAX_PERMISSIONS_REPORT:
        return PermissionsSummary(state=PermissionsState.UNANSWERED)
    try:
        response = _HelperResponse.model_validate_json(raw)
    except ValidationError:
        return PermissionsSummary(state=PermissionsState.UNANSWERED)
    check = response.check
    if not response.ok or check is None:
        return PermissionsSummary(state=PermissionsState.REFUSED, error=response.error)
    if check.policy_error or check.account is None:
        return PermissionsSummary(
            state=PermissionsState.NO_POLICY,
            version=check.version,
            error=check.policy_error,
        )
    return PermissionsSummary(
        state=PermissionsState.READY,
        version=check.version,
        account=check.account,
        elevation=check.elevation,
        helper_sha256=check.helper_sha256,
        ceilings=check.ceilings,
        longest=check.longest,
        path_roots=check.path_roots,
        granted=check.granted or [],
        grants=check.grants or [],
        unrecorded=check.unrecorded,
        history=check.history or [],
    )
