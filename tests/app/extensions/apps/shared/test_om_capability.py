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

"""Test the capability probe: its script, its report parser, and the derived facts."""

import json

import pytest

from app.extensions.apps.shared.om.capability import (
    build_capability_script,
    capability_facts,
    elevation_runs_anything,
    OPERATIONS_HELPER_PATH,
    parse_capability_report,
    permissions_summary,
    PermissionsState,
)
from app.extensions.apps.shared.om.step_contract import AgentElevation


class TestBuildCapabilityScript:
    """Build the probe script for a member's paths."""

    def test_reads_no_new_privileges_before_sudo(self) -> None:
        """Read ``/proc/self/status`` so a ``NoNewPrivileges`` unit is not misread."""
        script = build_capability_script(
            config_path="/etc/mongod.conf", keyfile_path="/etc/mongo/keyfile"
        )
        assert "/proc/self/status" in script
        assert script.index("NoNewPrivs") < script.index("sudo")

    def test_quotes_the_paths_against_injection(self) -> None:
        """Quote a path so a crafted path cannot break out of the test command."""
        script = build_capability_script(
            config_path="/etc/m.conf; rm -rf /", keyfile_path="/k f"
        )
        assert "'/etc/m.conf; rm -rf /'" in script
        assert "'/k f'" in script

    def test_reads_the_username_and_pins_the_sudo_locale(self) -> None:
        """Emit the agent username and pin ``LANG=C`` so the sudo parse is stable."""
        script = build_capability_script(
            config_path="/etc/mongod.conf", keyfile_path="/etc/mongo/keyfile"
        )
        assert "id -un" in script
        assert "LANG=C sudo -n -l" in script


class TestParseCapabilityReport:
    """Read the probe's key-value output."""

    def test_keeps_pairs_and_ignores_noise(self) -> None:
        """Keep ``key=value`` lines, drop a line with no ``=``, and take the last."""
        report = parse_capability_report("euid=0\ndiagnostic line\neuid=1000\n")
        assert report == {"euid": "1000"}


class TestElevation:
    """Derive ``agent.elevation`` from the probe report."""

    @pytest.mark.parametrize(
        ("output", "expected"),
        [
            ("nnp=1\neuid=0\nsudo_all=1\n", AgentElevation.ROOT),
            ("nnp=0\neuid=0\n", AgentElevation.ROOT),
            (
                "nnp=1\neuid=1000\nsudo_all=1\n",
                AgentElevation.BLOCKED_NO_NEW_PRIVILEGES,
            ),
            ("nnp=0\neuid=1000\nsudo_all=1\nsudo_any=1\n", AgentElevation.SUDO_ALL),
            ("nnp=0\neuid=1000\nsudo_all=0\nsudo_any=1\n", AgentElevation.SUDO_LIMITED),
            ("nnp=0\neuid=1000\nsudo_all=0\nsudo_any=0\n", AgentElevation.NONE),
        ],
        ids=[
            "root-beats-nnp",
            "root",
            "nnp-blocks-non-root",
            "sudo-all",
            "sudo-limited",
            "none",
        ],
    )
    def test_elevation_states(self, output: str, expected: AgentElevation) -> None:
        """Map the probe signals to the measured elevation, euid first.

        A root agent (euid 0) is ``ROOT`` even under ``NoNewPrivileges``; the live flag
        blocks only a non-root agent.

        :param output: The probe stdout.
        :param expected: The elevation it measures.
        """
        assert capability_facts(output)["agent.elevation"] == expected.value


class TestDerivedCapabilities:
    """Derive the host and member capability facts from elevation and file tests."""

    def test_root_drives_units_and_packages_directly(self) -> None:
        """Report unit control and package install direct for root."""
        facts = capability_facts("nnp=0\neuid=0\n")
        assert facts["host.unit_control"] == "direct"
        assert facts["host.package_install"] == "direct"

    def test_sudo_limited_elevates_only_the_granted_command(self) -> None:
        """Elevate unit control via a ``systemctl`` grant, leave package install out."""
        facts = capability_facts(
            "nnp=0\neuid=1000\nsudo_any=1\nsudo_systemctl=1\nsudo_package=0\n"
        )
        assert facts["host.unit_control"] == "via_elevation"
        assert facts["host.package_install"] == "no"

    def test_blocked_no_new_privileges_grants_nothing_elevated(self) -> None:
        """Refuse elevation under ``NoNewPrivileges`` even if a grant is reported."""
        facts = capability_facts("nnp=1\neuid=1000\nsudo_systemctl=1\n")
        assert facts["host.unit_control"] == "no"

    def test_file_tests_drive_direct_read_and_write(self) -> None:
        """Report config write and keyFile read direct from the agent's own test."""
        facts = capability_facts(
            "nnp=0\neuid=1000\ndirect_config_writable=1\ndirect_keyfile_readable=0\n"
        )
        assert facts["host.config_writable"] == "direct"
        assert facts["member.keyfile_readable"] == "no"


class TestAgentUser:
    """Project the agent username only when it is a single sudoers token."""

    def test_carries_a_valid_username(self) -> None:
        """Carry ``agent.user`` when the probe reported one sudoers token."""
        facts = capability_facts("nnp=0\neuid=1000\nuser=pmm-agent\n")
        assert facts["agent.user"] == "pmm-agent"

    def test_omits_an_absent_username(self) -> None:
        """Omit ``agent.user`` when the probe reported none."""
        assert "agent.user" not in capability_facts("nnp=0\neuid=0\n")

    @pytest.mark.parametrize(
        "user",
        ["pmm agent", "root ALL=(ALL)", "a!b", "", "-pmm"],
        ids=["space", "sudoers-rule", "bang", "empty", "leading-dash"],
    )
    def test_drops_a_non_token_username(self, user: str) -> None:
        """Drop a username that is not one sudoers token so it cannot be injected.

        :param user: The malformed username the probe reported on one line.
        """
        report = f"nnp=0\neuid=1000\nuser={user}\n"
        assert "agent.user" not in capability_facts(report)


class TestElevationRunsAnything:
    """Classify which measured elevations run any command without a per-command grant."""

    @pytest.mark.parametrize(
        ("elevation", "runs_anything"),
        [
            (AgentElevation.ROOT, True),
            (AgentElevation.SUDO_ALL, True),
            (AgentElevation.SUDO_LIMITED, False),
            (AgentElevation.BLOCKED_NO_NEW_PRIVILEGES, False),
            (AgentElevation.NONE, False),
        ],
        ids=["root", "sudo-all", "sudo-limited", "blocked", "none"],
    )
    def test_runs_anything(
        self, elevation: AgentElevation, *, runs_anything: bool
    ) -> None:
        """Run anything only for ``root`` and ``sudo_all``.

        :param elevation: The measured elevation.
        :param runs_anything: Whether it runs a command needing no per-command grant.
        """
        assert elevation_runs_anything(elevation.value) is runs_anything


class TestPermissions:
    """Assert the helper's check answer is read strictly into ``agent.permissions``."""

    _READY = {
        "ok": True,
        "check": {
            "version": "0.1.0",
            "account": "pmm-agent",
            "elevation": "sudo",
            "ceilings": {"mongodb-service": "host"},
            "longest": {"mongodb-service": "720h"},
            "path_roots": ["/var/lib/mongo"],
            "helper_sha256": "ab" * 32,
            "granted": ["mongodb-service"],
            "grants": [
                {
                    "id": "ab12",
                    "groups": ["mongodb-service"],
                    "kind": "for",
                    "created": "2026-12-21T12:00:00Z",
                    "ends": "2026-12-21T16:00:00Z",
                    "by": "root",
                }
            ],
        },
    }

    def test_the_history_and_an_unrecorded_install_are_carried(self) -> None:
        """Carry the audit history and the unrecorded install through to the fact."""
        check = {
            **self._READY["check"],
            "unrecorded": True,
            "history": [
                {
                    "time": "2026-12-21T12:05:00Z",
                    "event": "use",
                    "by": "pmm-agent",
                    "grant_id": "ab12",
                    "operation_id": "op-1",
                    "count": 7,
                    "failed": 1,
                    "kept": 1,
                }
            ],
        }
        fact = json.loads(
            permissions_summary(
                json.dumps({"ok": True, "check": check})
            ).model_dump_json(exclude_defaults=True)
        )
        assert fact["unrecorded"] is True
        assert fact["history"] == check["history"]

    def test_the_probe_asks_the_helper_when_installed(self) -> None:
        """Ask the helper's check only when the helper is installed."""
        script = build_capability_script(config_path="/c", keyfile_path="/k")
        assert f"{OPERATIONS_HELPER_PATH} check </dev/null" in script
        assert 'echo "permissions=absent"' in script

    def test_a_ready_helper_reports_its_grants(self) -> None:
        """Report the account's grants from a set-up helper."""
        summary = permissions_summary(json.dumps(self._READY))
        assert summary.state is PermissionsState.READY
        assert summary.granted == ["mongodb-service"]
        assert summary.grants[0].id == "ab12"
        assert summary.grants[0].by == "root"
        assert summary.longest == {"mongodb-service": "720h"}
        assert summary.path_roots == ["/var/lib/mongo"]
        assert summary.helper_sha256 == "ab" * 32

    @pytest.mark.parametrize(
        ("raw", "state"),
        [
            (None, PermissionsState.ABSENT),
            ("absent", PermissionsState.ABSENT),
            ("unanswered", PermissionsState.UNANSWERED),
            ("{not json", PermissionsState.UNANSWERED),
            (
                '{"ok": false, "error": "caller uid 5 is not the service account"}',
                PermissionsState.REFUSED,
            ),
            (
                '{"ok": true, "check": {"version": "0.1.0", "policy_error": "missing"}}',
                PermissionsState.NO_POLICY,
            ),
        ],
    )
    def test_anything_else_grants_nothing(
        self, raw: str | None, state: PermissionsState
    ) -> None:
        """Read every other answer as granting nothing."""
        summary = permissions_summary(raw)
        assert summary.state is state
        assert summary.granted == []

    def test_the_fact_is_a_json_string(self) -> None:
        """Carry the summary as a JSON string fact."""
        facts = capability_facts(f"euid=1001\npermissions={json.dumps(self._READY)}\n")
        assert json.loads(facts["agent.permissions"])["state"] == "ready"
