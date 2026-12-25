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

"""Assert a helper-routed run builds account steps that send root work to the helper."""

import hashlib
import json
import re
import shlex
import subprocess
from pathlib import Path
from typing import Any
from uuid import UUID

import pytest

from app.extensions.apps.om_bootstrap.dispatch import build_step_script
from app.extensions.apps.om_bootstrap.strategies import helper_steps, packages
from app.extensions.apps.om_bootstrap.strategies.packages import (
    build_uninstall_action,
    OWNERSHIP_MARKER_PATH,
    PackagesInstallStrategy,
)
from app.extensions.apps.om_bootstrap.strategy import (
    BootstrapSpec,
    InstallMethod,
    OperatingSystem,
    RunElevation,
    StepAction,
    UninstallStepKind,
)
from app.extensions.apps.shared.om.capability import (
    DROP_EXIT_KEY,
    DROP_OUTPUT_KEY,
    parse_capability_report,
)

RUN_ID = UUID("11111111-1111-4111-8111-111111111111")
OPERATION_ID = "0b6c5c1e-5d1a-4f7e-9d7b-1b2c3d4e5f60"
KEY = "c2VjcmV0LWtleWZpbGU=" * 10
STRATEGY = PackagesInstallStrategy()


def _spec(elevation: RunElevation = RunElevation.HELPER_SUDO) -> BootstrapSpec:
    return BootstrapSpec(
        install_method=InstallMethod.PACKAGES,
        os=OperatingSystem.UBUNTU,
        mongodb_version="8.0",
        replica_set_name="rs-test",
        run_id=RUN_ID,
        data_path="/var/lib/mongo",
        log_path="/var/log/mongodb/mongod.log",
        port=27017,
        bind_ip="0.0.0.0",
        hosts=["node00"],
        elevation=elevation,
        operation_id=OPERATION_ID,
    )


def _requests(action: StepAction) -> list[tuple[str, dict[str, Any]]]:
    """Return every helper call in a step as its group and parsed request."""
    calls = []
    for line in action.command[2].splitlines():
        match = re.search(r"om_helper (\S+) ('[^']*')", line)
        if match:
            calls.append((match.group(1), json.loads(shlex.split(match.group(2))[0])))
    return calls


def _step(name: str, spec: BootstrapSpec | None = None) -> StepAction:
    params = {"key_file_content": KEY} if name == "distribute_keyfile" else None
    return STRATEGY.build_step(name, "node00", spec or _spec(), params)


class TestForwardSteps:
    """Assert each forward step runs as the account and asks for exact actions."""

    @pytest.mark.parametrize(
        ("name", "expected"),
        [
            (
                "configure_repository",
                [("mongodb-packages", "packages.release_line", {"line": "psmdb-80"})],
            ),
            (
                "install_package",
                [
                    ("mongodb-config", "marker.set", {"run_id": str(RUN_ID)}),
                    ("mongodb-packages", "packages.install", {}),
                ],
            ),
            (
                "start_service",
                [
                    ("mongodb-service", "service.enable", {}),
                    ("mongodb-service", "service.restart", {}),
                ],
            ),
        ],
    )
    def test_asks_for_the_actions_it_needs(
        self, name: str, expected: list[tuple[str, str, dict[str, str]]]
    ) -> None:
        """Ask the helper for exactly the step's actions, under the run's operation."""
        action = _step(name)
        assert action.as_root is False
        got = [(g, r["action"], r.get("args", {})) for g, r in _requests(action)]
        assert got == expected
        assert all(r["operation_id"] == OPERATION_ID for _, r in _requests(action))

    def test_the_config_travels_by_digest(self) -> None:
        """Create the folders, then write the config the request names by digest."""
        action = _step("configure_mongod")
        calls = _requests(action)
        assert [r["action"] for _, r in calls] == [
            "dirs.create",
            "dirs.create",
            "config.write",
        ]
        assert calls[0][1]["args"] == {"path": "/var/lib/mongo"}
        assert calls[1][1]["args"] == {"path": "/var/log/mongodb"}
        digest = calls[2][1]["args"]["sha256"]
        assert f"{helper_steps.PAYLOAD_DIR}/{digest}" in action.command[2]
        assert "sudo" not in action.command[2].replace("sudo -n ", "")

    def test_the_keyfile_never_appears_in_clear(self) -> None:
        """Carry the keyFile base64-encoded and name it by its SHA-256."""
        action = _step("distribute_keyfile")
        digest = _requests(action)[0][1]["args"]["sha256"]
        assert digest == hashlib.sha256(KEY.encode()).hexdigest()
        assert KEY not in action.command[2]

    @pytest.mark.parametrize("name", ["pre_check", "verify"])
    def test_read_only_steps_run_unchanged_without_root(self, name: str) -> None:
        """Run the read-only steps' own commands as the account."""
        root = _step(name, _spec(RunElevation.SUDO))
        account = _step(name)
        assert account.command == root.command
        assert root.as_root is True
        assert account.as_root is False

    def test_the_socket_route_calls_the_helper_without_sudo(self) -> None:
        """Reach the helper directly when the host accepts its socket."""
        action = _step("start_service", _spec(RunElevation.HELPER_SOCKET))
        assert "sudo" not in action.command[2]
        assert f"| {helper_steps.HELPER_PATH} run" in action.command[2]


class TestRunAndFinalizeSteps:
    """Assert run steps lose root and the auth switch goes through the helper."""

    def test_run_steps_keep_their_command_and_drop_root(self) -> None:
        """Keep a run step's command and run it as the account."""
        params = {"username": "u", "password": "p"}
        root = STRATEGY.build_run_step(
            "create_pmm_monitoring_user", ["node00"], _spec(RunElevation.SUDO), params
        )
        account = STRATEGY.build_run_step(
            "create_pmm_monitoring_user", ["node00"], _spec(), params
        )
        assert account.command == root.command
        assert account.as_root is False

    def test_enable_auth_writes_the_config_then_restarts(self) -> None:
        """Write the auth config through the helper, then restart mongod."""
        action = STRATEGY.build_finalize_step("enable_auth", "node00", _spec())
        assert [r["action"] for _, r in _requests(action)] == [
            "config.write",
            "service.restart",
        ]
        assert action.as_root is False


class TestRollbackSteps:
    """Assert rollback asks the helper to remove only its own work, on its own host."""

    @pytest.mark.parametrize(
        ("name", "actions"),
        [
            ("stop_service", ["service.stop", "service.disable"]),
            ("remove_config", ["remove.config"]),
            ("remove_keyfile", ["remove.keyfile"]),
            ("purge_package", ["remove.packages"]),
            ("remove_data", ["remove.data", "remove.marker"]),
        ],
    )
    def test_asks_for_the_removals(self, name: str, actions: list[str]) -> None:
        """Guard each rollback by the marker and ask for its removals."""
        action = STRATEGY.build_rollback_step(name, "node00", _spec())
        assert [r["action"] for _, r in _requests(action)] == actions
        assert action.command[2].startswith(f'[ "$(cat {OWNERSHIP_MARKER_PATH}')
        assert action.as_root is False


def _uninstall(
    step_kind: UninstallStepKind,
    data_path: str = "/var/lib/mongo",
    log_path: str | None = "/var/log/mongodb/mongod.log",
    elevation: RunElevation = RunElevation.HELPER_SUDO,
) -> StepAction:
    return build_uninstall_action(
        step_kind,
        owner_run_id=RUN_ID,
        os_=OperatingSystem.UBUNTU,
        data_path=data_path,
        log_path=log_path,
        elevation=elevation,
        operation_id=OPERATION_ID,
    )


class TestUninstallActions:
    """Assert a helper-routed uninstall asks the helper for each removal, as the account."""

    @pytest.mark.parametrize(
        ("step_kind", "actions"),
        [
            (UninstallStepKind.UNINSTALL_STOP, ["service.stop", "service.disable"]),
            (
                UninstallStepKind.UNINSTALL_REMOVE,
                [
                    "remove.config",
                    "remove.keyfile",
                    "remove.packages",
                    "remove.data",
                    "remove.data",
                    "remove.marker",
                ],
            ),
        ],
    )
    def test_asks_for_the_removals_in_order(
        self, step_kind: UninstallStepKind, actions: list[str]
    ) -> None:
        """Ask for each removal under the uninstall operation, the marker last."""
        action = _uninstall(step_kind)

        requests = _requests(action)
        assert [r["action"] for _, r in requests] == actions
        assert {r["operation_id"] for _, r in requests} == {OPERATION_ID}
        assert action.as_root is False

    def test_removes_the_log_folder_then_the_data_folder(self) -> None:
        """Name the log folder and then the data folder in the two data removals."""
        paths = [
            r["args"]["path"]
            for _, r in _requests(_uninstall(UninstallStepKind.UNINSTALL_REMOVE))
            if r["action"] == "remove.data"
        ]

        assert paths == ["/var/log/mongodb", "/var/lib/mongo"]

    def test_a_plan_without_a_log_path_removes_only_the_data_folder(self) -> None:
        """Skip the log folder for a plan sealed without a log path."""
        paths = [
            r["args"]["path"]
            for _, r in _requests(
                _uninstall(UninstallStepKind.UNINSTALL_REMOVE, log_path=None)
            )
            if r["action"] == "remove.data"
        ]

        assert paths == ["/var/lib/mongo"]

    def test_the_socket_route_calls_the_helper_without_sudo(self) -> None:
        """Reach the helper directly on the socket route."""
        script = _uninstall(
            UninstallStepKind.UNINSTALL_STOP, elevation=RunElevation.HELPER_SOCKET
        ).command[2]

        assert f"{helper_steps.HELPER_PATH} run" in script
        assert "sudo" not in script

    def test_a_helper_route_needs_the_operation_id(self) -> None:
        """Refuse a helper-routed uninstall that names no operation."""
        with pytest.raises(ValueError, match="needs the operation id"):
            build_uninstall_action(
                UninstallStepKind.UNINSTALL_STOP,
                owner_run_id=RUN_ID,
                os_=OperatingSystem.UBUNTU,
                data_path="/var/lib/mongo",
                elevation=RunElevation.HELPER_SUDO,
            )


class TestUninstallOnAHost:
    """Run a helper-routed uninstall action against a fake helper, as a host would."""

    @pytest.fixture
    def host(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
        """Point the marker and the helper at scratch files and return the request log.

        The fake helper refuses a ``remove.data`` and a request naming
        ``refuse-me``, and accepts everything else.
        """
        marker = tmp_path / "mongod.om-bootstrap"
        monkeypatch.setattr(packages, "OWNERSHIP_MARKER_PATH", str(marker))
        log = tmp_path / "requests.log"
        fake = tmp_path / "helper"
        fake.write_text(
            "#!/bin/sh\n"
            "body=$(cat)\n"
            f'echo "$body" >> {log}\n'
            'case "$body" in *remove.data*|*refuse-me*) '
            "echo 'pmm-operations helper: not created by the helper' >&2; exit 77 ;; esac\n"
        )
        fake.chmod(0o755)
        monkeypatch.setattr(helper_steps, "HELPER_PATH", str(fake))
        return log

    def _run(
        self, tmp_path: Path, action: StepAction
    ) -> subprocess.CompletedProcess[str]:
        script = tmp_path / "step.sh"
        script.write_text(build_step_script(action))
        return subprocess.run(
            ["sh", str(script)], capture_output=True, text=True, check=False
        )

    def _actions(self, log: Path) -> list[str]:
        if not log.exists():
            return []
        return [json.loads(line)["action"] for line in log.read_text().splitlines()]

    def test_a_folder_the_helper_did_not_create_is_kept_and_reported(
        self, tmp_path: Path, host: Path
    ) -> None:
        """Keep a data folder the helper refuses, say so, and still remove the marker."""
        (tmp_path / "mongod.om-bootstrap").write_text(f"{RUN_ID}\n")
        data = tmp_path / "data"
        data.mkdir()
        action = _uninstall(
            UninstallStepKind.UNINSTALL_REMOVE,
            data_path=str(data),
            log_path=str(tmp_path / "no-logs" / "mongod.log"),
            elevation=RunElevation.HELPER_SOCKET,
        )

        result = self._run(tmp_path, action)

        assert result.returncode == 0, result.stderr
        assert f"{data} was not created by the helper; kept" in result.stderr
        assert self._actions(host) == [
            "remove.config",
            "remove.keyfile",
            "remove.packages",
            "remove.data",
            "remove.marker",
        ], "a folder that is already gone is not asked for"

    def test_a_refused_file_removal_fails_the_step(
        self, tmp_path: Path, host: Path
    ) -> None:
        """Fail the step when the helper refuses to remove a file, before the marker."""
        (tmp_path / "mongod.om-bootstrap").write_text(f"{RUN_ID}\n")
        action = build_uninstall_action(
            UninstallStepKind.UNINSTALL_REMOVE,
            owner_run_id=RUN_ID,
            os_=OperatingSystem.UBUNTU,
            data_path=str(tmp_path / "data"),
            elevation=RunElevation.HELPER_SOCKET,
            operation_id="refuse-me",
        )

        result = self._run(tmp_path, action)

        assert result.returncode != 0
        assert "not created by the helper" in result.stderr
        assert self._actions(host) == ["remove.config"]

    def test_a_host_without_the_marker_asks_for_nothing(
        self, tmp_path: Path, host: Path
    ) -> None:
        """Succeed without a helper call on a host whose marker is already gone."""
        result = self._run(
            tmp_path,
            _uninstall(
                UninstallStepKind.UNINSTALL_STOP, elevation=RunElevation.HELPER_SOCKET
            ),
        )

        assert result.returncode == 0, result.stderr
        assert self._actions(host) == []


class TestStepScriptOnAHost:
    """Assert a built step script talks to the helper as a host would run it."""

    def test_sends_the_payload_and_removes_it(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Leave the payload for the helper and remove it when the step exits."""
        spool = tmp_path / "payloads"
        spool.mkdir()
        log = tmp_path / "requests.log"
        fake = tmp_path / "helper"
        fake.write_text(
            "#!/bin/sh\n"
            f"payload=$(ls {spool})\n"
            f'{{ echo "$@"; cat; echo; echo "payload=$payload"; '
            f"cat {spool}/* 2>/dev/null | sha256sum; }} >> {log}\n"
        )
        fake.chmod(0o755)
        monkeypatch.setattr(helper_steps, "HELPER_PATH", str(fake))
        monkeypatch.setattr(helper_steps, "PAYLOAD_DIR", str(spool))
        action = _step("distribute_keyfile", _spec(RunElevation.HELPER_SOCKET))
        script = tmp_path / "step.sh"
        script.write_text(build_step_script(action))

        result = subprocess.run(
            ["sh", str(script)], capture_output=True, text=True, check=False
        )

        assert result.returncode == 0, result.stderr
        digest = hashlib.sha256(KEY.encode()).hexdigest()
        written = log.read_text()
        assert "run mongodb-config" in written
        assert f"payload={digest}" in written
        assert digest in written.splitlines()[-1]
        assert list(spool.iterdir()) == []

    def test_a_refusal_fails_the_step(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Fail the step with the helper's own message when it refuses."""
        fake = tmp_path / "helper"
        fake.write_text(
            "#!/bin/sh\necho 'pmm-operations helper: no grant' >&2\nexit 77\n"
        )
        fake.chmod(0o755)
        monkeypatch.setattr(helper_steps, "HELPER_PATH", str(fake))
        action = _step("start_service", _spec(RunElevation.HELPER_SOCKET))
        script = tmp_path / "step.sh"
        script.write_text(build_step_script(action))

        result = subprocess.run(
            ["sh", str(script)], capture_output=True, text=True, check=False
        )

        assert result.returncode != 0
        assert "no grant" in result.stderr


class TestRequestAndDrop:
    """Assert the permission scripts write the plan and drop the operation's grant."""

    def test_the_request_lands_under_its_code(self) -> None:
        """Write the plan privately under its approval code."""
        script = helper_steps.request_script("7Q4M-2KXD", {"code": "7Q4M-2KXD"})
        assert f"{helper_steps.REQUEST_DIR}/7Q4M-2KXD.json" in script
        assert script.startswith("umask 077\n")

    def test_the_drop_names_the_operation(self) -> None:
        """Drop the operation's grant and remove its spool request."""
        script = helper_steps.drop_script(
            RunElevation.HELPER_SUDO, {"operation_id": OPERATION_ID}, ["7Q4M-2KXD"]
        )
        assert f'{{"operation_id":"{OPERATION_ID}"}}' in script
        assert f"sudo -n {helper_steps.HELPER_PATH} drop" in script
        assert "7Q4M-2KXD.json" in script

    @pytest.mark.parametrize(
        ("pmm_user", "sent"),
        [
            ("admin", "admin"),
            ("Zo\u00eb\x07 Admin\u200b", "Zo\u00eb Admin"),
            ("a" * 200, "a" * helper_steps.PMM_USER_MAX_LENGTH),
            ("\x07\n", None),
            (None, None),
        ],
    )
    def test_the_drop_names_the_pmm_user_the_helper_can_show(
        self, pmm_user: str | None, sent: str | None
    ) -> None:
        """Send the PMM user's printable name, cut to the helper's limit, or none."""
        script = helper_steps.drop_script(
            RunElevation.HELPER_SUDO, {"all": True}, [], pmm_user
        )
        request: dict[str, object] = {"all": True}
        if sent is not None:
            request["pmm_user"] = sent
        assert shlex.quote(json.dumps(request, separators=(",", ":"))) in script

    @pytest.mark.parametrize("confirm", [True, False])
    def test_the_drop_confirms_a_permanent_grant_only_when_asked(
        self, *, confirm: bool
    ) -> None:
        """Tell the helper the drop may take a permanent grant only when the user confirmed it."""
        script = helper_steps.drop_script(
            RunElevation.HELPER_SUDO,
            {"grant_id": "a1f5f578533d4005"},
            [],
            "admin",
            confirm_permanent=confirm,
        )
        request: dict[str, object] = {
            "grant_id": "a1f5f578533d4005",
            "pmm_user": "admin",
        }
        if confirm:
            request["confirm_permanent"] = True
        assert shlex.quote(json.dumps(request, separators=(",", ":"))) in script

    @pytest.mark.parametrize(("drop_exit", "code"), [(0, "0"), (77, "77")])
    def test_the_drop_reports_its_code_and_the_grants_after_it(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        drop_exit: int,
        code: str,
    ) -> None:
        """Print the drop's exit code, its output and the helper's check, and exit with the drop's code."""
        log = tmp_path / "calls.log"
        fake = tmp_path / "helper"
        fake.write_text(
            "#!/bin/sh\n"
            f'echo "$1 $(cat)" >> {log}\n'
            f'[ "$1" = drop ] && {{ echo "dropped 1 grant(s)"; echo "audit ok" >&2; exit {drop_exit}; }}\n'
            "echo '{\"ok\":true}'\n"
        )
        fake.chmod(0o755)
        monkeypatch.setattr(helper_steps, "HELPER_PATH", str(fake))
        script = helper_steps.drop_script(
            RunElevation.HELPER_SOCKET,
            {"grant_id": "a1f5f578533d4005"},
            [],
            "Zo\u00eb Admin",
        )

        result = subprocess.run(
            ["sh", "-c", script], capture_output=True, text=True, check=False
        )

        assert result.returncode == drop_exit
        report = parse_capability_report(result.stdout)
        assert report == {
            DROP_EXIT_KEY: code,
            DROP_OUTPUT_KEY: "dropped 1 grant(s) audit ok",
            "permissions": '{"ok":true}',
        }
        assert result.stdout.splitlines()[-1].startswith("permissions=")
        assert "dropped 1 grant(s)" in result.stderr
        assert json.loads(log.read_text().splitlines()[0].removeprefix("drop ")) == {
            "grant_id": "a1f5f578533d4005",
            "pmm_user": "Zo\u00eb Admin",
        }

    def test_a_sudo_run_does_not_call_the_helper(self) -> None:
        """Refuse to render helper calls for a sudo run."""
        with pytest.raises(ValueError, match="does not call the helper"):
            helper_steps.preamble(RunElevation.SUDO)
