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
"""Test recording a host's permissions from the output of a drop step."""

import asyncio
import json
from collections.abc import AsyncIterator
from contextlib import nullcontext
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest
import pytest_asyncio
from fastapi import status
from httpx import AsyncClient, Response
from sqlmodel.ext.asyncio.session import AsyncSession

from app.core.exceptions import HTTPConflictException
from app.core.requests import RemoteAPI
from app.extensions.apps.om_inventory.crud import get_host, upsert_host
from app.extensions.apps.om_inventory.models import PermissionDropStatus
from app.extensions.apps.shared.om.capability import (
    DROP_EXIT_KEY,
    DROP_OUTPUT_KEY,
    PERMISSIONS_FACT,
)
from app.extensions.deps import get_tasks_client
from app.extensions.main import extensions_app
from app.tasks.models import TaskHistoryStatusEnum
from tests.app.extensions.apps.om_inventory.conftest import BASE, log_line

NODE_ID = "id-node02"
EXECUTOR = "pmm-client-node02"
HISTORY_ID = 2365
URL = f"{BASE}/hosts/{NODE_ID}/permission-drops/{HISTORY_ID}"
OLD_PERMISSIONS = '{"state":"ready","grants":[{"id":"ab12"}]}'
#: The helper's ``check`` answer after the drop, with no grant left.
CHECK_AFTER = {
    "ok": True,
    "check": {
        "version": "0.1.0",
        "account": "pmm-agent",
        "elevation": "sudo",
        "ceilings": {"mongodb-service": "host"},
        "longest": {"mongodb-service": "720h"},
        "path_roots": ["/var/lib/mongo"],
        "helper_sha256": "ab" * 32,
        "granted": [],
        "grants": [],
    },
}


def _tasks_api(
    *,
    target: str = EXECUTOR,
    history_status: str = TaskHistoryStatusEnum.RUNNING.value,
    lines: list[str] | None = None,
    error: Exception | None = None,
    stays_open: bool = False,
) -> MagicMock:
    """Build a tasks API stub serving one drop step's history and log stream.

    :param target: The host the step ran on.
    :param history_status: The step's task history status.
    :param lines: The NDJSON log lines the stream yields.
    :param error: What reading the stream raises instead.
    :param stays_open: Keep the stream open after its lines, as a live follow does.
    :return: The stub.
    """
    api = MagicMock(spec=RemoteAPI)
    api.auth.return_value = nullcontext()
    api.get = AsyncMock(
        return_value={
            "status": history_status,
            "failure_reason": None,
            "execution_request": {"target": target},
        }
    )

    async def stream(path: str, **_: Any) -> AsyncIterator[str]:
        if error is not None:
            raise error
        for line in lines or []:
            yield line
        if stays_open:
            await asyncio.Event().wait()

    api.stream = MagicMock(side_effect=stream)
    return api


def _report(exit_code: int, output: str = "") -> list[str]:
    """Build a drop step's log lines, as its script prints them.

    :param exit_code: The helper drop's exit code.
    :param output: What the helper said, which the script also echoes to ``stderr``.
    :return: The NDJSON lines.
    """
    stdout = (
        f"{DROP_EXIT_KEY}={exit_code}\n{DROP_OUTPUT_KEY}={output}\n"
        f"permissions={json.dumps(CHECK_AFTER)}\n"
    )
    return [log_line("run-script", "stdout", stdout)]


@pytest_asyncio.fixture
async def host(session: AsyncSession) -> AsyncSession:
    """Record node02 with a grant in its permissions fact.

    :param session: The database session.
    :return: The same session.
    """
    await upsert_host(
        session,
        node_id=NODE_ID,
        name=EXECUTOR,
        address="10.0.0.2",
        executor_host=EXECUTOR,
        observed={"os": "Ubuntu 24.04", PERMISSIONS_FACT: OLD_PERMISSIONS},
    )
    await session.commit()
    return session


async def _post(api: AsyncClient, tasks_api: MagicMock, url: str = URL) -> Response:
    """Post the record request with ``tasks_api`` as the tasks client.

    :param api: The client.
    :param tasks_api: The tasks API stub.
    :param url: The route to post to.
    :return: The response.
    """
    extensions_app.dependency_overrides[get_tasks_client] = lambda: tasks_api
    return await api.post(url)


async def _observed(session: AsyncSession) -> dict[str, Any]:
    """Read node02's stored facts.

    :param session: The database session.
    :return: The host's ``observed`` document.
    """
    stored = await get_host(session, NODE_ID)
    assert stored is not None
    await session.refresh(stored)
    return stored.observed or {}


@pytest.mark.asyncio
@pytest.mark.usefixtures("host")
class TestRecordPermissionDrop:
    """Assert a drop's output replaces the host's permissions fact and nothing else."""

    async def test_a_drop_the_helper_made_is_recorded(
        self, api: AsyncClient, session: AsyncSession
    ) -> None:
        """Record the helper's check after the drop, keeping the host's other facts."""
        response = await _post(api, _tasks_api(lines=_report(0)))

        assert response.status_code == status.HTTP_200_OK
        body = response.json()
        assert body["status"] == PermissionDropStatus.OK.value
        observed = await _observed(session)
        assert body["permissions"] == observed[PERMISSIONS_FACT]
        recorded = json.loads(observed[PERMISSIONS_FACT])
        assert recorded["state"] == "ready"
        assert "grants" not in recorded
        assert observed["os"] == "Ubuntu 24.04"

    async def test_a_drop_is_recorded_once_its_report_is_read_while_the_stream_stays_open(
        self, api: AsyncClient, session: AsyncSession
    ) -> None:
        """Record the drop from its last report line without waiting for the live stream to end."""
        async with asyncio.timeout(2):
            response = await _post(api, _tasks_api(lines=_report(0), stays_open=True))

        assert response.json()["status"] == PermissionDropStatus.OK.value
        assert (await _observed(session))[PERMISSIONS_FACT] == response.json()[
            "permissions"
        ]

    async def test_a_step_still_starting_is_in_flight(
        self, api: AsyncClient, session: AsyncSession
    ) -> None:
        """Report a step whose output cannot be read yet as in flight."""
        tasks_api = _tasks_api(error=HTTPConflictException("not started"))

        response = await _post(api, tasks_api)

        assert response.json()["status"] == PermissionDropStatus.IN_FLIGHT.value
        assert (await _observed(session))[PERMISSIONS_FACT] == OLD_PERMISSIONS

    async def test_a_refused_drop_fails_with_the_helpers_reason(
        self, api: AsyncClient, session: AsyncSession
    ) -> None:
        """Fail a drop the helper refused and leave the fact alone."""
        lines = _report(77, output="pmm-operations helper: no grant ab12")

        response = await _post(api, _tasks_api(lines=lines))

        body = response.json()
        assert body["status"] == PermissionDropStatus.FAILED.value
        assert "77" in body["detail"]
        assert "no grant ab12" in body["detail"]
        assert (await _observed(session))[PERMISSIONS_FACT] == OLD_PERMISSIONS

    @pytest.mark.parametrize(
        ("history_status", "expected"),
        [
            (TaskHistoryStatusEnum.RUNNING.value, PermissionDropStatus.IN_FLIGHT),
            (TaskHistoryStatusEnum.FAILED.value, PermissionDropStatus.FAILED),
        ],
    )
    async def test_a_step_without_a_report_waits_until_it_ends(
        self,
        api: AsyncClient,
        history_status: str,
        expected: PermissionDropStatus,
    ) -> None:
        """Wait for a running step's report, and fail one that ended without it."""
        tasks_api = _tasks_api(history_status=history_status, lines=[])

        response = await _post(api, tasks_api)

        assert response.json()["status"] == expected.value

    async def test_a_step_from_another_host_is_refused(
        self, api: AsyncClient, session: AsyncSession
    ) -> None:
        """Refuse to record another host's output on this host."""
        tasks_api = _tasks_api(target="pmm-client-node03", lines=_report(0))

        response = await _post(api, tasks_api)

        assert response.status_code == status.HTTP_409_CONFLICT
        assert (await _observed(session))[PERMISSIONS_FACT] == OLD_PERMISSIONS
        tasks_api.stream.assert_not_called()

    async def test_an_unknown_host_is_not_found(self, api: AsyncClient) -> None:
        """Answer 404 for a host OM does not hold."""
        response = await _post(
            api, _tasks_api(), f"{BASE}/hosts/id-gone/permission-drops/1"
        )

        assert response.status_code == status.HTTP_404_NOT_FOUND
