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

"""add bootstrap_run.elevation and bootstrap_run.operation_id

Revision ID: 7c3e1a9d5b20
Revises: 4d7a2e9c1b6f
Create Date: 2026-12-21 22:00:00.000000

Hand-written, matching this table's own prior migrations' note on why:
autogenerate proposes a wrong diff against it.

How a run's privileged work reaches root, defaulting to SUDO so existing runs keep
running their steps as root, and the PMM operation a helper-routed run names in
its requests.
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

from app.extensions.apps.shared.om.config import om_schema
from app.extensions.config import extensions_settings as sep_settings


# revision identifiers, used by Alembic.
revision: str = "7c3e1a9d5b20"
down_revision: Union[str, None] = "4d7a2e9c1b6f"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    schema = om_schema(sep_settings.DATABASE)
    op.add_column(
        "bootstrap_run",
        sa.Column(
            "elevation",
            sa.Enum(
                "SUDO",
                "HELPER_SUDO",
                "HELPER_SOCKET",
                name="runelevation",
                native_enum=False,
                create_constraint=True,
            ),
            nullable=False,
            server_default="SUDO",
        ),
        schema=schema,
    )
    op.add_column(
        "bootstrap_run",
        sa.Column("operation_id", sa.Text(), nullable=True),
        schema=schema,
    )


def downgrade() -> None:
    schema = om_schema(sep_settings.DATABASE)
    op.drop_column("bootstrap_run", "operation_id", schema=schema)
    op.drop_column("bootstrap_run", "elevation", schema=schema)
