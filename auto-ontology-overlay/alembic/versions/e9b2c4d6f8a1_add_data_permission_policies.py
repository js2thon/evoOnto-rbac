# SPDX-License-Identifier: Apache-2.0
"""add data_permission_settings, data_permission_policy, data_permission_audit

Revision ID: e9b2c4d6f8a1
Revises: d81f3c6a2b47
Create Date: 2026-12-25 00:00:00.000000
"""

from collections.abc import Sequence

from alembic import op
import sqlalchemy as sa


revision: str = "e9b2c4d6f8a1"
down_revision: str | Sequence[str] | None = "d81f3c6a2b47"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Create persistent RBAC / Dataphin data-permission governance tables."""
    op.create_table(
        "data_permission_settings",
        sa.Column("id", sa.Text(), nullable=False),
        sa.Column(
            "enable_delegation_headers",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("true"),
        ),
        sa.Column(
            "account_type",
            sa.Text(),
            nullable=False,
            server_default="SOURCE_USER_ID",
        ),
        sa.Column(
            "delegation_claim",
            sa.Text(),
            nullable=False,
            server_default="employee_id",
        ),
        sa.Column(
            "hide_denied_columns",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("true"),
        ),
        sa.Column(
            "block_select_star",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("true"),
        ),
        sa.Column(
            "disable_sensitive_samples",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("true"),
        ),
        sa.Column(
            "enforce_rls_predicates",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("true"),
        ),
        sa.Column(
            "default_table_policy",
            sa.Text(),
            nullable=False,
            server_default="deny",
        ),
        sa.Column("updated_by", sa.Text(), nullable=True),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.CheckConstraint(
            "account_type IN ('SOURCE_USER_ID', 'ACCOUNT_NAME', 'USER_ID')",
            name="ck_dps_account_type",
        ),
        sa.CheckConstraint(
            "default_table_policy IN ('allow', 'deny')",
            name="ck_dps_default_table_policy",
        ),
    )

    op.execute(
        """
        INSERT INTO data_permission_settings (
            id, enable_delegation_headers, account_type, delegation_claim,
            hide_denied_columns, block_select_star, disable_sensitive_samples,
            enforce_rls_predicates, default_table_policy
        )
        VALUES (
            'default', true, 'SOURCE_USER_ID', 'employee_id',
            true, true, true, true, 'deny'
        )
        ON CONFLICT (id) DO NOTHING
        """
    )

    op.create_table(
        "data_permission_policy",
        sa.Column("id", sa.Text(), nullable=False),
        sa.Column("subject_type", sa.Text(), nullable=False),
        sa.Column("subject_id", sa.Text(), nullable=False),
        sa.Column("table_name", sa.Text(), nullable=False),
        sa.Column("column_name", sa.Text(), nullable=False, server_default=""),
        sa.Column("access", sa.Text(), nullable=False, server_default="allow"),
        sa.Column("mask_strategy", sa.Text(), nullable=False, server_default="partial"),
        sa.Column("rls_column", sa.Text(), nullable=True),
        sa.Column("rls_operator", sa.Text(), nullable=True),
        sa.Column("rls_value", sa.Text(), nullable=True),
        sa.Column(
            "sensitive",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column("updated_by", sa.Text(), nullable=True),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "subject_type",
            "subject_id",
            "table_name",
            "column_name",
            name="uq_dpp_subject_target",
        ),
        sa.CheckConstraint(
            "subject_type IN ('user', 'group', 'delegation_uid')",
            name="ck_dpp_subject_type",
        ),
        sa.CheckConstraint(
            "access IN ('allow', 'mask', 'deny')",
            name="ck_dpp_access",
        ),
        sa.CheckConstraint(
            "mask_strategy IN ('partial', 'hash', 'null')",
            name="ck_dpp_mask_strategy",
        ),
        sa.CheckConstraint(
            "rls_operator IS NULL OR rls_operator IN ('eq', 'in', 'neq')",
            name="ck_dpp_rls_operator",
        ),
    )
    op.create_index(
        "ix_dpp_subject",
        "data_permission_policy",
        ["subject_type", "subject_id"],
    )
    op.create_index(
        "ix_dpp_table",
        "data_permission_policy",
        ["table_name"],
    )

    op.create_table(
        "data_permission_audit",
        sa.Column("id", sa.Text(), nullable=False),
        sa.Column("user_id", sa.Text(), nullable=False),
        sa.Column("delegation_uid", sa.Text(), nullable=False),
        sa.Column("account_type", sa.Text(), nullable=False),
        sa.Column("role", sa.Text(), nullable=False),
        sa.Column("decision", sa.Text(), nullable=False),
        sa.Column("reason_code", sa.Text(), nullable=False),
        sa.Column("sql_preview", sa.Text(), nullable=True),
        sa.Column("tables_referenced", sa.Text(), nullable=False, server_default="[]"),
        sa.Column("hidden_columns", sa.Text(), nullable=False, server_default="[]"),
        sa.Column("masked_columns", sa.Text(), nullable=False, server_default="[]"),
        sa.Column("row_count", sa.Integer(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.CheckConstraint(
            "decision IN ('allow', 'deny')",
            name="ck_dpa_decision",
        ),
    )
    op.create_index(
        "ix_dpa_created_at",
        "data_permission_audit",
        ["created_at"],
    )
    op.create_index(
        "ix_dpa_delegation_uid",
        "data_permission_audit",
        ["delegation_uid"],
    )


def downgrade() -> None:
    """Drop RBAC / Dataphin data-permission governance tables."""
    op.drop_index("ix_dpa_delegation_uid", table_name="data_permission_audit")
    op.drop_index("ix_dpa_created_at", table_name="data_permission_audit")
    op.drop_table("data_permission_audit")
    op.drop_index("ix_dpp_table", table_name="data_permission_policy")
    op.drop_index("ix_dpp_subject", table_name="data_permission_policy")
    op.drop_table("data_permission_policy")
    op.drop_table("data_permission_settings")
