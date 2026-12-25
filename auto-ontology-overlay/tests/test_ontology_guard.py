# SPDX-License-Identifier: Apache-2.0
"""Unit tests for ontology_guard (runs with stdlib unittest; SQL AST tests run when sqlglot is installed)."""

from __future__ import annotations

import hashlib
import hmac
import importlib.util
import os
import sys
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from auto_ontology.security.ontology_guard import (  # noqa: E402
    RlsPredicate,
    SecurityGuardError,
    UserDataPolicy,
    filter_ontology_candidates,
    is_sensitive_column_name,
    mask_result_rows,
    mask_value,
    strip_sensitive_samples,
    verify_proxy_headers,
)

HAS_SQLGLOT = importlib.util.find_spec("sqlglot") is not None


def _signed_headers(
    secret: str,
    *,
    user_id: str = "u-100",
    role: str = "viewer",
    account_type: str = "SOURCE_USER_ID",
    delegation_uid: str = "EMP_E1001",
    ts: int | None = None,
) -> dict[str, str]:
    ts_str = str(int(time.time()) if ts is None else ts)
    payload = f"{user_id}|{role}|{account_type}|{delegation_uid}|{ts_str}".encode("utf-8")
    sig = hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()
    return {
        "X-Auth-User-Id": user_id,
        "X-Auth-Role": role,
        "X-Dataphin-Account-Type": account_type,
        "X-Dataphin-Delegation-Uid": delegation_uid,
        "X-Proxy-Timestamp": ts_str,
        "X-Proxy-Signature": sig,
    }


class TestProxySignature(unittest.TestCase):
    def setUp(self) -> None:
        self._old = os.environ.get("AUTO_ONTOLOGY_INTERNAL_SIGNING_SECRET")
        os.environ["AUTO_ONTOLOGY_INTERNAL_SIGNING_SECRET"] = "unit-test-secret-key"

    def tearDown(self) -> None:
        if self._old is None:
            os.environ.pop("AUTO_ONTOLOGY_INTERNAL_SIGNING_SECRET", None)
        else:
            os.environ["AUTO_ONTOLOGY_INTERNAL_SIGNING_SECRET"] = self._old

    def test_valid_signature(self) -> None:
        ctx = verify_proxy_headers(_signed_headers("unit-test-secret-key"))
        self.assertEqual(ctx.user_id, "u-100")
        self.assertEqual(ctx.delegation_uid, "EMP_E1001")
        self.assertEqual(ctx.account_type, "SOURCE_USER_ID")

    def test_missing_secret_fails_closed(self) -> None:
        os.environ.pop("AUTO_ONTOLOGY_INTERNAL_SIGNING_SECRET", None)
        with self.assertRaises(SecurityGuardError) as cm:
            verify_proxy_headers(_signed_headers("unit-test-secret-key"))
        self.assertEqual(cm.exception.code, "SIGNING_SECRET_MISSING")

    def test_expired_timestamp_rejected(self) -> None:
        headers = _signed_headers("unit-test-secret-key", ts=int(time.time()) - 300)
        with self.assertRaises(SecurityGuardError) as cm:
            verify_proxy_headers(headers)
        self.assertEqual(cm.exception.code, "SIGNATURE_EXPIRED")

    def test_malformed_timestamp_rejected(self) -> None:
        headers = _signed_headers("unit-test-secret-key")
        headers["X-Proxy-Timestamp"] = "not-a-number"
        with self.assertRaises(SecurityGuardError) as cm:
            verify_proxy_headers(headers)
        self.assertEqual(cm.exception.code, "INVALID_TIMESTAMP")

    def test_tampered_uid_rejected(self) -> None:
        headers = _signed_headers("unit-test-secret-key")
        headers["X-Dataphin-Delegation-Uid"] = "EMP_ADMIN"
        with self.assertRaises(SecurityGuardError) as cm:
            verify_proxy_headers(headers)
        self.assertEqual(cm.exception.code, "INVALID_SIGNATURE")

    def test_invalid_account_type_rejected(self) -> None:
        headers = _signed_headers("unit-test-secret-key", account_type="EVIL_TYPE")
        with self.assertRaises(SecurityGuardError) as cm:
            verify_proxy_headers(headers)
        self.assertEqual(cm.exception.code, "INVALID_ACCOUNT_TYPE")


class TestOntologyFilteringAndMasking(unittest.TestCase):
    def test_filter_hides_denied_table_and_column(self) -> None:
        policy = UserDataPolicy(
            allowed_tables={"dw_sales.dws_order"},
            column_access={
                "dw_sales.dws_order.net_margin": "deny",
                "dw_sales.dws_order.mobile": "mask",
            },
            mask_strategies={"dw_sales.dws_order.mobile": "partial"},
            default_table_policy="deny",
        )
        candidates = [
            {
                "full_name": "dw_sales.dws_order",
                "columns": [
                    {"name": "order_id", "sample_values": ["O1"]},
                    {"name": "net_margin", "sample_values": ["12.3"]},
                    {"name": "mobile", "sample_values": ["13800138000"]},
                ],
            },
            {"full_name": "dw_hr.payroll", "columns": [{"name": "salary"}]},
        ]
        safe = filter_ontology_candidates(candidates, policy)
        self.assertEqual(len(safe), 1)
        col_names = [c["name"] for c in safe[0]["columns"]]
        self.assertEqual(col_names, ["order_id", "mobile"])
        mobile_col = safe[0]["columns"][1]
        self.assertNotIn("sample_values", mobile_col)
        self.assertTrue(mobile_col.get("masked_for_user"))

    def test_sensitive_sample_stripping(self) -> None:
        self.assertTrue(is_sensitive_column_name("customer_mobile"))
        self.assertTrue(is_sensitive_column_name("id_card_no"))
        self.assertFalse(is_sensitive_column_name("order_date"))
        self.assertEqual(strip_sensitive_samples("mobile", ["13800138000"], force_disable=True), [])
        self.assertEqual(strip_sensitive_samples("region", ["east"], force_disable=True), ["east"])

    def test_mask_result_rows(self) -> None:
        policy = UserDataPolicy(
            allowed_tables={"dw_sales.dim_customer"},
            column_access={
                "dw_sales.dim_customer.mobile": "mask",
                "dw_sales.dim_customer.id_card": "mask",
                "dw_sales.dim_customer.email": "mask",
            },
            mask_strategies={
                "dw_sales.dim_customer.mobile": "partial",
                "dw_sales.dim_customer.id_card": "hash",
                "dw_sales.dim_customer.email": "null",
            },
        )
        rows = [{"mobile": "13800138000", "id_card": "110101199001011234", "email": "alice@example.com"}]
        redacted, applied = mask_result_rows(rows, policy, ["dw_sales.dim_customer"])
        self.assertEqual(applied, ["email", "id_card", "mobile"])
        self.assertEqual(redacted[0]["mobile"], "138****00")
        self.assertTrue(str(redacted[0]["id_card"]).startswith("sha256:"))
        self.assertIsNone(redacted[0]["email"])
        self.assertEqual(mask_value("a@b.com", "partial"), "a***@b.com")


@unittest.skipUnless(HAS_SQLGLOT, "sqlglot not installed in this container")
class TestSqlGuard(unittest.TestCase):
    def setUp(self) -> None:
        from auto_ontology.security.ontology_guard import validate_readonly_sql

        self.validate = validate_readonly_sql
        self.policy = UserDataPolicy(
            allowed_tables={"dw_sales.dws_order"},
            column_access={
                "dw_sales.dws_order.net_margin": "deny",
                "dw_sales.dws_order.mobile": "mask",
            },
            rls_predicates=(
                RlsPredicate(
                    table_name="dw_sales.dws_order",
                    column="region",
                    operator="eq",
                    value="east",
                ),
            ),
            default_table_policy="deny",
        )

    def test_blocks_select_star(self) -> None:
        with self.assertRaises(SecurityGuardError) as cm:
            self.validate("SELECT * FROM dw_sales.dws_order", self.policy)
        self.assertEqual(cm.exception.code, "SELECT_STAR_FORBIDDEN")

    def test_blocks_table_star(self) -> None:
        with self.assertRaises(SecurityGuardError) as cm:
            self.validate("SELECT o.* FROM dw_sales.dws_order o", self.policy)
        self.assertEqual(cm.exception.code, "SELECT_STAR_FORBIDDEN")

    def test_allows_count_star_and_injects_rls(self) -> None:
        sql, tables, _ = self.validate("SELECT COUNT(*) FROM dw_sales.dws_order", self.policy)
        self.assertIn("region = 'east'", sql.lower())
        self.assertEqual(tables, ["dw_sales.dws_order"])

    def test_blocks_denied_column(self) -> None:
        with self.assertRaises(SecurityGuardError) as cm:
            self.validate("SELECT order_id, net_margin FROM dw_sales.dws_order", self.policy)
        self.assertEqual(cm.exception.code, "COLUMN_DENIED")

    def test_blocks_denied_column_in_cte(self) -> None:
        with self.assertRaises(SecurityGuardError) as cm:
            self.validate(
                "WITH tmp AS (SELECT order_id, net_margin FROM dw_sales.dws_order) SELECT order_id FROM tmp",
                self.policy,
            )
        self.assertEqual(cm.exception.code, "COLUMN_DENIED")

    def test_blocks_ddl_and_multi_statement(self) -> None:
        with self.assertRaises(SecurityGuardError):
            self.validate("DROP TABLE dw_sales.dws_order", self.policy)
        with self.assertRaises(SecurityGuardError):
            self.validate("SELECT order_id FROM dw_sales.dws_order; SELECT 1", self.policy)

    def test_parse_error_fails_closed(self) -> None:
        with self.assertRaises(SecurityGuardError) as cm:
            self.validate("SELECT FROM WHERE ((", self.policy)
        self.assertEqual(cm.exception.code, "SQL_PARSE_ERROR")


if __name__ == "__main__":
    unittest.main()
