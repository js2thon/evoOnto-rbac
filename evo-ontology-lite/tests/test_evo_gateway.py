# SPDX-License-Identifier: Apache-2.0
"""Unit tests for evo-ontology-lite (stdlib unittest; SQL AST tests run when sqlglot is installed)."""

from __future__ import annotations

import hashlib
import hmac
import importlib.util
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from gateway.dataphin_jdbc import SqliteReadOnlyExecutor  # noqa: E402
from gateway.evo_adapter import GuardedEvoOntology  # noqa: E402
from gateway.ontology_guard import (  # noqa: E402
    CallerContext,
    SecurityGuardError,
    UserDataPolicy,
    verify_proxy_headers,
)
from gateway.policy_store import GovernancePolicyStore  # noqa: E402

SAMPLE_WS = ROOT / "sample-workspace" / ".evoontology"
HAS_SQLGLOT = importlib.util.find_spec("sqlglot") is not None


class TestEvoOntologyRbacFiltering(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = Path(tempfile.mkdtemp())
        self.ws = self.tmpdir / ".evoontology"
        shutil.copytree(SAMPLE_WS, self.ws)
        self.evo = GuardedEvoOntology(self.ws)
        self.viewer_policy = UserDataPolicy(
            allowed_tables={"dw_sales.dws_order_summary", "dw_sales.dim_customer_profile"},
            denied_tables={"dw_hr.dwd_employee_payroll"},
            column_access={
                "dw_sales.dws_order_summary.gmv_amount": "allow",
                "dw_sales.dws_order_summary.net_margin": "deny",
                "dw_sales.dim_customer_profile.mobile": "mask",
            },
            mask_strategies={"dw_sales.dim_customer_profile.mobile": "partial"},
            default_table_policy="deny",
            default_column_policy="deny",
        )

    def tearDown(self) -> None:
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_hides_denied_table_column_relations_and_redacts_evidence(self) -> None:
        res = self.evo.browse_semantics("orders margin salary mobile", self.viewer_policy, limit=12)
        ids = {item["id"] for item in res["items"]}
        self.assertIn("term_order_gmv", ids)
        self.assertIn("map_order_gmv", ids)
        self.assertIn("map_customer_mobile", ids)
        # Denied column/table terms and their relations MUST be hidden
        self.assertNotIn("term_net_margin", ids)
        self.assertNotIn("map_net_margin", ids)
        self.assertNotIn("term_employee_salary", ids)
        self.assertNotIn("map_employee_salary", ids)
        self.assertNotIn("rel_order_margin", ids)
        self.assertGreater(res["hidden_items_for_caller"], 0)

        # Masked mapping must not expose sample_values
        mobile_map = next(i for i in res["items"] if i["id"] == "map_customer_mobile")
        self.assertTrue(mobile_map.get("masked_for_user"))
        self.assertNotIn("sample_values", mobile_map)

        # Evidence raw results must be redacted
        _, raw = self.evo.load_records()
        filtered, _ = self.evo._filter_records(raw, self.viewer_policy)
        ev_ids = {e["id"] for e in filtered["evidence"]}
        self.assertNotIn("ev_margin_01", ev_ids)
        self.assertNotIn("ev_hr_01", ev_ids)
        for ev in filtered["evidence"]:
            self.assertEqual(ev["result"], "[redacted_for_policy]")

    def test_admin_sees_full_ontology(self) -> None:
        admin_policy = UserDataPolicy(is_admin_bypass=True, default_table_policy="allow")
        manifest = self.evo.manifest(admin_policy)
        self.assertEqual(manifest["version"], "v0")
        self.assertEqual(manifest["hidden_items_for_caller"], 0)
        self.assertEqual(manifest["counts"]["terms"], 4)
        self.assertEqual(manifest["counts"]["mappings"], 4)

    def test_evolution_isolation_and_publish_bumps_version(self) -> None:
        viewer = CallerContext("u-1", "viewer", "SOURCE_USER_ID", "EMP_1001")
        admin = CallerContext("u-0", "admin", "SOURCE_USER_ID", "EMP_ADMIN")
        prop = self.evo.stage_evolution_proposal(
            caller=viewer,
            family="terms",
            operation="upsert",
            record={"id": "term_order_cnt", "name": "订单数", "type": "metric"},
            reason="Add order count alias",
        )
        # Active version must remain untouched until admin publishes
        self.assertEqual(self.evo.active_version(), "v0")
        published = self.evo.publish_proposal(prop["id"], admin_uid=admin.delegation_uid)
        self.assertEqual(published["published_version"], "v1")
        self.assertEqual(self.evo.active_version(), "v1")

    def test_chinese_bigram_recall_and_graph_closure(self) -> None:
        # Query without spaces should still match via CJK bigrams and attach closure
        res = self.evo.browse_semantics("客户手机", self.viewer_policy, limit=2)
        self.assertIn("closure", res)
        closure_map_ids = {m["id"] for m in res["closure"]["mappings"]}
        self.assertIn("map_customer_mobile", closure_map_ids)
        # Unauthorized tables/columns must still be excluded from closure
        self.assertNotIn("map_employee_salary", closure_map_ids)
        self.assertNotIn("map_net_margin", closure_map_ids)


class TestPolicyStoreAndSqliteExecutor(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = Path(tempfile.mkdtemp())
        self.state_file = self.tmpdir / "governance-state.json"
        self.state_file.write_text(
            json.dumps(
                {
                    "options": {"hideDeniedColumns": True, "blockSelectStar": True},
                    "users": [
                        {
                            "id": "u-sales",
                            "email": "sales@corp.com",
                            "delegationUid": "EMP_S01",
                            "policies": {
                                "dw_sales.dws_order_summary": {
                                    "allowTable": True,
                                    "columns": {"gmv_amount": "allow", "net_margin": "deny"},
                                    "rowFilter": "region = '华东'",
                                }
                            },
                        }
                    ],
                },
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        self.db_file = self.tmpdir / "demo.sqlite"
        conn = sqlite3.connect(self.db_file)
        conn.execute("CREATE TABLE orders (order_id TEXT, region TEXT, gmv REAL)")
        conn.execute("INSERT INTO orders VALUES ('O1', '华东', 100.5), ('O2', '华南', 50.0)")
        conn.commit()
        conn.close()

    def tearDown(self) -> None:
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_policy_store_resolves_user_and_unknown_fails_closed(self) -> None:
        store = GovernancePolicyStore(self.state_file)
        known = store.resolve_policy(CallerContext("u-sales", "viewer", "SOURCE_USER_ID", "EMP_S01"))
        self.assertTrue(known.is_table_allowed("dw_sales.dws_order_summary"))
        self.assertEqual(known.column_mode("dw_sales.dws_order_summary", "net_margin"), "deny")
        self.assertEqual(len(known.rls_for_table("dw_sales.dws_order_summary")), 1)

        unknown = store.resolve_policy(CallerContext("u-999", "viewer", "SOURCE_USER_ID", "STRANGER"))
        self.assertFalse(unknown.is_table_allowed("dw_sales.dws_order_summary"))

    def test_console_schema_and_dynamic_table_id_matching(self) -> None:
        console_state = self.tmpdir / "console-state.json"
        console_state.write_text(
            json.dumps(
                {
                    "simulatorOptions": {
                        "enableMetadataPrefilter": True,
                        "blockSelectStar": True,
                        "disableSensitiveSamples": True,
                        "enableJdbcDelegation": True,
                    },
                    "users": [
                        {
                            "id": "u-pg",
                            "delegationUid": "EMP_PG1",
                            "policies": {
                                "public_orders": {
                                    "visible": True,
                                    "allowSampleValues": False,
                                    "columns": {"amount": "allow", "cost": "deny", "phone": "mask"},
                                    "rowRule": {
                                        "column": "region",
                                        "operator": "IN",
                                        "values": ["华东", "华北"],
                                    },
                                }
                            },
                        }
                    ],
                },
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        store = GovernancePolicyStore(console_state)
        opts = store.get_options()
        self.assertTrue(opts["enforce_rls_predicates"])
        pol = store.resolve_policy(CallerContext("u-pg", "viewer", "SOURCE_USER_ID", "EMP_PG1"))
        self.assertTrue(pol.is_table_allowed("public.orders"))
        # Must NOT leak across schemas
        self.assertFalse(pol.is_table_allowed("hr.orders"))
        self.assertEqual(pol.column_mode("public.orders", "cost"), "deny")
        self.assertEqual(pol.column_mode("public.orders", "phone"), "mask")
        rls = pol.rls_for_table("public.orders")
        self.assertEqual(len(rls), 1)
        self.assertEqual(rls[0].operator, "in")
        self.assertEqual(rls[0].value, "华东,华北")

    def test_sqlite_executor_is_read_only(self) -> None:
        executor = SqliteReadOnlyExecutor(str(self.db_file))
        caller = CallerContext("u-sales", "viewer", "SOURCE_USER_ID", "EMP_S01")
        res = executor.execute_query("SELECT order_id, gmv FROM orders", caller)
        self.assertEqual(res["row_count"], 2)
        with self.assertRaises(sqlite3.DatabaseError):
            executor.execute_query("DELETE FROM orders", caller)

    def test_audit_records_question(self) -> None:
        audit_file = self.tmpdir / "evo-audit.jsonl"
        store = GovernancePolicyStore(self.state_file, audit_file)
        caller = CallerContext("u-sales", "viewer", "SOURCE_USER_ID", "EMP_S01")
        store.record_audit(
            caller=caller,
            action="execute_sql",
            decision="allow",
            reason_code="OK",
            question="华东大区订单总额是多少？",
            detail="SELECT gmv_amount FROM dw_sales.dws_order_summary",
            tables=["dw_sales.dws_order_summary"],
            row_count=2,
        )
        entries = store.list_audit(limit=10)
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["question"], "华东大区订单总额是多少？")

    def test_hmac_signature_check(self) -> None:
        os.environ["AUTO_ONTOLOGY_INTERNAL_SIGNING_SECRET"] = "evo-test-secret"
        try:
            ts = str(int(time.time()))
            payload = f"u-1|viewer|SOURCE_USER_ID|EMP_1|{ts}".encode("utf-8")
            sig = hmac.new(b"evo-test-secret", payload, hashlib.sha256).hexdigest()
            ctx = verify_proxy_headers(
                {
                    "X-Auth-User-Id": "u-1",
                    "X-Auth-Role": "viewer",
                    "X-Dataphin-Account-Type": "SOURCE_USER_ID",
                    "X-Dataphin-Delegation-Uid": "EMP_1",
                    "X-Proxy-Timestamp": ts,
                    "X-Proxy-Signature": sig,
                }
            )
            self.assertEqual(ctx.delegation_uid, "EMP_1")
            with self.assertRaises(SecurityGuardError):
                verify_proxy_headers({"X-Auth-User-Id": "u-1"})
        finally:
            os.environ.pop("AUTO_ONTOLOGY_INTERNAL_SIGNING_SECRET", None)

    def test_hmac_v2_replay_and_key_rotation(self) -> None:
        from gateway.ontology_guard import clear_nonce_cache_for_tests

        clear_nonce_cache_for_tests()
        os.environ["AUTO_ONTOLOGY_INTERNAL_SIGNING_KEYS"] = "k1:old-secret,k2:new-secret"
        try:
            ts = str(int(time.time()))
            nonce = "nonce-test-001"
            body = b'{"sql":"SELECT 1"}'
            body_hash = hashlib.sha256(body).hexdigest()
            payload = f"POST|/api/evo/preview|{body_hash}|u-1|viewer|SOURCE_USER_ID|EMP_1|{ts}|{nonce}".encode("utf-8")
            sig = hmac.new(b"new-secret", payload, hashlib.sha256).hexdigest()
            hdrs = {
                "X-Auth-User-Id": "u-1",
                "X-Auth-Role": "viewer",
                "X-Dataphin-Account-Type": "SOURCE_USER_ID",
                "X-Dataphin-Delegation-Uid": "EMP_1",
                "X-Proxy-Timestamp": ts,
                "X-Proxy-Nonce": nonce,
                "X-Proxy-Key-Id": "k2",
                "X-Proxy-Signature": sig,
            }
            ctx = verify_proxy_headers(hdrs, method="POST", path="/api/evo/preview", body_bytes=body)
            self.assertEqual(ctx.user_id, "u-1")
            # Replay with same nonce must fail
            with self.assertRaises(SecurityGuardError):
                verify_proxy_headers(hdrs, method="POST", path="/api/evo/preview", body_bytes=body)
            # Body tamper must fail
            with self.assertRaises(SecurityGuardError):
                verify_proxy_headers(
                    {**hdrs, "X-Proxy-Nonce": "nonce-test-002"},
                    method="POST",
                    path="/api/evo/preview",
                    body_bytes=b'{"sql":"SELECT 2"}',
                )
        finally:
            os.environ.pop("AUTO_ONTOLOGY_INTERNAL_SIGNING_KEYS", None)
            clear_nonce_cache_for_tests()

    def test_strict_user_matching_and_decoupled_rls_and_default_deny_columns(self) -> None:
        state_file = self.tmpdir / "strict-state.json"
        state_file.write_text(
            json.dumps(
                {
                    "policyVersion": "p9",
                    "simulatorOptions": {
                        "enableJdbcDelegation": False,
                        "enforceRlsPredicates": True,
                        "defaultUnconfiguredColumnPolicy": "deny",
                    },
                    "users": [
                        {
                            "id": "u-exact",
                            "email": "exact@corp.com",
                            "delegationUid": "EMP_EXACT",
                            "banned": False,
                            "policies": {
                                "dw_sales.dws_order_summary": {
                                    "visible": True,
                                    "columns": {"gmv_amount": "allow"},
                                }
                            },
                        },
                        {
                            "id": "u-banned",
                            "email": "banned@corp.com",
                            "delegationUid": "EMP_BAN",
                            "banned": True,
                            "policies": {
                                "dw_sales.dws_order_summary": {
                                    "visible": True,
                                    "columns": {"gmv_amount": "allow"},
                                }
                            },
                        },
                    ],
                },
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        store = GovernancePolicyStore(state_file)
        opts = store.get_options()
        # RLS stays enforced even when enableJdbcDelegation is False
        self.assertTrue(opts["enforce_rls_predicates"])
        self.assertEqual(opts["policy_version"], "p9")

        # Delegation UID mismatch must fail closed
        conflict = store.resolve_policy(CallerContext("u-exact", "viewer", "SOURCE_USER_ID", "EMP_WRONG"))
        self.assertFalse(conflict.is_table_allowed("dw_sales.dws_order_summary"))

        # Banned user must fail closed
        banned = store.resolve_policy(CallerContext("u-banned", "viewer", "SOURCE_USER_ID", "EMP_BAN"))
        self.assertFalse(banned.is_table_allowed("dw_sales.dws_order_summary"))

        # Unconfigured column defaults to deny
        exact = store.resolve_policy(CallerContext("u-exact", "viewer", "SOURCE_USER_ID", "EMP_EXACT"))
        self.assertEqual(exact.column_mode("dw_sales.dws_order_summary", "gmv_amount"), "allow")
        self.assertEqual(exact.column_mode("dw_sales.dws_order_summary", "new_secret_col"), "deny")

    def test_projection_lineage_fallback_and_masking(self) -> None:
        from gateway.ontology_guard import extract_projection_lineage_fallback, mask_result_rows

        pol = UserDataPolicy(
            allowed_tables={"dw_sales.dim_customer_profile"},
            column_access={
                "dw_sales.dim_customer_profile.mobile": "mask",
                "dw_sales.dim_customer_profile.customer_name": "allow",
            },
            mask_strategies={"dw_sales.dim_customer_profile.mobile": "partial"},
        )
        sql = "SELECT customer_name, mobile AS contact, CONCAT(mobile, '!') AS phone_tag FROM dw_sales.dim_customer_profile"
        pmap = extract_projection_lineage_fallback(sql, pol, ["dw_sales.dim_customer_profile"])
        self.assertIn("contact", pmap)
        self.assertIn("phone_tag", pmap)
        rows = [{"customer_name": "Alice", "contact": "13812345678", "phone_tag": "13812345678!"}]
        masked_rows, masked_cols = mask_result_rows(
            rows,
            pol,
            ["dw_sales.dim_customer_profile"],
            projection_mask_map=pmap,
        )
        self.assertIn("contact", masked_cols)
        self.assertIn("phone_tag", masked_cols)
        self.assertEqual(masked_rows[0]["contact"], "138****5678")
        self.assertEqual(masked_rows[0]["phone_tag"], "[MASKED_EXPR]")

        # Unified decision + SQL pushdown expressions + idempotency parity
        from gateway.ontology_guard import build_sql_mask_expr, decide_masking_action, mask_value

        d_phone = decide_masking_action(pol, "dw_sales.dim_customer_profile", "mobile", dialect="postgres")
        self.assertEqual(d_phone["strategy"], "phone")
        self.assertEqual(d_phone["execution"], "sql_pushdown")
        self.assertTrue(d_phone["sql_pushable"])

        d_deriv = decide_masking_action(pol, "dw_sales.dim_customer_profile", "mobile", is_derived=True)
        self.assertEqual(d_deriv["strategy"], "redact_derived")
        self.assertEqual(d_deriv["execution"], "post_query")
        self.assertFalse(d_deriv["sql_pushable"])

        self.assertIn("****", build_sql_mask_expr("mobile", "phone", dialect="postgres") or "")
        self.assertIn("SHA256", build_sql_mask_expr("mobile", "hash", dialect="postgres") or "")
        self.assertIsNone(build_sql_mask_expr("mobile", "hash", dialect="sqlite"))

        # Idempotent: already-masked values stay unchanged
        self.assertEqual(mask_value("138****5678", "phone"), "138****5678")
        self.assertEqual(mask_value("alice@example.com", "email"), "al***@example.com")
        self.assertEqual(mask_value("al***@example.com", "email"), "al***@example.com")
        h1 = mask_value("13812345678", "hash")
        self.assertTrue(str(h1).startswith("sha256:"))
        self.assertEqual(mask_value(h1, "hash"), h1)

    def test_audit_redaction_and_write_failure_counter_and_sqlite_truncation(self) -> None:
        audit_file = self.tmpdir / "redact-audit.jsonl"
        store = GovernancePolicyStore(self.state_file, audit_file)
        caller = CallerContext("u-sales", "viewer", "SOURCE_USER_ID", "EMP_S01")
        store.record_audit(
            caller=caller,
            action="execute_sql",
            decision="allow",
            reason_code="OK",
            question="Bearer sk-abcdef1234567890 手机 13812345678",
            detail="SELECT 1",
            policy_version="p9",
        )
        entries = store.list_audit(limit=5)
        self.assertNotIn("sk-abcdef1234567890", entries[0]["question"])
        self.assertNotIn("13812345678", entries[0]["question"])
        self.assertEqual(entries[0]["policy_version"], "p9")

        # Point audit path at a directory to force write failure and verify counter increments
        bad_store = GovernancePolicyStore(self.state_file, self.tmpdir)
        bad_store.record_audit(caller=caller, action="x", decision="deny", reason_code="E")
        self.assertGreaterEqual(bad_store.audit_write_failures, 1)

        # Truncation flag when max_rows exceeded
        executor = SqliteReadOnlyExecutor(str(self.db_file), max_rows=1)
        res = executor.execute_query("SELECT order_id, gmv FROM orders", caller)
        self.assertTrue(res["truncated"])
        self.assertEqual(res["row_count"], 1)

    def test_property_policy_hides_or_masks_mapping(self) -> None:
        tmpdir2 = Path(tempfile.mkdtemp())
        try:
            ws2 = tmpdir2 / ".evoontology"
            shutil.copytree(SAMPLE_WS, ws2)
            evo2 = GuardedEvoOntology(ws2)
            pol = UserDataPolicy(
                allowed_tables={"dw_sales.dim_customer_profile"},
                property_policies={"term_customer_mobile.mobile": "deny"},
            )
            res = evo2.browse_semantics("mobile", pol, limit=10)
            ids = {i["id"] for i in res["items"]}
            self.assertNotIn("map_customer_mobile", ids)
        finally:
            shutil.rmtree(tmpdir2, ignore_errors=True)


@unittest.skipUnless(HAS_SQLGLOT, "sqlglot not installed in this container")
class TestEvoSqlGuard(unittest.TestCase):
    def test_blocks_select_star_and_injects_rls(self) -> None:
        from gateway.ontology_guard import RlsPredicate, validate_readonly_sql

        pol = UserDataPolicy(
            allowed_tables={"dw_sales.dws_order_summary"},
            column_access={"dw_sales.dws_order_summary.net_margin": "deny"},
            rls_predicates=(RlsPredicate("dw_sales.dws_order_summary", "region", "eq", "华东"),),
        )
        with self.assertRaises(SecurityGuardError):
            validate_readonly_sql("SELECT * FROM dw_sales.dws_order_summary", pol)
        sql, _, _, _ = validate_readonly_sql("SELECT gmv_amount FROM dw_sales.dws_order_summary", pol)
        self.assertIn("华东", sql)


if __name__ == "__main__":
    unittest.main()
