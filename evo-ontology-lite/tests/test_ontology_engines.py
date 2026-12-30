import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from gateway.ontology_kernel import compile_ontology_graph  # noqa: E402

from gateway.abox_projector import (  # noqa: E402
    PolicyBoundAboxCache,
    clamp_query_budget,
    compile_object_projection,
)
from gateway.construction_engine import build_ontology_from_schema  # noqa: E402
from gateway.evo_adapter import GuardedEvoOntology  # noqa: E402
from gateway.evolution_rules import (  # noqa: E402
    propose_from_trajectories,
    validate_candidate_against_ontology,
)
from gateway.ontology_guard import CallerContext  # noqa: E402
from gateway.policy_store import GovernancePolicyStore  # noqa: E402
from gateway.reasoning_engine import (  # noqa: E402
    check_consistency,
    evaluate_if_then_rules,
    find_paths,
    infer_axioms,
    reason_over_ontology,
)


def _base_records():
    return {
        "terms": [
            {"id": "t_customer", "name": "客户", "type": "entity", "scope": "crm"},
            {"id": "t_order", "name": "订单", "type": "entity", "scope": "sales"},
            {"id": "t_salary", "name": "薪资", "type": "metric", "scope": "hr"},
        ],
        "mappings": [
            {"id": "m_cust", "term_id": "t_customer", "table": "crm.customer", "column": "customer_id"},
            {"id": "m_ord", "term_id": "t_order", "table": "sales.orders", "column": "order_id"},
            {"id": "m_sal", "term_id": "t_salary", "table": "hr.payroll", "column": "salary"},
        ],
        "relations": [
            {
                "id": "r_cust_ord",
                "source": "t_customer",
                "relation_type": "places",
                "target": "t_order",
                "connection_condition": "crm.customer.customer_id = sales.orders.customer_id",
            },
            {
                "id": "r_ord_sal",
                "source": "t_order",
                "relation_type": "linked_hr",
                "target": "t_salary",
                "connection_condition": "sales.orders.owner_id = hr.payroll.emp_id",
            },
        ],
        "constraints": [
            {
                "id": "c_order_valid",
                "target": "t_order",
                "constraint_type": "business_filter",
                "trigger_keywords": ["订单"],
                "severity": "warn",
                "description": "默认排除已取消订单",
            },
            {
                "id": "c_pii_rule",
                "target": "t_customer",
                "constraint_type": "security",
                "severity": "error",
                "description": "外部导出客户 PII 需脱敏",
                "rule": {"if": ["pii_export", "external"], "then": ["require_masking"]},
            },
        ],
        "evidence": [],
    }


class TestOntologyEngines(unittest.TestCase):
    def test_consistency_clean_and_errors(self):
        clean = check_consistency(_base_records())
        self.assertTrue(clean["consistent"])
        self.assertEqual(clean["summary"]["errors"], 0)

        broken = _base_records()
        broken["mappings"].append(
            {"id": "m_dup", "term_id": "t_missing", "table": "crm.customer", "column": "customer_id"}
        )
        broken["relations"].extend(
            [
                {"id": "r_self", "source": "t_customer", "relation_type": "rel", "target": "t_customer"},
                {"id": "r_cyc1", "source": "t_customer", "relation_type": "subclass_of", "target": "t_order"},
                {"id": "r_cyc2", "source": "t_order", "relation_type": "subclass_of", "target": "t_customer"},
            ]
        )
        broken["constraints"].extend(
            [
                {"id": "c_allow", "target": "t_order", "constraint_type": "acl", "effect": "allow"},
                {"id": "c_deny", "target": "t_order", "constraint_type": "acl", "effect": "deny"},
            ]
        )
        rep = check_consistency(broken)
        codes = {i["code"] for i in rep["issues"]}
        self.assertFalse(rep["consistent"])
        self.assertIn("DANGLING_MAPPING_TERM", codes)
        self.assertIn("DUPLICATE_MAPPING", codes)
        self.assertIn("SELF_LOOP_RELATION", codes)
        self.assertIn("INHERITANCE_CYCLE", codes)
        self.assertIn("CONSTRAINT_CONFLICT", codes)

    def test_find_paths_and_if_then_rules(self):
        recs = _base_records()
        paths = find_paths(recs, "客户", "订单", max_hops=3)
        self.assertTrue(paths["join_path_found"])
        self.assertEqual(paths["paths"][0]["hops"], 1)
        self.assertIn(
            "crm.customer.customer_id = sales.orders.customer_id",
            paths["paths"][0]["join_conditions"],
        )
        self.assertTrue(paths["paths"][0]["impacted_constraints"])

        infs = evaluate_if_then_rules(recs, ["pii_export", "external"])
        self.assertEqual(len(infs), 1)
        self.assertEqual(infs[0]["conclusions"], ["require_masking"])

        reasoned = reason_over_ontology(
            recs,
            ontology_version="v1",
            query="客户订单",
            source="客户",
            target="订单",
            facts=["pii_export", "external"],
        )
        self.assertEqual(reasoned["provenance"]["ontology_version"], "v1")
        self.assertTrue(reasoned["provenance"]["permission_filtered"])
        self.assertIn("r_cust_ord", reasoned["provenance"]["used_relations"])

    def test_construction_engine_bundle(self):
        raw = {
            "schema": "public",
            "tables": [
                {
                    "name": "customer",
                    "comment": "客户主表",
                    "columns": [
                        {"name": "customer_id", "type": "bigint", "is_pk": True},
                        {"name": "phone", "type": "varchar", "sample_values": ["13800001111"]},
                        {"name": "status", "type": "varchar", "not_null": True, "enum_values": ["active", "inactive"]},
                        {"name": "total_amount", "type": "numeric"},
                    ],
                }
            ],
            "foreign_keys": [],
        }
        bundle = build_ontology_from_schema(raw, existing_records=_base_records(), source_name="pg_test")
        self.assertGreaterEqual(bundle["stats"]["terms"], 5)
        phone_map = next(m for m in bundle["mappings"] if m["column"] == "phone")
        self.assertNotIn("sample_values", phone_map)
        c_types = {c["constraint_type"] for c in bundle["constraints"]}
        self.assertIn("privacy", c_types)
        self.assertIn("data_quality", c_types)
        self.assertIn("domain_value", c_types)

    def test_evolution_mining_and_validation_gate(self):
        recs = _base_records()
        trajectories = [
            {
                "decision": "error",
                "question": "毛利率口径",
                "sql": "SELECT a.id FROM crm.customer a JOIN sales.orders b ON a.id = b.customer_id WHERE status = 'paid'",
            },
            {
                "decision": "clarification",
                "question": "毛利率口径",
                "sql": "SELECT a.id FROM crm.customer a JOIN sales.orders b ON a.id = b.customer_id WHERE status = 'paid'",
            },
        ]
        mined = propose_from_trajectories(trajectories, recs, min_occurrences=2)
        self.assertGreaterEqual(mined["recommended_count"], 1)
        fams = {c["family"] for c in mined["candidates"]}
        self.assertIn("terms", fams)
        self.assertIn("constraints", fams)

        bad_gate = validate_candidate_against_ontology(
            {
                "family": "relations",
                "operation": "upsert",
                "record": {"id": "r_bad", "source": "t_customer", "relation_type": "subclass_of", "target": "t_missing"},
            },
            recs,
        )
        self.assertFalse(bad_gate["gate"]["passed"])

    def test_adapter_rbac_reasoning_gate_and_rollback(self):
        with tempfile.TemporaryDirectory() as tmp:
            policy_file = Path(tmp) / "policy.json"
            policy_file.write_text(
                """{
  "users": [
    {
      "id": "u_admin", "delegationUid": "admin", "role": "admin", "email": "a@x.com",
      "policies": {
        "crm.customer": {"visible": true, "columns": {"customer_id": "allow"}},
        "sales.orders": {"visible": true, "columns": {"order_id": "allow"}},
        "hr.payroll": {"visible": true, "columns": {"salary": "allow"}}
      }
    },
    {
      "id": "u_analyst", "delegationUid": "alice", "role": "analyst", "email": "alice@x.com",
      "policies": {
        "crm.customer": {"visible": true, "columns": {"customer_id": "allow"}},
        "sales.orders": {"visible": true, "columns": {"order_id": "allow"}},
        "hr.payroll": {"visible": false, "columns": {"salary": "deny"}}
      }
    }
  ]
}""",
                encoding="utf-8",
            )
            store = GovernancePolicyStore(policy_file)
            alice_caller = CallerContext(
                user_id="u_analyst",
                role="analyst",
                account_type="personal",
                delegation_uid="alice",
            )
            alice_policy = store.resolve_policy(alice_caller)

            adapter = GuardedEvoOntology(tmp)
            v1 = adapter.commit_bundle(_base_records(), admin_uid="admin")
            self.assertEqual(v1["published_version"], "v1")

            # Alice must NOT discover path to hr.payroll salary term
            alice_paths = adapter.find_paths(
                "客户",
                "薪资",
                alice_policy,
                hide_denied_columns=True,
                disable_sensitive_samples=True,
            )
            self.assertFalse(alice_paths["join_path_found"])
            alice_reason = adapter.reason_over_ontology(
                "薪资",
                alice_policy,
                hide_denied_columns=True,
                disable_sensitive_samples=True,
            )
            self.assertNotIn("t_salary", alice_reason["provenance"]["used_terms"])

            # Non-admin direct commit must fail
            with self.assertRaises(PermissionError):
                adapter.build_from_schema(
                    {"schema": "public", "tables": []},
                    caller=alice_caller,
                    mode="commit",
                )

            # Validation gate must block publishing a proposal introducing a dangling relation
            bad_prop = adapter.stage_evolution_proposal(
                caller=alice_caller,
                family="relations",
                operation="upsert",
                record={"id": "r_bad_rel", "source": "t_customer", "relation_type": "x", "target": "t_ghost"},
                reason="bad test",
            )
            with self.assertRaises(ValueError):
                adapter.publish_proposal(bad_prop["id"], admin_uid="admin")

            # Valid proposal creates v2, then rollback to v1
            good_prop = adapter.stage_evolution_proposal(
                caller=alice_caller,
                family="terms",
                operation="upsert",
                record={"id": "t_region", "name": "大区", "type": "dimension", "scope": "sales"},
                reason="add region",
            )
            pub = adapter.publish_proposal(good_prop["id"], admin_uid="admin")
            self.assertEqual(pub["published_version"], "v2")
            sw = adapter.switch_active_version("v1", admin_uid="admin")
            self.assertEqual(sw["active_version"], "v1")
            self.assertEqual(adapter.active_version(), "v1")

            # Version diff parity
            diff = adapter.diff_versions("v1", "v2")
            self.assertEqual(diff["summary"]["added"], 1)
            self.assertEqual(diff["consistencyDelta"]["errorDelta"], 0)

            # commit_bundle validation gate must block dangling relations
            with self.assertRaises(ValueError):
                adapter.commit_bundle(
                    {
                        "terms": [],
                        "mappings": [],
                        "relations": [
                            {
                                "id": "r_bad_commit",
                                "source": "t_customer",
                                "target": "t_ghost_entity",
                                "relation_type": "broken",
                            }
                        ],
                        "constraints": [],
                        "evidence": [],
                    },
                    admin_uid="admin",
                )

    def test_golden_fixture_and_hybrid_similarity(self):
        import json
        from gateway.construction_engine import _similarity

        golden_path = ROOT.parent / "tests" / "fixtures" / "ontology_golden.json"
        golden = json.loads(golden_path.read_text(encoding="utf-8"))
        rep = check_consistency(golden["records"])
        self.assertEqual(rep["consistent"], golden["expectations"]["consistent"])
        self.assertEqual(rep["summary"]["errors"], golden["expectations"]["errors"])

        paths = find_paths(
            golden["records"],
            golden["expectations"]["path_source"],
            golden["expectations"]["path_target"],
            max_hops=3,
        )
        self.assertTrue(paths["join_path_found"])
        self.assertGreaterEqual(len(paths["paths"]), golden["expectations"]["min_paths"])
        self.assertEqual(
            paths["paths"][0]["edges"][0]["id"],
            golden["expectations"]["default_first_edge_id"],
        )
        self.assertTrue(paths["paths"][0]["edges"][0].get("is_default"))
        self.assertEqual(paths["paths"][0]["edges"][0].get("cardinality"), "1:N")
        self.assertIsNone(paths.get("ambiguity_warning"))

        import copy
        amb = copy.deepcopy(golden["records"])
        for rel in amb["relations"]:
            rel["is_default"] = False
        amb_paths = find_paths(
            amb,
            golden["expectations"]["path_source"],
            golden["expectations"]["path_target"],
            max_hops=3,
        )
        self.assertTrue(bool(amb_paths.get("ambiguity_warning")))

        self.assertGreaterEqual(_similarity("GMV", "销售额"), 0.5)
        self.assertGreaterEqual(_similarity("客户", "customer"), 0.5)

    def test_python_parity_impact_eval_importer_synonyms_and_metrics(self):
        from gateway.ontology_impact import analyze_ontology_impact
        from gateway.eval_suite import add_eval_case, run_eval_regression
        from gateway.ontology_importer import parse_external_ontology

        recs = _base_records()
        recs["terms"].append(
            {
                "id": "t_rev_per_order",
                "name": "单均收入",
                "type": "metric",
                "scope": "sales",
                "formula": "SUM(t_order) / COUNT(t_customer)",
                "time_column": "order_date",
            }
        )
        recs["relations"][0]["is_default"] = True

        with tempfile.TemporaryDirectory() as tmp:
            adapter = GuardedEvoOntology(tmp)
            adapter.commit_bundle(recs, admin_uid="admin")

            ev = add_eval_case(
                Path(tmp),
                {
                    "question": "查询客户订单",
                    "expectedTerms": ["客户", "订单"],
                    "expectedConstraints": ["c_order_valid"],
                    "expectDerivedFormula": "SUM(t_order)",
                },
            )
            impact = analyze_ontology_impact(recs, "terms", "t_order", eval_cases=[ev])
            self.assertTrue(any(d["id"] == "t_rev_per_order" for d in impact["affectedDerivedMetrics"]))
            self.assertTrue(any(c["id"] == ev["id"] for c in impact["affectedEvalCases"]))
            rel_impact = analyze_ontology_impact(recs, "relations", "r_cust_ord", eval_cases=[ev])
            self.assertTrue(any(p["id"] == "r_cust_ord" for p in rel_impact["affectedDefaultPaths"]))

            # Eval regression report and publish gate
            reg = run_eval_regression(Path(tmp), "v1", recs)
            self.assertEqual(reg["target"]["passedCases"], 1)
            self.assertEqual(reg["target"]["passRate"], 100.0)
            self.assertTrue(reg["target"]["cases"][0]["formulaOk"])

            admin_caller = CallerContext(
                user_id="u_admin", role="admin", account_type="personal", delegation_uid="admin"
            )
            policy_file = Path(tmp) / "policy.json"
            policy_file.write_text('{"users":[{"id":"u_admin","delegationUid":"admin","role":"admin","policies":{}}]}', encoding="utf-8")
            admin_policy = GovernancePolicyStore(policy_file).resolve_policy(admin_caller)

            # Custom synonym updates and affects browse/resolve dynamically
            syn_res = adapter.update_synonyms([["订单单据", "my_order_syn"]])
            self.assertEqual(len(syn_res["custom"]), 1)
            got_syn = adapter.get_synonyms()
            self.assertEqual(len(got_syn["custom"]), 1)
            self.assertGreaterEqual(len(got_syn["builtin"]), 5)

            browse = adapter.browse_semantics("customer", admin_policy)
            self.assertTrue(any(item["id"] == "t_customer" for item in browse["items"]))

            metrics = adapter.list_metrics(admin_policy)
            self.assertGreaterEqual(len(metrics["metrics"]), 1)

            # Importer parity
            csv_res = parse_external_ontology(
                "table,column,term_name,aliases,definition,aggregation,sensitive\n"
                "sales.orders,amount,GMV,销售额,成交总额,SUM(amount),false\n"
                "crm.customer,mobile,手机号,phone,联系电话,,true",
                "auto",
            )
            self.assertEqual(csv_res["detected_format"], "csv_dict")
            self.assertEqual(len(csv_res["terms"]), 2)
            self.assertTrue(any(c.get("constraint_type") == "privacy" for c in csv_res["constraints"]))

            # enforce_eval_gate blocks a consistent rename that regresses Golden Eval
            bad_prop = adapter.stage_evolution_proposal(
                caller=admin_caller,
                family="terms",
                operation="upsert",
                record={"id": "t_order", "name": "无关实体XYZ", "type": "entity", "scope": "sales"},
                reason="test eval gate",
            )
            with self.assertRaises(ValueError):
                adapter.publish_proposal(bad_prop["id"], admin_uid="admin", enforce_eval_gate=True)

    def test_object_level_fk_lifting_semantics_and_rbac(self):
        schema_bundle = {
            "schema": "public",
            "document_text": "订单（又称 交易单）\n订单状态：待支付 -> 已支付 -> 已发货 -> 已完成\n唯一标识：order_no",
            "tables": [
                {
                    "name": "customer",
                    "comment": "客户",
                    "columns": [
                        {"name": "customer_id", "type": "bigint", "is_pk": True, "sample_values": ["C1", "C2", "C3"]},
                        {"name": "customer_code", "type": "varchar", "is_unique": True},
                    ],
                },
                {
                    "name": "orders_2024",
                    "comment": "订单",
                    "columns": [
                        {"name": "order_id", "type": "bigint", "is_pk": True},
                        {"name": "order_no", "type": "varchar"},
                        {"name": "customer_id", "type": "bigint", "sample_values": ["C1", "C2"]},
                        {"name": "order_status", "type": "varchar", "enum_values": ["待支付", "已支付"]},
                        {"name": "amount", "type": "numeric"},
                        {"name": "created_at", "type": "timestamp"},
                    ],
                },
                {
                    "name": "orders_2025",
                    "comment": "订单",
                    "columns": [
                        {"name": "order_id", "type": "bigint", "is_pk": True},
                        {"name": "order_no", "type": "varchar"},
                        {"name": "customer_id", "type": "bigint", "sample_values": ["C2", "C3"]},
                    ],
                },
                {
                    "name": "order_item",
                    "comment": "订单明细",
                    "columns": [
                        {"name": "item_id", "type": "bigint", "is_pk": True},
                        {"name": "order_id", "type": "bigint"},
                        {"name": "sku_code", "type": "varchar"},
                    ],
                },
                {
                    "name": "tag",
                    "comment": "标签",
                    "columns": [
                        {"name": "tag_id", "type": "bigint", "is_pk": True},
                        {"name": "tag_name", "type": "varchar"},
                    ],
                },
                {
                    "name": "rel_order_tag",
                    "comment": "订单标签关联",
                    "columns": [
                        {"name": "order_id", "type": "bigint", "is_pk": True},
                        {"name": "tag_id", "type": "bigint", "is_pk": True},
                    ],
                },
                {
                    "name": "dim_region",
                    "comment": "地区维度",
                    "columns": [
                        {"name": "region_code", "type": "varchar", "is_pk": True},
                        {"name": "region_name", "type": "varchar"},
                    ],
                },
                {
                    "name": "dws_order_daily",
                    "comment": "订单日汇总",
                    "columns": [
                        {"name": "dt", "type": "date"},
                        {"name": "gmv_amount", "type": "numeric"},
                        {"name": "order_cnt", "type": "bigint"},
                    ],
                },
                {
                    "schema": "crm",
                    "system_source": "crm_sys",
                    "name": "account",
                    "comment": "CRM账户",
                    "columns": [
                        {"name": "acct_id", "type": "bigint", "is_pk": True, "sample_values": ["A1", "A2"]},
                        {"name": "owner_name", "type": "varchar"},
                        {"name": "lead_stage", "type": "varchar"},
                    ],
                },
                {
                    "schema": "fin",
                    "system_source": "fin_sys",
                    "name": "account",
                    "comment": "财务科目",
                    "columns": [
                        {"name": "gl_code", "type": "varchar", "is_pk": True, "sample_values": ["6001", "6002"]},
                        {"name": "debit_flag", "type": "varchar"},
                        {"name": "ledger_level", "type": "int"},
                    ],
                },
            ],
            "foreign_keys": [
                {"source_table": "order_item", "source_column": "order_id", "target_table": "orders_2024", "target_column": "order_id"},
                {"source_table": "rel_order_tag", "source_column": "order_id", "target_table": "orders_2024", "target_column": "order_id"},
                {"source_table": "rel_order_tag", "source_column": "tag_id", "target_table": "tag", "target_column": "tag_id"},
            ],
        }
        built = build_ontology_from_schema(schema_bundle, source_name="dw_test")

        # P0: FK lifted to ObjectType (obj_*) rather than column term_*
        bt_rels = [r for r in built["relations"] if r["relation_type"] == "belongs_to"]
        self.assertTrue(bt_rels)
        for r in bt_rels:
            self.assertTrue(r["source"].startswith("obj_"), f"Expected obj_ source, got {r['source']}")
            self.assertTrue(r["target"].startswith("obj_"), f"Expected obj_ target, got {r['target']}")
            self.assertEqual(r.get("domain"), "entity")
            self.assertEqual(r.get("range"), "entity")
            self.assertTrue(r.get("join_keys"))

        # P1: Logical FK inferred from naming + sample value containment (orders -> customer)
        inferred_cust_rel = next(
            (r for r in bt_rels if "customer" in r["target"] and r.get("source_kind") == "inferred_fk_sample"),
            None,
        )
        self.assertIsNotNone(inferred_cust_rel)

        # P1: Multi-table clustering (orders_2024 + orders_2025 -> single obj_public_order)
        order_obj = next(t for t in built["terms"] if t["id"] == "obj_public_order")
        self.assertEqual(len(order_obj["source_tables"]), 2)
        self.assertIn("交易单", order_obj["aliases"])
        self.assertIn("order_no", order_obj["identity"]["business_keys"])
        self.assertIn("已完成", order_obj["business_lifecycle"]["states"])

        # P1: Table role classification & sub-entity containment & N:M bridge lifting
        roles_by_tbl = {t.get("canonical_table"): t.get("object_kind") for t in built["terms"] if t.get("type") == "entity"}
        self.assertEqual(roles_by_tbl.get("public.rel_order_tag"), "bridge")
        self.assertEqual(roles_by_tbl.get("public.dim_region"), "dimension")
        self.assertEqual(roles_by_tbl.get("public.dws_order_daily"), "summary")

        contains_rel = next((r for r in built["relations"] if r["relation_type"] == "contains"), None)
        self.assertIsNotNone(contains_rel)
        self.assertEqual(contains_rel["source"], "obj_public_order")
        self.assertEqual(contains_rel["target"], "obj_public_order_item")

        nm_rel = next((r for r in built["relations"] if r["relation_type"] == "associated_with" and r.get("cardinality") == "N:M"), None)
        self.assertIsNotNone(nm_rel)
        self.assertEqual(nm_rel["via_table"], "public.rel_order_tag")

        # P2: Cross-system homonym conflict detection (crm.account vs fin.account)
        homonyms = [d for d in built["disambiguation_candidates"] if d["classification"] == "homonym_conflict"]
        self.assertTrue(homonyms)

        # P0: RBAC visibility keeps allowed obj_* + lifted relation, hides denied obj_* + edge
        with tempfile.TemporaryDirectory() as tmp:
            policy_file = Path(tmp) / "policy.json"
            policy_file.write_text(
                """{
  "users": [
    {
      "id": "u_both", "delegationUid": "both", "role": "analyst", "email": "b@x.com",
      "policies": {
        "public.orders_2024": {"visible": true, "columns": {"order_id": "allow", "customer_id": "allow", "order_no": "allow", "order_status": "allow", "amount": "allow", "created_at": "allow"}},
        "public.customer": {"visible": true, "columns": {"customer_id": "allow", "customer_code": "allow"}}
      }
    },
    {
      "id": "u_ord_only", "delegationUid": "ord", "role": "analyst", "email": "o@x.com",
      "policies": {
        "public.orders_2024": {"visible": true, "columns": {"order_id": "allow", "customer_id": "allow", "order_no": "allow", "order_status": "allow", "amount": "allow", "created_at": "allow"}},
        "public.customer": {"visible": false, "columns": {"customer_id": "deny"}}
      }
    }
  ]
}""",
                encoding="utf-8",
            )
            store = GovernancePolicyStore(policy_file)
            adapter = GuardedEvoOntology(tmp)
            adapter.commit_bundle(built, admin_uid="admin")

            p_both = store.resolve_policy(CallerContext("u_both", "analyst", "personal", "both"))
            f_both, _ = adapter._filter_records(built, p_both)
            both_tids = {t["id"] for t in f_both["terms"]}
            self.assertIn("obj_public_order", both_tids)
            self.assertIn("obj_public_customer", both_tids)
            self.assertTrue(
                any(r["source"] == "obj_public_order" and r["target"] == "obj_public_customer" and r["relation_type"] == "belongs_to" for r in f_both["relations"])
            )

            p_ord = store.resolve_policy(CallerContext("u_ord_only", "analyst", "personal", "ord"))
            f_ord, _ = adapter._filter_records(built, p_ord)
            ord_tids = {t["id"] for t in f_ord["terms"]}
            self.assertIn("obj_public_order", ord_tids)
            self.assertNotIn("obj_public_customer", ord_tids)
            self.assertFalse(
                any(r["target"] == "obj_public_customer" for r in f_ord["relations"])
            )

    def test_obda_three_steps(self):
        built = build_ontology_from_schema(
            {
                "schema": "public",
                "tables": [
                    {
                        "name": "customer",
                        "comment": "客户",
                        "columns": [
                            {"name": "customer_id", "type": "bigint", "is_pk": True, "sample_values": ["C1", "C2"]},
                            {"name": "phone", "type": "varchar", "sample_values": ["13800138000", "13900139000"]},
                            {"name": "segment", "type": "varchar", "sample_values": ["VIP", "VIP", "SMB"]},
                        ],
                    },
                    {
                        "name": "orders",
                        "comment": "订单",
                        "columns": [
                            {"name": "order_id", "type": "bigint", "is_pk": True},
                            {"name": "customer_id", "type": "bigint", "sample_values": ["C1", "C2"]},
                            {"name": "amount", "type": "numeric"},
                            {"name": "status", "type": "varchar", "sample_values": ["paid", "pending"]},
                            {"name": "is_deleted", "type": "int"},
                        ],
                    },
                    {
                        "name": "tag",
                        "comment": "标签",
                        "columns": [
                            {"name": "tag_id", "type": "bigint", "is_pk": True},
                            {"name": "tag_name", "type": "varchar"},
                        ],
                    },
                    {
                        "name": "rel_order_tag",
                        "comment": "订单标签关联",
                        "columns": [
                            {"name": "order_id", "type": "bigint", "is_pk": True},
                            {"name": "tag_id", "type": "bigint", "is_pk": True},
                        ],
                    },
                ],
                "foreign_keys": [
                    {"source_table": "orders", "source_column": "customer_id", "target_table": "customer", "target_column": "customer_id"},
                    {"source_table": "rel_order_tag", "source_column": "order_id", "target_table": "orders", "target_column": "order_id"},
                    {"source_table": "rel_order_tag", "source_column": "tag_id", "target_table": "tag", "target_column": "tag_id"},
                ],
            },
            source_name="obda_py",
        )

        # Step 2: no raw sample_values by default; profile_summary replaces them
        for m in built["mappings"]:
            self.assertNotIn("sample_values", m)
        phone_map = next(m for m in built["mappings"] if m["column"] == "phone")
        self.assertTrue(phone_map["profile_summary"]["has_pii_pattern"])
        self.assertNotIn("value_fingerprints", phone_map["profile_summary"])
        self.assertNotIn("13800138000", str(phone_map))

        seg_map = next(m for m in built["mappings"] if m["column"] == "segment")
        self.assertEqual(seg_map["profile_summary"]["sample_count"], 3)
        self.assertEqual(seg_map["profile_summary"]["distinct_count"], 2)
        self.assertTrue(seg_map["profile_summary"]["value_fingerprints"])
        self.assertNotIn("VIP", str(seg_map["profile_summary"]))

        # Step 1: compile object projection with N:M bridge, parameterized IN, and raw mandatory sql_filter
        nm_rel = next(r for r in built["relations"] if r["relation_type"] == "associated_with" and r.get("cardinality") == "N:M")
        order_obj = next(t for t in built["terms"] if t.get("type") == "entity" and t.get("canonical_table") == "public.orders")
        customer_obj = next(t for t in built["terms"] if t.get("type") == "entity" and t.get("canonical_table") == "public.customer")
        filtered_records = {
            "terms": built["terms"],
            "mappings": [m for m in built["mappings"] if m["column"] != "is_deleted"],
            "relations": built["relations"],
            "constraints": [],
        }
        raw_constraints = [{"id": "c_active_only", "table": "public.orders", "sql_filter": "is_deleted = 0"}]
        compiled = compile_object_projection(
            filtered_records,
            {
                "objectId": order_obj["id"],
                "properties": ["order_id", "amount", "status"],
                "filters": [
                    {"property": "status", "operator": "IN", "value": ["paid", "pending"]},
                    {"property": "amount", "operator": ">=", "value": 100},
                ],
                "traverse": [
                    {"targetObjectId": customer_obj["id"], "properties": ["customer_id", "segment"], "joinType": "INNER"},
                    {"relationId": nm_rel["id"], "properties": ["tag_name"], "joinType": "LEFT"},
                ],
                "orderBy": [{"property": "amount", "direction": "DESC"}],
                "limit": 999,
            },
            raw_constraints=raw_constraints,
        )
        self.assertEqual(compiled["limit"], 100)
        self.assertEqual(compiled["estimated_joins"], 3)
        self.assertIn('"public"."rel_order_tag"', compiled["sql"])
        self.assertIn('("t0"."is_deleted" = %s)', compiled["sql"])
        self.assertNotIn("paid", compiled["sql"])
        self.assertEqual(compiled["params"], ["paid", "pending", 100, 0])

        with self.assertRaises(ValueError):
            compile_object_projection(
                filtered_records,
                {
                    "objectId": order_obj["id"],
                    "properties": ["order_id"],
                    "traverse": [
                        {"targetObjectId": customer_obj["id"], "properties": ["customer_id"]},
                        {"relationId": nm_rel["id"], "properties": ["tag_name"]},
                    ],
                    "budget": {"max_joins": 2},
                },
                raw_constraints=raw_constraints,
            )

        # Step 3: Policy-version-bound cache + budget clamping
        clamped = clamp_query_budget({"max_rows": 999, "max_joins": 99, "max_execution_ms": 99999, "ttl_ms": 50})
        self.assertEqual(clamped["max_rows"], 200)
        self.assertEqual(clamped["max_joins"], 6)
        self.assertEqual(clamped["max_execution_ms"], 8000)
        self.assertEqual(clamped["ttl_ms"], 1000)

        cache = PolicyBoundAboxCache(max_entries=16, default_ttl_ms=2000)
        k1, _ = cache.build_key("u1", "analyst", "p1", "v1", {"objectId": "obj_public_order", "limit": 10})
        k2, _ = cache.build_key("u1", "analyst", "p2", "v1", {"objectId": "obj_public_order", "limit": 10})
        k3, _ = cache.build_key("u1", "analyst", "p1", "v2", {"objectId": "obj_public_order", "limit": 10})
        k4, _ = cache.build_key("u2", "analyst", "p1", "v1", {"objectId": "obj_public_order", "limit": 10})
        self.assertEqual(len({k1, k2, k3, k4}), 4)
        cache.set(k1, "ok", policy_version="p1", ontology_version="v1", ttl_ms=2000, now_ms=1000)
        self.assertEqual(cache.get(k1, now_ms=1500), "ok")
        self.assertIsNone(cache.get(k2, now_ms=1500))
        self.assertIsNone(cache.get(k3, now_ms=1500))
        self.assertIsNone(cache.get(k4, now_ms=1500))
        self.assertIsNone(cache.get(k1, now_ms=3500))

    def test_audit_p0_p1_p2_fixes(self):
        # 1) Multi-hop OBDA + cross-object filter + aggregates + dialects + tightened constraints
        built = build_ontology_from_schema(
            {
                "schema": "public",
                "tables": [
                    {
                        "name": "orders",
                        "comment": "订单",
                        "columns": [
                            {"name": "order_id", "type": "bigint", "is_pk": True},
                            {"name": "status", "type": "varchar"},
                            {"name": "is_deleted", "type": "int"},
                        ],
                    },
                    {
                        "name": "order_item",
                        "comment": "订单明细",
                        "columns": [
                            {"name": "item_id", "type": "bigint", "is_pk": True},
                            {"name": "order_id", "type": "bigint"},
                            {"name": "product_id", "type": "bigint"},
                            {"name": "line_amount", "type": "numeric"},
                        ],
                    },
                    {
                        "name": "product",
                        "comment": "商品",
                        "columns": [
                            {"name": "product_id", "type": "bigint", "is_pk": True},
                            {"name": "category", "type": "varchar"},
                        ],
                    },
                ],
                "foreign_keys": [
                    {"source_table": "order_item", "source_column": "order_id", "target_table": "orders", "target_column": "order_id"},
                    {"source_table": "order_item", "source_column": "product_id", "target_table": "product", "target_column": "product_id"},
                ],
            },
            source_name="multihop_py",
        )
        ord_obj = next(t for t in built["terms"] if t.get("type") == "entity" and t.get("canonical_table") == "public.orders")
        item_obj = next(t for t in built["terms"] if t.get("type") == "entity" and t.get("canonical_table") == "public.order_item")
        prod_obj = next(t for t in built["terms"] if t.get("type") == "entity" and t.get("canonical_table") == "public.product")

        raw_constraints = [
            {"id": "c_orders_active", "table": "public.orders", "sql_filter": "is_deleted = 0"},
            {"id": "c_unscoped", "sql_filter": "tenant_id = 999"},
        ]
        filtered = {
            "terms": built["terms"],
            "mappings": [m for m in built["mappings"] if m["column"] != "is_deleted"],
            "relations": built["relations"],
            "constraints": [],
        }
        compiled = compile_object_projection(
            filtered,
            {
                "objectId": ord_obj["id"],
                "properties": [],
                "traverse": [
                    {"targetObjectId": item_obj["id"], "properties": [], "joinType": "INNER"},
                    {"fromObjectId": item_obj["id"], "targetObjectId": prod_obj["id"], "properties": ["category"], "joinType": "INNER"},
                ],
                "filters": [
                    {"objectId": prod_obj["id"], "property": "category", "operator": "IN", "value": ["books", "toys"]},
                ],
                "aggregates": [
                    {"function": "SUM", "objectId": item_obj["id"], "property": "line_amount", "alias": "total_sales"},
                    {"function": "COUNT", "alias": "row_cnt"},
                ],
                "groupBy": [{"objectId": prod_obj["id"], "property": "category"}],
                "dialect": "postgres",
                "limit": 20,
            },
            raw_constraints=raw_constraints,
        )
        self.assertEqual(compiled["estimated_joins"], 2)
        self.assertIn("SUM(", compiled["sql"])
        self.assertIn("GROUP BY", compiled["sql"])
        self.assertIn('"t0"."is_deleted" = $2', compiled["sql"])
        self.assertEqual(compiled["params"], [["books", "toys"], 0])
        self.assertEqual(compiled["guard_params"], [["books", "toys"]])
        self.assertNotIn("tenant_id = 999", compiled["sql"])
        self.assertNotIn("is_deleted", compiled["guard_sql"])
        self.assertEqual(compiled["applied_constraints"][0]["table"], "public.orders")
        self.assertEqual(compiled["applied_constraints"][0]["filter_ast"]["kind"], "compare")

        for bad_filter in (
            "1=1; DROP TABLE orders",
            "EXISTS (SELECT 1 FROM pg_shadow)",
            "pg_read_binary_file('/etc/passwd') = 'x'",
            "status = 'paid' OR (SELECT 1) = 1",
        ):
            with self.assertRaises(ValueError):
                compile_object_projection(
                    filtered,
                    {"objectId": ord_obj["id"], "properties": ["order_id"]},
                    raw_constraints=[{"id": "c_evil", "table": "public.orders", "sql_filter": bad_filter}],
                )

        ast_compiled = compile_object_projection(
            filtered,
            {"objectId": ord_obj["id"], "properties": ["order_id"], "dialect": "postgres"},
            raw_constraints=[
                {
                    "id": "c_ast",
                    "table": "public.orders",
                    "filter_ast": {
                        "kind": "and",
                        "items": [
                            {"kind": "compare", "column": "is_deleted", "operator": "=", "value": 0},
                            {"kind": "in", "column": "status", "values": ["paid", "shipped"]},
                        ],
                    },
                }
            ],
        )
        self.assertIn('"t0"."is_deleted" = $1', ast_compiled["sql"])
        self.assertIn('"t0"."status" IN ($2, $3)', ast_compiled["sql"])
        self.assertEqual(ast_compiled["params"], [0, "paid", "shipped"])

        # Equivalent-class join key validation & remapping
        eq_records = {
            "terms": [
                {"id": "obj_a", "name": "A", "type": "entity", "canonical_table": "public.tbl_a"},
                {"id": "obj_b_diff", "name": "B_Diff", "type": "entity", "canonical_table": "public.tbl_b"},
                {"id": "obj_b_match", "name": "B_Match", "type": "entity", "canonical_table": "public.tbl_b_ok"},
                {"id": "obj_b_type_bad", "name": "B_TypeBad", "type": "entity", "canonical_table": "public.tbl_b_bad"},
                {"id": "obj_target", "name": "Target", "type": "entity", "canonical_table": "public.tbl_target"},
            ],
            "mappings": [
                {"id": "m1", "term_id": "p_a_fk", "table": "public.tbl_a", "column": "target_id", "data_type": "bigint"},
                {"id": "m2", "term_id": "p_b_other", "table": "public.tbl_b", "column": "other_key", "data_type": "bigint"},
                {"id": "m3", "term_id": "p_bok_fk", "table": "public.tbl_b_ok", "column": "target_id", "data_type": "integer"},
                {"id": "m4", "term_id": "p_bbad_fk", "table": "public.tbl_b_bad", "column": "target_id", "data_type": "varchar"},
                {"id": "m5", "term_id": "p_t_pk", "table": "public.tbl_target", "column": "target_id", "data_type": "bigint"},
            ],
            "relations": [
                {"id": "eq_diff", "source": "obj_a", "relation_type": "equivalent_class", "target": "obj_b_diff"},
                {"id": "eq_match", "source": "obj_a", "relation_type": "equivalent_class", "target": "obj_b_match"},
                {"id": "eq_type_bad", "source": "obj_a", "relation_type": "equivalent_class", "target": "obj_b_type_bad"},
                {
                    "id": "rel_a_t",
                    "source": "obj_a",
                    "relation_type": "links_to",
                    "target": "obj_target",
                    "join_keys": [{"source_table": "public.tbl_a", "source_column": "target_id", "target_table": "public.tbl_target", "target_column": "target_id"}],
                },
            ],
            "constraints": [],
        }
        eq_graph = compile_ontology_graph(eq_records)
        inf_diff = next(e for e in eq_graph["inferred_object_relations"] if e["axiom"] == "equivalent_class" and e["source"] == "obj_b_diff")
        self.assertEqual(inf_diff["join_keys"], [])
        inf_bad = next(e for e in eq_graph["inferred_object_relations"] if e["axiom"] == "equivalent_class" and e["source"] == "obj_b_type_bad")
        self.assertEqual(inf_bad["join_keys"], [])
        inf_match = next(e for e in eq_graph["inferred_object_relations"] if e["axiom"] == "equivalent_class" and e["source"] == "obj_b_match")
        self.assertEqual(inf_match["join_keys"][0]["source_table"], "public.tbl_b_ok")

        # 2) Adapter cache hit/miss + policy_version invalidation + disambiguation.json persistence
        with tempfile.TemporaryDirectory() as tmp:
            policy_file = Path(tmp) / "policy.json"
            policy_file.write_text(
                """{
  "users": [
    {
      "id": "u_admin", "delegationUid": "admin", "role": "admin", "email": "a@x.com",
      "policies": {
        "public.orders": {"visible": true, "columns": {"order_id": "allow", "status": "allow", "is_deleted": "allow"}}
      }
    }
  ]
}""",
                encoding="utf-8",
            )
            store = GovernancePolicyStore(policy_file)
            adapter = GuardedEvoOntology(tmp)
            disambig_list = [{"left_id": "obj_crm_account", "right_id": "obj_fin_account", "classification": "homonym_conflict"}]
            built_with_disambig = {**built, "disambiguation_candidates": disambig_list}
            committed = adapter.commit_bundle(built_with_disambig, admin_uid="admin")
            self.assertEqual(committed["disambiguation_candidates_saved"], 1)
            loaded_disambig = adapter.load_disambiguation_candidates(committed["published_version"])
            self.assertEqual(len(loaded_disambig), 1)
            self.assertEqual(loaded_disambig[0]["classification"], "homonym_conflict")

            pol = store.resolve_policy(CallerContext("u_admin", "admin", "personal", "admin"))
            res1 = adapter.project_objects({"objectId": ord_obj["id"], "properties": ["order_id"], "limit": 10}, pol, policy_version="pv1")
            self.assertFalse(res1["cache"]["hit"])
            res2 = adapter.project_objects({"objectId": ord_obj["id"], "properties": ["order_id"], "limit": 10}, pol, policy_version="pv1")
            self.assertTrue(res2["cache"]["hit"])
            res3 = adapter.project_objects({"objectId": ord_obj["id"], "properties": ["order_id"], "limit": 10}, pol, policy_version="pv2")
            self.assertFalse(res3["cache"]["hit"])

        # 3) OWL/RDFS axiom reasoning parity
        axiom_records = {
            "terms": [
                {"id": "c_dog", "name": "犬类", "type": "entity"},
                {"id": "c_mammal", "name": "哺乳动物", "type": "entity"},
                {"id": "c_animal", "name": "动物", "type": "entity"},
                {"id": "c_plant", "name": "植物", "type": "entity"},
                {"id": "c_canine", "name": "犬科别名", "type": "entity"},
                {"id": "c_order", "name": "订单", "type": "entity"},
                {"id": "c_warehouse", "name": "仓库", "type": "entity"},
                {"id": "c_city", "name": "城市", "type": "entity"},
            ],
            "mappings": [],
            "relations": [
                {"id": "r1", "source": "c_dog", "relation_type": "subclass_of", "target": "c_mammal"},
                {"id": "r2", "source": "c_mammal", "relation_type": "subclass_of", "target": "c_animal"},
                {"id": "r3", "source": "c_animal", "relation_type": "disjoint_with", "target": "c_plant"},
                {"id": "r4", "source": "c_dog", "relation_type": "equivalent_class", "target": "c_canine"},
                {"id": "r5", "source": "c_order", "relation_type": "stored_in", "target": "c_warehouse", "inverse_of": "stores"},
                {"id": "r6", "source": "c_warehouse", "relation_type": "located_in", "target": "c_city"},
            ],
            "constraints": [
                {"id": "pc_order_city", "property_chain": {"first": "stored_in", "second": "located_in", "implies": "ships_from"}},
            ],
        }
        ok = check_consistency(axiom_records)
        self.assertTrue(ok["consistent"])
        self.assertTrue(any(i["code"] == "INVERSE_RELATION_HINT" for i in ok["issues"]))

        axioms = infer_axioms(axiom_records)
        self.assertTrue(any(a["axiom"] == "transitive" and a["source"] == "c_dog" and a["target"] == "c_animal" for a in axioms))
        self.assertTrue(any(a["axiom"] == "symmetric" and a["source"] == "c_plant" and a["target"] == "c_animal" for a in axioms))
        self.assertTrue(any(a["axiom"] == "inverse_of" and a["source"] == "c_warehouse" and a["relation_type"] == "stores" for a in axioms))
        self.assertTrue(any(a["axiom"] == "equivalent_class" and a["source"] == "c_canine" and a["target"] == "c_mammal" for a in axioms))
        self.assertTrue(any(a["axiom"] == "property_chain" and a["source"] == "c_order" and a["relation_type"] == "ships_from" and a["target"] == "c_city" for a in axioms))

        r_res = reason_over_ontology(axiom_records, ontology_version="v1", query="订单")
        self.assertGreaterEqual(len(r_res["axiom_inferences"]), 5)

        conflict_records = {
            **axiom_records,
            "relations": [*axiom_records["relations"], {"id": "r_bad", "source": "c_dog", "relation_type": "subclass_of", "target": "c_plant"}],
        }
        bad = check_consistency(conflict_records)
        self.assertFalse(bad["consistent"])
        self.assertTrue(any(i["code"] == "DISJOINT_CONFLICT" for i in bad["issues"]))

    def test_unified_ontology_kernel_contract(self):
        contract_path = ROOT.parent / "tests" / "fixtures" / "ontology_kernel_contract.json"
        contract = json.loads(contract_path.read_text(encoding="utf-8"))
        records = contract["records"]
        exp = contract["expectations"]

        graph = compile_ontology_graph(records)
        self.assertEqual(graph["stats"]["object_types"], exp["object_types"])
        self.assertEqual(graph["stats"]["multi_shard_objects"], exp["multi_shard_objects"])
        self.assertGreaterEqual(graph["stats"]["inherited_properties_count"], exp["inherited_properties_min"])
        self.assertEqual(graph["normalized_type_by_id"]["obj_base_doc"], "entity")

        order_obj = graph["object_types"]["obj_order"]
        self.assertTrue(
            any(p["column"] == "created_at" and p.get("inherited_from") == "obj_base_doc" for p in order_obj["properties"])
        )

        inv_spec = exp["expect_inferred_inverse_join_keys"]
        inv_edge = next(
            (
                e
                for e in graph["inferred_object_relations"]
                if e["source"] == inv_spec["source"]
                and e["relation_type"] == inv_spec["relation_type"]
                and e["target"] == inv_spec["target"]
            ),
            None,
        )
        self.assertIsNotNone(inv_edge)
        self.assertEqual(inv_edge["cardinality"], inv_spec["cardinality"])
        self.assertEqual(inv_edge["join_keys"][0]["source_table"], "public.customer")

        pc_spec = exp["expect_executable_property_chain"]
        pc_edge = next(
            (
                e
                for e in graph["inferred_object_relations"]
                if e["source"] == pc_spec["source"]
                and e["relation_type"] == pc_spec["relation_type"]
                and e["target"] == pc_spec["target"]
            ),
            None,
        )
        self.assertIsNotNone(pc_edge)
        self.assertEqual(len(pc_edge["chain_steps"]), 2)

        cons = check_consistency(records)
        self.assertEqual(cons["consistent"], exp["consistent"])

        diag_records = {
            **records,
            "mappings": [
                *records["mappings"],
                {"id": "m_bad_agg", "term_id": "p_ord_no", "table": "public.orders_2024", "column": "order_no", "data_type": "varchar", "aggregation_semantics": "SUM(order_no)"},
            ],
            "relations": [
                *records["relations"],
                {
                    "id": "r_bad_jk",
                    "source": "obj_order",
                    "relation_type": "belongs_to",
                    "target": "obj_customer",
                    "join_keys": [{"source_table": "public.orders_2024", "source_column": "ghost_fk", "target_table": "public.customer", "target_column": "customer_id"}],
                },
            ],
        }
        diag_cons = check_consistency(diag_records)
        self.assertTrue(any(i["code"] == "JOIN_KEY_UNMAPPED" for i in diag_cons["issues"]))
        self.assertTrue(any(i["code"] == "AGGREGATE_TYPE_MISMATCH" for i in diag_cons["issues"]))

        hp_path = find_paths(records, "obj_order", "p_ord_amt")
        self.assertFalse(hp_path["join_path_found"])
        inf_path = find_paths(records, "obj_order", "obj_city")
        self.assertTrue(inf_path["join_path_found"])
        self.assertTrue(any(e.get("is_inferred") and e.get("axiom") == "property_chain" for p in inf_path["paths"] for e in p["edges"]))

        reason_res = reason_over_ontology(records, ontology_version="vk1", query="订单", source="obj_order", target="obj_city")
        self.assertEqual(reason_res["kernel_stats"]["object_types"], exp["object_types"])

        inv_proj = compile_object_projection(
            records,
            {
                "objectId": "obj_customer",
                "properties": ["customer_id", "segment"],
                "traverse": [{"relationType": "places", "targetObjectId": "obj_order", "properties": ["order_id", "amount"]}],
                "limit": 20,
            },
        )
        self.assertTrue(inv_proj["joins"][0]["is_inferred"])
        self.assertEqual(inv_proj["joins"][0]["axiom"], "inverse_of")
        self.assertEqual(inv_proj["joins"][0]["cardinality"], "1:N")

        chain_proj = compile_object_projection(
            records,
            {
                "objectId": "obj_order",
                "properties": ["order_id", "amount"],
                "traverse": [{"relationType": "ships_from", "targetObjectId": "obj_city", "properties": ["city_name"]}],
                "applyLifecycleFilter": True,
                "dialect": "postgres",
                "limit": 20,
            },
        )
        self.assertEqual(chain_proj["estimated_joins"], 2)
        self.assertEqual(chain_proj["joins"][0]["axiom"], "property_chain")
        self.assertIn("UNION ALL", chain_proj["sql"])
        self.assertIn('"public"."orders_2024"', chain_proj["sql"])
        self.assertIn('"public"."orders_2025"', chain_proj["sql"])
        self.assertIn('"public"."warehouse"', chain_proj["sql"])
        self.assertIn('"public"."city"', chain_proj["sql"])
        self.assertEqual(chain_proj["params"], [["paid", "shipped"]])

        fan_out_proj = compile_object_projection(
            records,
            {
                "objectId": "obj_order",
                "traverse": [{"targetObjectId": "obj_order_item", "properties": []}],
                "aggregates": [{"function": "SUM", "objectId": "obj_order", "property": "amount", "alias": "gmv"}],
                "groupBy": [{"objectId": "obj_order", "property": "order_status"}],
                "limit": 20,
            },
        )
        self.assertGreaterEqual(len(fan_out_proj["fan_out_warnings"]), 1)
        self.assertEqual(fan_out_proj["fan_out_warnings"][0]["cardinality"], "1:N")
        self.assertIn("order_no", fan_out_proj["fan_out_warnings"][0]["distinct_hint"])

    def test_shared_mcp_contract_parity(self):
        import json
        from pathlib import Path

        contract_path = Path(__file__).resolve().parents[2] / "shared" / "mcpContract.json"
        contract = json.loads(contract_path.read_text(encoding="utf-8"))
        names = [t["name"] for t in contract["coreTools"]]
        self.assertIn("query_metric", names)
        self.assertIn("project_objects", names)
        self.assertIn("execute_sql", names)
        self.assertLess(names.index("query_metric"), names.index("project_objects"))
        self.assertLess(names.index("project_objects"), names.index("execute_sql"))

        proj = next(t for t in contract["coreTools"] if t["name"] == "project_objects")
        props = proj["inputSchema"]["properties"]
        self.assertIn("operator", props["filters"]["items"]["properties"])
        self.assertIn("relationId", props["traverse"]["items"]["properties"])
        self.assertIn("function", props["aggregates"]["items"]["properties"])
        self.assertIn("mode", props)
        self.assertIn("question", props)

        exec_tool = next(t for t in contract["coreTools"] if t["name"] == "execute_sql")
        self.assertIn("fallback_reason", exec_tool["inputSchema"]["properties"])

        # Verify Python gateway server.py references shared/mcpContract.json & exposes project_objects/query_metric
        server_src = (Path(__file__).resolve().parents[1] / "gateway" / "server.py").read_text(encoding="utf-8")
        self.assertIn("shared", server_src)
        self.assertIn("mcpContract.json", server_src)
        self.assertIn('elif name == "project_objects":', server_src)
        self.assertIn('elif name == "query_metric":', server_src)
        self.assertIn("fallback_reason", server_src)


if __name__ == "__main__":
    unittest.main()
