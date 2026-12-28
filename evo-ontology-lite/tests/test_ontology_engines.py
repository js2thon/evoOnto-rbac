import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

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


if __name__ == "__main__":
    unittest.main()

