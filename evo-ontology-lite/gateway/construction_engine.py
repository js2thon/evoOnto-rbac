# SPDX-License-Identifier: Apache-2.0
"""Rule-based + semantic-aware ontology Construction Engine for EvoOntology.

Converts raw schema metadata (PostgreSQL/Dataphin/JDBC tables, columns, PK/UNIQUE/FK,
constraints, sample statistics, optional historical SQL JOIN hints, and optional
business requirement documents) into a versionable EvoOntology bundle featuring:
- Object-level FK lifting (ObjectType -[belongs_to|contains]-> ObjectType with join_keys & cardinality)
- Table role classification (entity / event_fact / dimension / bridge / summary)
- Pure bridge table lifting (N:M business relations)
- Logical FK inference (naming + sample value containment + optional JOIN hints)
- Multi-table business object clustering (sharded/snapshot/extension/layer tables -> canonical ObjectType)
- Cross-system entity disambiguation (name + schema Jaccard + sample overlap + doc co-occurrence)
- Business object identity, lifecycle states, and aggregate boundary metadata
- Auto-generated privacy, integrity, and domain-value constraints
"""

from __future__ import annotations

import hashlib
import hashlib
import re
import time
from typing import Any

from .ontology_guard import is_sensitive_column_name

_METRIC_TYPES = ("int", "numeric", "decimal", "real", "double", "float", "money")
_METRIC_NAMES = (
    "amount", "amt", "price", "cost", "fee", "gmv", "revenue", "salary",
    "pay", "margin", "rate", "ratio", "count", "cnt", "qty", "quantity", "total", "balance",
)
_TIME_TYPES = ("date", "time", "timestamp")
_TIME_NAMES = ("_at", "_time", "_date", "_dt", "created", "updated", "paid", "event_time", "biz_date", "ds")
_STATUS_NAMES = ("status", "state", "stage", "phase", "step", "lifecycle")
_BUSINESS_KEY_HINTS = ("_no", "_code", "_num", "_number", "_sku", "_key", "email", "mobile", "phone", "uuid", "biz_id", "external_id")
_SURROGATE_KEY_NAMES = frozenset({"id", "row_id", "pk", "pk_id", "auto_id", "seq_id"})

_DW_PREFIX_RE = re.compile(r"^(?:ods|dwd|dws|dim|ads|stg|tmp|temp|mid|tbl|t|biz|crm|erp|wms|oms|pay)_+", re.I)
_SHARD_SUFFIX_RE = re.compile(
    r"(?:_(?:20\d{2}(?:\d{2})?(?:\d{2})?|df|di|hi|hh|snap|snapshot|ext|extra|extend|attr|v\d+|bak|backup|archive|arch|copy|new|old|tmp))+$",
    re.I,
)
_SUB_ENTITY_SUFFIX_RE = re.compile(r"_(?:item|items|detail|details|line|lines|entry|entries|sub|child|node|step|steps)$", re.I)
_BRIDGE_NAME_RE = re.compile(r"(?:^(?:rel|link|map|xref|assoc)_|_(?:rel|link|map|mapping|xref|assoc|binding|relations?)$)", re.I)
_SUMMARY_NAME_RE = re.compile(r"(?:^(?:dws|ads|rpt|agg|summary|stat|stats|mart)_|_(?:agg|summary|stat|stats|daily|weekly|monthly|yearly|report|rpt|wide|cube)$)", re.I)
_DIM_NAME_RE = re.compile(r"(?:^(?:dim|dict|enum|lu|lookup|ref)_|_(?:dim|dict|type|types|category|categories|lookup|enum|config|cfg|def|meta)$)", re.I)
_FACT_NAME_RE = re.compile(r"(?:^(?:dwd|fct|fact|evt|event|log)_|_(?:fact|log|logs|event|events|txn|txns|record|records|history|hist|trace|flow|ledger)$)", re.I)


def _slug(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", str(value or "").lower()).strip("_") or "item"


def _singular(word: str) -> str:
    w = word.lower().strip("_")
    if len(w) > 4 and w.endswith("ies"):
        return w[:-3] + "y"
    if len(w) > 3 and w.endswith(("ses", "xes", "zes", "ches", "shes")):
        return w[:-2]
    if len(w) > 3 and w.endswith("s") and not w.endswith("ss"):
        return w[:-1]
    return w


def _normalize_table_core(table_name: str) -> str:
    raw = str(table_name or "").strip().lower()
    if "." in raw:
        raw = raw.split(".")[-1]
    core = raw
    for _ in range(3):
        next_core = _DW_PREFIX_RE.sub("", core)
        if next_core == core:
            break
        core = next_core
    core = _SHARD_SUFFIX_RE.sub("", core).strip("_")
    return _slug(core or raw)


def _is_sub_entity_name(table_name: str, parent_core: str) -> bool:
    core = _normalize_table_core(table_name)
    if not parent_core or core == parent_core:
        return False
    m = _SUB_ENTITY_SUFFIX_RE.search(core)
    if not m:
        return False
    prefix = _singular(core[: m.start()].strip("_"))
    return prefix == _singular(parent_core)


def _is_metric_col(cname: str, ctype: str) -> bool:
    cl = cname.lower()
    return (
        cl != "id"
        and not cl.endswith("_id")
        and any(h in ctype.lower() for h in _METRIC_TYPES)
        and any(h in cl for h in _METRIC_NAMES)
    )


def _is_time_col(cname: str, ctype: str) -> bool:
    cl = cname.lower()
    tl = ctype.lower()
    return any(h in tl for h in _TIME_TYPES) or any(cl.endswith(h) or h in cl for h in _TIME_NAMES)


def _is_status_col(cname: str) -> bool:
    cl = cname.lower()
    return any(cl == h or cl.endswith("_" + h) or h in cl for h in _STATUS_NAMES)


def _is_business_key_col(cname: str, is_unique: bool) -> bool:
    cl = cname.lower()
    if cl in _SURROGATE_KEY_NAMES:
        return False
    if any(cl.endswith(h) or cl == h for h in _BUSINESS_KEY_HINTS):
        return True
    return is_unique and not cl.endswith("_id")


_SYNONYM_GROUPS = (
    ("gmv", "成交额", "成交总额", "销售额", "销售总额", "营收", "revenue", "gross_sales"),
    ("客户", "用户", "会员", "买家", "顾客", "customer", "client", "user", "member", "buyer"),
    ("订单", "交易", "单据", "order", "orders", "transaction", "txn"),
    ("商品", "产品", "货品", "sku", "product", "item", "goods"),
    ("手机号", "手机", "电话", "联系电话", "mobile", "phone", "tel", "cellphone"),
    ("身份证", "证件号", "id_card", "idcard", "national_id", "ssn"),
    ("邮箱", "电子邮件", "email", "mail"),
    ("薪资", "工资", "薪酬", "salary", "payroll", "wage"),
    ("毛利", "毛利润", "gross_profit"),
    ("毛利率", "gross_margin", "margin_rate"),
    ("复购率", "回购率", "repurchase_rate", "repeat_rate", "retention"),
    ("金额", "总额", "费用", "价格", "amount", "amt", "price", "cost", "fee", "total"),
    ("地区", "大区", "区域", "省份", "城市", "region", "area", "province", "city"),
)
_SYN_MAP: dict[str, set[str]] = {}
for _grp in _SYNONYM_GROUPS:
    _s = {w.lower() for w in _grp}
    for _w in _s:
        _SYN_MAP[_w] = _s

_CUSTOM_SYN_MAP: dict[str, set[str]] = {}


def set_runtime_custom_synonyms(custom_groups: list[list[str]] | tuple[tuple[str, ...], ...]) -> None:
    """Register custom bilingual synonym groups merged with built-in groups."""
    global _CUSTOM_SYN_MAP
    next_map: dict[str, set[str]] = {}
    for grp in custom_groups or []:
        words = {str(w or "").strip().lower() for w in grp if str(w or "").strip()}
        if len(words) < 2:
            continue
        for w in words:
            merged = next_map.setdefault(w, set())
            merged.update(words)
    _CUSTOM_SYN_MAP = next_map


def _effective_syn_terms(tok: str) -> set[str]:
    out: set[str] = set()
    if tok in _SYN_MAP:
        out.update(_SYN_MAP[tok])
    if tok in _CUSTOM_SYN_MAP:
        out.update(_CUSTOM_SYN_MAP[tok])
    return out


def _ngram_vec(text: str) -> dict[str, float]:
    clean = re.sub(r"[\s_\-./]+", "", str(text or "").lower())
    vec: dict[str, float] = {}
    if not clean:
        return vec
    if len(clean) == 1:
        return {clean: 1.0}
    for i in range(len(clean) - 1):
        bg = clean[i : i + 2]
        vec[bg] = vec.get(bg, 0.0) + 1.0
        if i < len(clean) - 2:
            tg = clean[i : i + 3]
            vec[tg] = vec.get(tg, 0.0) + 0.6
    return vec


def _similarity(a: str, b: str) -> float:
    al = str(a or "").strip().lower()
    bl = str(b or "").strip().lower()
    if not al or not bl:
        return 0.0
    if al == bl:
        return 1.0
    va, vb = _ngram_vec(al), _ngram_vec(bl)
    dot = sum(v * vb.get(k, 0.0) for k, v in va.items())
    na = sum(v * v for v in va.values()) ** 0.5
    nb = sum(v * v for v in vb.values()) ** 0.5
    vec_sim = dot / (na * nb) if na and nb else 0.0

    ta = set(re.findall(r"[a-z0-9_\u4e00-\u9fff]{2,}", al)) | set(re.findall(r"[a-z0-9\u4e00-\u9fff]{2,}", al.replace("_", " ")))
    tb = set(re.findall(r"[a-z0-9_\u4e00-\u9fff]{2,}", bl)) | set(re.findall(r"[a-z0-9\u4e00-\u9fff]{2,}", bl.replace("_", " ")))
    exp_a = set(ta)
    for tok in ta:
        syns = _effective_syn_terms(tok)
        if syns:
            exp_a.update(syns)
    syn_exact = any(bool(_effective_syn_terms(tok)) and tok in exp_a for tok in tb)
    overlap = len(exp_a & tb) / max(1.0, (len(tb) * max(1, len(ta))) ** 0.5) if tb else 0.0
    substr_bonus = 0.25 if (al in bl or bl in al) else 0.0
    syn_bonus = 0.6 if syn_exact else 0.0
    return min(1.0, max(vec_sim * 0.65 + overlap * 0.35, vec_sim * 0.5 + syn_bonus) + substr_bonus * 0.5)


def _sample_overlap_ratio(src_vals: list[Any], dst_vals: list[Any]) -> float:
    ss = {str(v).strip().lower() for v in src_vals if v is not None and str(v).strip() != ""}
    ds = {str(v).strip().lower() for v in dst_vals if v is not None and str(v).strip() != ""}
    if not ss or not ds:
        return 0.0
    return len(ss & ds) / len(ss)


def _jaccard(a: set[str], b: set[str]) -> float:
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def _clean_col_key(cname: str) -> str:
    return re.sub(r"^(?:f_|dim_|col_|c_)", "", str(cname or "").strip().lower())


def extract_document_concepts(document_text: str) -> dict[str, Any]:
    """Extract alias equivalences, lifecycle state flows, and business key hints from PRD/spec text."""
    text = str(document_text or "").strip()
    if not text:
        return {"aliases": {}, "lifecycle_flows": [], "identity_hints": [], "raw_pairs": []}

    aliases: dict[str, set[str]] = {}
    raw_pairs: list[tuple[str, str]] = []
    lifecycle_flows: list[dict[str, Any]] = []
    identity_hints: list[str] = []

    # Pattern 1: "客户（又称 用户 / 会员）" or "客户即买家" or "order = 订单"
    paren_re = re.compile(
        r"([\u4e00-\u9fffA-Za-z_]{2,20})\s*[（(]\s*(?:又称|别名|简称|即|亦称|alias[:：]?)\s*([^）)]{2,60})[）)]",
        re.I,
    )
    for m in paren_re.finditer(text):
        base = m.group(1).strip()
        alts = [x.strip() for x in re.split(r"[/、,，;；|\s]+", m.group(2)) if len(x.strip()) >= 2]
        for alt in alts:
            aliases.setdefault(base.lower(), set()).add(alt)
            aliases.setdefault(alt.lower(), set()).add(base)
            raw_pairs.append((base, alt))

    eq_re = re.compile(
        r"([\u4e00-\u9fffA-Za-z_]{2,18})\s*(?:等同于|等价于|相当于|即|别名[:：]?|=)\s*([\u4e00-\u9fffA-Za-z_]{2,18})",
    )
    for m in eq_re.finditer(text):
        a, b = m.group(1).strip(), m.group(2).strip()
        if a.lower() == b.lower():
            continue
        aliases.setdefault(a.lower(), set()).add(b)
        aliases.setdefault(b.lower(), set()).add(a)
        raw_pairs.append((a, b))

    # Pattern 2: Lifecycle state flow e.g. "订单状态：待支付 -> 已支付 -> 已发货 -> 已完成"
    flow_re = re.compile(
        r"([\u4e00-\u9fffA-Za-z_]{2,16}?)(?:状态|生命周期|流转|阶段)?\s*[:：]\s*([\u4e00-\u9fffA-Za-z0-9_]{2,12}(?:\s*(?:->|→|=>|＞|>)\s*[\u4e00-\u9fffA-Za-z0-9_]{2,12}){1,8})"
    )
    for m in flow_re.finditer(text):
        subject = m.group(1).strip()
        states = [s.strip() for s in re.split(r"\s*(?:->|→|=>|＞|>)\s*", m.group(2)) if s.strip()]
        if len(states) >= 2:
            lifecycle_flows.append({"subject": subject, "states": states})

    # Pattern 3: Business identity hints e.g. "唯一标识：order_no"
    id_re = re.compile(r"(?:唯一标识|业务主键|主标识|业务编码)\s*(?:为|是|:|：)\s*([A-Za-z][A-Za-z0-9_]{1,40})")
    for m in id_re.finditer(text):
        identity_hints.append(m.group(1).strip().lower())

    return {
        "aliases": {k: sorted(v) for k, v in aliases.items()},
        "lifecycle_flows": lifecycle_flows[:20],
        "identity_hints": sorted(set(identity_hints)),
        "raw_pairs": raw_pairs[:40],
    }


def classify_table_role(
    table_name: str,
    columns: list[dict[str, Any]],
    *,
    fk_count: int = 0,
    pk_cols: list[str] | None = None,
    fk_cols: set[str] | None = None,
) -> dict[str, Any]:
    """Classify a physical table as entity / event_fact / dimension / bridge / summary."""
    tl = str(table_name or "").strip().lower()
    short = tl.split(".")[-1]
    pk_list = pk_cols or [str(c.get("name") or "") for c in columns if c.get("is_pk") or c.get("primary_key")]
    fk_set = {c.lower() for c in (fk_cols or set())}
    metric_cols = [
        str(c.get("name") or "")
        for c in columns
        if _is_metric_col(str(c.get("name") or ""), str(c.get("type") or c.get("data_type") or "text"))
    ]
    time_cols = [
        str(c.get("name") or "")
        for c in columns
        if _is_time_col(str(c.get("name") or ""), str(c.get("type") or c.get("data_type") or "text"))
    ]
    non_key_cols = [
        str(c.get("name") or "")
        for c in columns
        if str(c.get("name") or "").lower() not in fk_set
        and str(c.get("name") or "") not in pk_list
        and str(c.get("name") or "").lower() not in ("created_at", "updated_at", "create_time", "update_time")
    ]
    reasons: list[str] = []

    # 1. Pure bridge / associative table (N:M)
    if fk_count >= 2 and (len(non_key_cols) <= 2 or _BRIDGE_NAME_RE.search(short)):
        if _BRIDGE_NAME_RE.search(short):
            reasons.append("表名符合关联表命名模式")
        reasons.append(f"包含 {fk_count} 个外键且非键属性仅 {len(non_key_cols)} 个")
        return {"object_kind": "bridge", "confidence": 0.9 if _BRIDGE_NAME_RE.search(short) else 0.82, "reasons": reasons}

    # 2. Summary / aggregate wide table
    if _SUMMARY_NAME_RE.search(short) or (len(metric_cols) >= 3 and not pk_list and time_cols):
        if _SUMMARY_NAME_RE.search(short):
            reasons.append("表名符合汇总/报表宽表命名模式")
        if len(metric_cols) >= 3:
            reasons.append(f"包含 {len(metric_cols)} 个数值指标列")
        return {"object_kind": "summary", "confidence": 0.88 if _SUMMARY_NAME_RE.search(short) else 0.72, "reasons": reasons}

    # 3. Dimension / reference lookup table
    if _DIM_NAME_RE.search(short) or (fk_count == 0 and len(metric_cols) == 0 and len(columns) <= 10 and any(c.get("enum_values") for c in columns)):
        if _DIM_NAME_RE.search(short):
            reasons.append("表名符合维度/字典表命名模式")
        else:
            reasons.append("无指标列且包含枚举属性，符合维度表特征")
        return {"object_kind": "dimension", "confidence": 0.88 if _DIM_NAME_RE.search(short) else 0.7, "reasons": reasons}

    # 4. Event / transaction fact table
    if _FACT_NAME_RE.search(short) or (metric_cols and time_cols and fk_count >= 1 and len(metric_cols) >= 1):
        if _FACT_NAME_RE.search(short):
            reasons.append("表名符合事实/流水/日志表命名模式")
        if metric_cols and time_cols:
            reasons.append(f"同时具备时间列({time_cols[0]})、指标列({metric_cols[0]})和外键引用")
        return {"object_kind": "event_fact", "confidence": 0.86 if _FACT_NAME_RE.search(short) else 0.74, "reasons": reasons}

    reasons.append("默认识别为核心业务实体对象")
    return {"object_kind": "entity", "confidence": 0.72, "reasons": reasons}


def extract_object_semantics(
    table_name: str,
    table_comment: str,
    columns: list[dict[str, Any]],
    *,
    object_kind: str,
    doc_concepts: dict[str, Any] | None = None,
    system_source: str = "",
    physical_tables: list[str] | None = None,
    aggregate_root: str | None = None,
) -> dict[str, Any]:
    """Extract identity (surrogate vs business keys), business lifecycle states, and boundary."""
    pk_cols: list[str] = []
    surrogate_keys: list[str] = []
    business_keys: list[str] = []
    doc_id_hints = set((doc_concepts or {}).get("identity_hints") or [])

    for c in columns:
        cname = str(c.get("name") or "").strip()
        cl = cname.lower()
        is_pk = bool(c.get("is_pk") or c.get("primary_key"))
        is_unique = bool(c.get("is_unique") or c.get("unique"))
        if is_pk:
            pk_cols.append(cname)
            if cl in _SURROGATE_KEY_NAMES or cl.endswith("_id") and len(pk_cols) == 1 and not any(h in cl for h in ("_no", "_code", "_sku")):
                surrogate_keys.append(cname)
            else:
                business_keys.append(cname)
        elif _is_business_key_col(cname, is_unique) or cl in doc_id_hints:
            business_keys.append(cname)

    # Business lifecycle state machine extraction (separate from ontology governance lifecycle)
    business_lifecycle: dict[str, Any] | None = None
    for c in columns:
        cname = str(c.get("name") or "").strip()
        if not _is_status_col(cname):
            continue
        enum_vals = [str(v).strip() for v in (c.get("enum_values") or []) if str(v).strip()]
        sample_vals = [str(v).strip() for v in (c.get("sample_values") or []) if v is not None and str(v).strip()]
        if enum_vals:
            business_lifecycle = {"status_column": cname, "states": enum_vals[:16], "source": "schema_enum"}
            break
        if sample_vals and not is_sensitive_column_name(cname):
            uniq_samples = list(dict.fromkeys(sample_vals))
            if 1 <= len(uniq_samples) <= 12:
                business_lifecycle = {"status_column": cname, "states": uniq_samples, "source": "sample_values"}
                break
        if business_lifecycle is None:
            business_lifecycle = {"status_column": cname, "states": [], "source": "column_name"}

    # Merge lifecycle states from document flows if matching table/comment
    if doc_concepts and doc_concepts.get("lifecycle_flows"):
        tbl_tokens = [table_name.lower(), _normalize_table_core(table_name)]
        if table_comment:
            tbl_tokens.append(table_comment.lower())
        for flow in doc_concepts["lifecycle_flows"]:
            subj = str(flow.get("subject") or "").lower()
            if any(tok and (_similarity(subj, tok) >= 0.55 or tok in subj or subj in tok) for tok in tbl_tokens):
                states = list(flow.get("states") or [])
                if business_lifecycle is None:
                    business_lifecycle = {"status_column": None, "states": states, "source": "document_flow"}
                else:
                    merged = list(dict.fromkeys([*(business_lifecycle.get("states") or []), *states]))
                    business_lifecycle["states"] = merged[:20]
                    business_lifecycle["source"] = f"{business_lifecycle['source']}+document_flow"
                break

    boundary_role = (
        "sub_entity"
        if aggregate_root
        else ("aggregate_root" if object_kind == "entity" else object_kind)
    )
    boundary: dict[str, Any] = {
        "role": boundary_role,
        "physical_tables": physical_tables or [table_name],
    }
    if system_source:
        boundary["system_source"] = system_source
    if aggregate_root:
        boundary["aggregate_root"] = aggregate_root

    return {
        "identity": {
            "primary_keys": pk_cols,
            "business_keys": list(dict.fromkeys(business_keys)),
            "surrogate_keys": list(dict.fromkeys(surrogate_keys)),
        },
        "business_lifecycle": business_lifecycle,
        "boundary": boundary,
    }


def _infer_logical_fks(
    tables: list[dict[str, Any]],
    existing_fks: list[dict[str, Any]],
    join_hints: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Infer logical FKs from column naming, sample value containment, and historical SQL JOIN hints."""
    existing_pairs = {
        (str(fk.get("source_table") or "").lower(), str(fk.get("source_column") or "").lower())
        for fk in existing_fks
    }
    table_map: dict[str, dict[str, Any]] = {}
    core_to_tables: dict[str, list[dict[str, Any]]] = {}
    for t in tables:
        name = str(t.get("name") or t.get("table") or "").strip()
        if not name:
            continue
        schema = str(t.get("schema") or "public").strip()
        table_map[name.lower()] = t
        table_map[f"{schema}.{name}".lower()] = t
        core = _singular(_normalize_table_core(name))
        core_to_tables.setdefault(core, []).append(t)

    def _pk_or_key_col(tbl_obj: dict[str, Any], preferred_suffix: str = "") -> dict[str, Any] | None:
        cols = tbl_obj.get("columns") or []
        pks = [c for c in cols if c.get("is_pk") or c.get("primary_key")]
        if preferred_suffix:
            for c in cols:
                if str(c.get("name") or "").lower() == preferred_suffix:
                    return c
        if len(pks) == 1:
            return pks[0]
        for c in cols:
            if str(c.get("name") or "").lower() in ("id", f"{_singular(_normalize_table_core(str(tbl_obj.get('name') or '')))}_{preferred_suffix or 'id'}"):
                return c
        return pks[0] if pks else None

    inferred: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str, str]] = set()

    # 1. Optional historical SQL JOIN hints
    for jh in join_hints or []:
        st = str(jh.get("source_table") or "").strip()
        sc = str(jh.get("source_column") or "").strip()
        dt = str(jh.get("target_table") or "").strip()
        dc = str(jh.get("target_column") or "").strip()
        if not (st and sc and dt and dc):
            continue
        if (st.lower(), sc.lower()) in existing_pairs:
            continue
        key = (st.lower(), sc.lower(), dt.lower())
        if key in seen_keys:
            continue
        seen_keys.add(key)
        src_obj = table_map.get(st.lower())
        schema = str((src_obj or {}).get("schema") or jh.get("schema") or "public").strip()
        inferred.append({
            "schema": schema,
            "source_table": st.split(".")[-1],
            "source_column": sc,
            "target_table": dt.split(".")[-1],
            "target_column": dc,
            "source_kind": "inferred_join_hint",
            "confidence": min(0.92, float(jh.get("confidence", 0.85))),
        })

    # 2. Column naming + sample value overlap
    for t in tables:
        src_tbl = str(t.get("name") or t.get("table") or "").strip()
        src_schema = str(t.get("schema") or "public").strip()
        if not src_tbl:
            continue
        src_core = _singular(_normalize_table_core(src_tbl))
        for col in t.get("columns") or []:
            cname = str(col.get("name") or "").strip()
            cl = cname.lower()
            if not cname or col.get("is_pk") or col.get("primary_key"):
                continue
            if (src_tbl.lower(), cl) in existing_pairs:
                continue
            m = re.match(r"^([a-z0-9_]+?)_(id|no|code|key)$", cl)
            if not m:
                continue
            prefix, suffix = m.group(1), m.group(2)
            pref_sing = _singular(prefix)
            if pref_sing == src_core:
                continue
            cands = core_to_tables.get(pref_sing) or []
            if not cands:
                # Fallback: synonym match across table cores
                pref_syns = _effective_syn_terms(pref_sing)
                if pref_syns:
                    for core_k, tlist in core_to_tables.items():
                        if core_k != src_core and (core_k in pref_syns or any(s in core_k for s in pref_syns)):
                            cands = tlist
                            break
            if not cands:
                continue
            # Prefer same-schema target
            same_schema = [c for c in cands if str(c.get("schema") or "public").strip() == src_schema]
            tgt = (same_schema or cands)[0]
            dst_tbl = str(tgt.get("name") or tgt.get("table") or "").strip()
            dst_schema = str(tgt.get("schema") or src_schema).strip()
            if not dst_tbl or dst_tbl.lower() == src_tbl.lower():
                continue
            dst_col_obj = _pk_or_key_col(tgt, cname) or _pk_or_key_col(tgt, f"{pref_sing}_{suffix}")
            if not dst_col_obj:
                continue
            dst_col = str(dst_col_obj.get("name") or "").strip()
            key = (src_tbl.lower(), cl, dst_tbl.lower())
            if key in seen_keys:
                continue
            seen_keys.add(key)

            # Check sample value containment when both sides have non-PII sample values
            src_samples = col.get("sample_values") or []
            dst_samples = dst_col_obj.get("sample_values") or []
            overlap = (
                _sample_overlap_ratio(src_samples, dst_samples)
                if (src_samples and dst_samples and not is_sensitive_column_name(cname))
                else 0.0
            )
            conf = 0.72
            if dst_schema == src_schema:
                conf += 0.05
            if overlap >= 0.6:
                conf = min(0.9, conf + 0.14)
            elif overlap > 0 and src_samples and dst_samples:
                conf = max(0.52, conf - 0.15)
            inferred.append({
                "schema": src_schema,
                "target_schema": dst_schema,
                "source_table": src_tbl,
                "source_column": cname,
                "target_table": dst_tbl,
                "target_column": dst_col,
                "source_kind": "inferred_fk_sample" if overlap >= 0.6 else "inferred_fk_name",
                "sample_overlap": round(overlap, 2) if (src_samples and dst_samples) else None,
                "confidence": round(conf, 2),
            })

    return inferred


def _build_profile_summary(values: list[Any], is_pii: bool) -> dict[str, Any]:
    total = len(values)
    non_null = [str(v) for v in values if v is not None and str(v).strip() != ""]
    distinct = {v.lower() for v in non_null}
    lengths = [len(v) for v in non_null]
    summary: dict[str, Any] = {
        "sample_count": total,
        "distinct_count": len(distinct),
        "null_rate": round((total - len(non_null)) / total, 2) if total > 0 else 0.0,
        "min_length": min(lengths) if lengths else 0,
        "max_length": max(lengths) if lengths else 0,
        "has_pii_pattern": is_pii,
    }
    if not is_pii and distinct:
        summary["value_fingerprints"] = [
            hashlib.sha256(v.encode("utf-8")).hexdigest()[:10]
            for v in sorted(distinct)[:8]
        ]
    return summary


def build_ontology_from_schema(
    schema_bundle: dict[str, Any],
    *,
    existing_records: dict[str, list[dict[str, Any]]] | None = None,
    source_name: str = "schema_introspection",
    min_confidence: float = 0.5,
    enable_object_clustering: bool = True,
    infer_logical_fks: bool = True,
    persist_raw_samples: bool = False,
    document_text: str = "",
    join_hints: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Construct a semantic-aware EvoOntology bundle from a raw schema scan."""
    now_iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    terms: list[dict[str, Any]] = []
    mappings: list[dict[str, Any]] = []
    relations: list[dict[str, Any]] = []
    constraints: list[dict[str, Any]] = []
    evidence: list[dict[str, Any]] = []
    alignment_hints: list[dict[str, Any]] = []
    disambiguation_candidates: list[dict[str, Any]] = []

    existing_terms = (existing_records or {}).get("terms") or []
    doc_concepts = extract_document_concepts(document_text or str(schema_bundle.get("document_text") or ""))
    effective_join_hints = join_hints if join_hints is not None else (schema_bundle.get("join_hints") or [])

    if schema_bundle.get("tables") and isinstance(schema_bundle["tables"], list):
        raw_tables: list[dict[str, Any]] = []
        for tbl_obj in schema_bundle["tables"]:
            tbl = str(tbl_obj.get("name") or tbl_obj.get("table") or "").strip()
            if not tbl:
                continue
            item = dict(tbl_obj)
            item["name"] = tbl
            item["schema"] = str(tbl_obj.get("schema") or schema_bundle.get("schema") or "public").strip()
            item["system_source"] = str(tbl_obj.get("system_source") or tbl_obj.get("system") or source_name).strip()
            raw_tables.append(item)

        physical_fks: list[dict[str, Any]] = []
        for fk in schema_bundle.get("foreign_keys") or []:
            st = str(fk.get("source_table") or "").strip()
            sc = str(fk.get("source_column") or "").strip()
            dt = str(fk.get("target_table") or "").strip()
            dc = str(fk.get("target_column") or "").strip()
            if not (st and sc and dt and dc):
                continue
            physical_fks.append({
                "schema": str(fk.get("schema") or schema_bundle.get("schema") or "public").strip(),
                "target_schema": str(fk.get("target_schema") or fk.get("schema") or schema_bundle.get("schema") or "public").strip(),
                "source_table": st.split(".")[-1],
                "source_column": sc,
                "target_table": dt.split(".")[-1],
                "target_column": dc,
                "source_kind": "schema_fk",
                "confidence": 0.95,
            })

        inferred_fks = (
            _infer_logical_fks(raw_tables, physical_fks, effective_join_hints)
            if infer_logical_fks
            else []
        )
        all_fks = [*physical_fks, *inferred_fks]

        # Index FK columns & counts per table
        fks_by_src_table: dict[str, list[dict[str, Any]]] = {}
        for fk in all_fks:
            key = f"{fk['schema']}.{fk['source_table']}".lower()
            fks_by_src_table.setdefault(key, []).append(fk)

        # Pass 1: Classify every table's role and normalize core name
        table_meta: dict[str, dict[str, Any]] = {}
        for tbl_obj in raw_tables:
            schema = tbl_obj["schema"]
            tbl = tbl_obj["name"]
            full_key = f"{schema}.{tbl}".lower()
            cols = tbl_obj.get("columns") or []
            pk_cols = [str(c.get("name")) for c in cols if c.get("is_pk") or c.get("primary_key")]
            unique_cols = {
                str(c.get("name")).lower()
                for c in cols
                if c.get("is_unique") or c.get("unique") or c.get("is_pk") or c.get("primary_key")
            }
            tbl_fks = fks_by_src_table.get(full_key, [])
            fk_cols = {str(fk["source_column"]).lower() for fk in tbl_fks}
            role_info = classify_table_role(tbl, cols, fk_count=len(tbl_fks), pk_cols=pk_cols, fk_cols=fk_cols)
            table_meta[full_key] = {
                "tbl_obj": tbl_obj,
                "schema": schema,
                "name": tbl,
                "full_tbl": f"{schema}.{tbl}",
                "system_source": tbl_obj["system_source"],
                "core": _normalize_table_core(tbl),
                "core_singular": _singular(_normalize_table_core(tbl)),
                "cols": cols,
                "pk_cols": pk_cols,
                "unique_cols": unique_cols,
                "fks": tbl_fks,
                "role_info": role_info,
                "object_kind": role_info["object_kind"],
                "col_names_clean": {_clean_col_key(str(c.get("name") or "")) for c in cols if c.get("name")},
            }

        # Pass 2: Multi-table clustering into canonical business objects
        # Tables sharing (schema, system_source, core_singular) and compatible role (not bridge) merge into one ObjectType
        cluster_key_to_obj_id: dict[str, str] = {}
        full_key_to_obj_id: dict[str, str] = {}
        obj_members: dict[str, list[dict[str, Any]]] = {}

        for full_key, meta in table_meta.items():
            can_cluster = enable_object_clustering and meta["object_kind"] != "bridge"
            ckey = (
                f"{meta['schema'].lower()}|{meta['system_source'].lower()}|{meta['core_singular']}"
                if can_cluster
                else full_key
            )
            if ckey not in cluster_key_to_obj_id:
                if can_cluster and sum(
                    1 for m in table_meta.values()
                    if m["schema"].lower() == meta["schema"].lower()
                    and m["system_source"].lower() == meta["system_source"].lower()
                    and m["core_singular"] == meta["core_singular"]
                    and m["object_kind"] != "bridge"
                ) > 1:
                    obj_id = f"obj_{_slug(meta['schema'])}_{_slug(meta['core_singular'])}"
                else:
                    obj_id = f"obj_{_slug(meta['schema'])}_{_slug(meta['name'])}"
                # Guarantee uniqueness if slug collides
                if obj_id in obj_members:
                    obj_id = f"obj_{_slug(meta['schema'])}_{_slug(meta['name'])}"
                cluster_key_to_obj_id[ckey] = obj_id
                obj_members[obj_id] = []
            obj_id = cluster_key_to_obj_id[ckey]
            full_key_to_obj_id[full_key] = obj_id
            obj_members[obj_id].append(meta)

        # Fallback resolver by short table name (only if schema matches or unique)
        def _resolve_obj_id(schema_hint: str, tbl_name: str) -> str:
            low_full = f"{schema_hint}.{tbl_name}".lower()
            if low_full in full_key_to_obj_id:
                return full_key_to_obj_id[low_full]
            short_low = tbl_name.split(".")[-1].lower()
            matches = [oid for fk, oid in full_key_to_obj_id.items() if fk.split(".")[-1] == short_low]
            if len(matches) == 1:
                return matches[0]
            return f"obj_{_slug(schema_hint)}_{_slug(tbl_name)}"

        # Pass 3: Detect parent-child aggregate roots (sub-entity tables like order_item -> order)
        aggregate_root_by_obj: dict[str, str] = {}
        for fk in all_fks:
            src_oid = _resolve_obj_id(fk["schema"], fk["source_table"])
            dst_oid = _resolve_obj_id(fk.get("target_schema") or fk["schema"], fk["target_table"])
            dst_meta_list = obj_members.get(dst_oid) or []
            if src_oid == dst_oid or not dst_meta_list:
                continue
            parent_core = dst_meta_list[0]["core_singular"]
            if _is_sub_entity_name(fk["source_table"], parent_core):
                aggregate_root_by_obj[src_oid] = dst_oid

        # Optional doc evidence record
        doc_ev_id = ""
        if document_text.strip() or (doc_concepts["aliases"] or doc_concepts["lifecycle_flows"]):
            doc_ev_id = f"ev_doc_{_slug(source_name)}"
            evidence.append({
                "id": doc_ev_id,
                "source": f"{source_name}:document",
                "query": "DOC_CONCEPT_EXTRACTION",
                "result": f"aliases={len(doc_concepts['raw_pairs'])}, lifecycles={len(doc_concepts['lifecycle_flows'])}",
                "validation_method": "document_rule_extraction",
                "timestamp": now_iso,
            })

        # Pass 4: Emit canonical ObjectType terms + evidence + column terms/mappings/relations/constraints
        obj_term_by_id: dict[str, dict[str, Any]] = {}
        emitted_rel_ids: set[str] = set()
        emitted_prop_targets: dict[str, set[str]] = {}

        for obj_id, members in obj_members.items():
            # Primary table = shortest clean name / entity role / most commented columns
            primary = sorted(
                members,
                key=lambda m: (
                    0 if m["object_kind"] == "entity" else (1 if m["object_kind"] == "event_fact" else 2),
                    len(m["name"]),
                ),
            )[0]
            schema = primary["schema"]
            primary_comment = str(primary["tbl_obj"].get("comment") or "").strip()
            all_cols = [c for m in members for c in m["cols"]]
            all_full_tbls = [m["full_tbl"] for m in members]
            ev_ids = [f"ev_ctor_{_slug(m['schema'])}_{_slug(m['name'])}" for m in members]
            if doc_ev_id:
                ev_ids.append(doc_ev_id)

            # Gather aliases from member tables + doc equivalences
            aliases: list[str] = []
            for m in members:
                aliases.extend([m["name"], m["full_tbl"]])
            obj_name = primary_comment or (primary["core"] if len(members) > 1 else primary["name"])
            for probe in (obj_name.lower(), primary["name"].lower(), primary["core_singular"]):
                for da in doc_concepts["aliases"].get(probe, []):
                    aliases.append(da)
            aliases = list(dict.fromkeys(a for a in aliases if a and a != obj_name))

            # Pick role: if any member is entity/event_fact, prefer that over summary unless all same
            obj_kind = primary["object_kind"]
            role_reasons = list(primary["role_info"]["reasons"])
            if len(members) > 1:
                role_reasons.append(f"由 {len(members)} 张同源表聚类为统一业务对象: {', '.join(all_full_tbls)}")

            semantics = extract_object_semantics(
                primary["name"],
                primary_comment,
                all_cols,
                object_kind=obj_kind,
                doc_concepts=doc_concepts,
                system_source=primary["system_source"],
                physical_tables=all_full_tbls,
                aggregate_root=aggregate_root_by_obj.get(obj_id),
            )

            obj_conf = 0.9 if primary_comment else primary["role_info"]["confidence"]
            if doc_ev_id and any(probe in doc_concepts["aliases"] for probe in (obj_name.lower(), primary["core_singular"])):
                obj_conf = min(0.96, obj_conf + 0.08)

            obj_term: dict[str, Any] = {
                "id": obj_id,
                "name": obj_name,
                "type": "entity",
                "object_kind": obj_kind,
                "object_kind_reasons": role_reasons,
                "definition": primary_comment or f"业务对象 {obj_name}（物理表: {', '.join(all_full_tbls)}）",
                "scope": schema,
                "aliases": aliases,
                "source_tables": all_full_tbls,
                "canonical_table": primary["full_tbl"],
                "identity": semantics["identity"],
                "boundary": semantics["boundary"],
                "evidence_refs": ev_ids,
                "confidence": round(obj_conf, 2),
                "source": "schema+cluster" if len(members) > 1 else "schema+rule",
                "lifecycle": {"state": "candidate"},
            }
            if semantics["business_lifecycle"]:
                obj_term["business_lifecycle"] = semantics["business_lifecycle"]
            terms.append(obj_term)
            obj_term_by_id[obj_id] = obj_term
            emitted_prop_targets[obj_id] = set()

            for m in members:
                ev_id = f"ev_ctor_{_slug(m['schema'])}_{_slug(m['name'])}"
                evidence.append({
                    "id": ev_id,
                    "source": source_name,
                    "query": f"SCHEMA_SCAN {m['full_tbl']}",
                    "result": f"{len(m['cols'])} columns scanned · role={m['object_kind']}",
                    "validation_method": "construction_engine_rule",
                    "timestamp": now_iso,
                })
                fk_col_set = {str(fk["source_column"]).lower() for fk in m["fks"]}
                for col_obj in m["cols"]:
                    cname = str(col_obj.get("name") or "").strip()
                    if not cname:
                        continue
                    ctype = str(col_obj.get("type") or col_obj.get("data_type") or "text").strip()
                    comment = str(col_obj.get("comment") or "").strip()
                    is_pk = bool(col_obj.get("is_pk") or col_obj.get("primary_key"))
                    is_not_null = bool(col_obj.get("not_null") or col_obj.get("nullable") is False)
                    is_fk_col = cname.lower() in fk_col_set
                    enum_vals = col_obj.get("enum_values") or []
                    sample_vals = col_obj.get("sample_values") or []
                    pii = is_sensitive_column_name(cname)
                    metric = _is_metric_col(cname, ctype)
                    conf = 0.92 if comment else (0.8 if (is_pk or metric or pii or is_fk_col) else 0.62)
                    if conf < min_confidence:
                        continue

                    tid = f"term_{_slug(m['schema'])}_{_slug(m['name'])}_{_slug(cname)}"
                    mid = f"map_{_slug(m['schema'])}_{_slug(m['name'])}_{_slug(cname)}"
                    term_entry: dict[str, Any] = {
                        "id": tid,
                        "name": comment or f"{m['name']}.{cname}",
                        "type": "metric" if metric else ("entity_key" if is_pk else "attribute"),
                        "definition": comment or f"{m['full_tbl']}.{cname} ({ctype})",
                        "scope": f"{m['schema']}_pii" if pii else m["schema"],
                        "aliases": [cname, f"{m['name']}.{cname}"],
                        "evidence_refs": [ev_id],
                        "confidence": conf,
                        "source": "schema+rule",
                        "lifecycle": {"state": "candidate"},
                    }
                    if is_fk_col:
                        term_entry["role"] = "foreign_key"
                    terms.append(term_entry)

                    mapping: dict[str, Any] = {
                        "id": mid,
                        "term_id": tid,
                        "database_source": m["system_source"],
                        "table": m["full_tbl"],
                        "column": cname,
                        "data_type": ctype,
                        "validation": {"confidence": "high" if conf >= 0.8 else "medium", "evidence": [ev_id]},
                        "confidence": conf,
                        "lifecycle": {"state": "candidate"},
                    }
                    if metric:
                        mapping["aggregation_semantics"] = f"SUM({cname})"
                    if m["pk_cols"]:
                        mapping["grain"] = ", ".join(m["pk_cols"])
                    if sample_vals:
                        mapping["profile_summary"] = _build_profile_summary(sample_vals, pii)
                        if not pii and persist_raw_samples:
                            mapping["sample_values"] = [str(v) for v in sample_vals[:5]]
                    mappings.append(mapping)

                    rel_id = f"rel_has_{_slug(obj_id)}_{_slug(m['name'])}_{_slug(cname)}"
                    if rel_id not in emitted_rel_ids:
                        emitted_rel_ids.add(rel_id)
                        emitted_prop_targets[obj_id].add(tid)
                        relations.append({
                            "id": rel_id,
                            "source": obj_id,
                            "relation_type": "has_property",
                            "target": tid,
                            "description": f"{obj_name} ({m['full_tbl']}) 包含属性 {cname}",
                            "evidence_refs": [ev_id],
                            "confidence": conf,
                        })

                    if pii:
                        constraints.append({
                            "id": f"cst_pii_{_slug(m['schema'])}_{_slug(m['name'])}_{_slug(cname)}",
                            "target": tid,
                            "constraint_type": "privacy",
                            "trigger_keywords": [cname, m["name"]],
                            "severity": "warn",
                            "scope": "output_masking",
                            "description": f"检测到敏感字段 {m['full_tbl']}.{cname}，建议配置脱敏或限制可见性。",
                            "evidence_refs": [ev_id],
                            "confidence": 0.9,
                        })
                    elif is_not_null and not is_pk:
                        constraints.append({
                            "id": f"cst_nn_{_slug(m['schema'])}_{_slug(m['name'])}_{_slug(cname)}",
                            "target": tid,
                            "constraint_type": "data_quality",
                            "severity": "info",
                            "scope": m["schema"],
                            "description": f"字段 {m['full_tbl']}.{cname} 定义为 NOT NULL。",
                            "evidence_refs": [ev_id],
                            "confidence": 0.85,
                        })
                    if isinstance(enum_vals, list) and enum_vals:
                        vals_str = ", ".join(str(v) for v in enum_vals[:10])
                        constraints.append({
                            "id": f"cst_enum_{_slug(m['schema'])}_{_slug(m['name'])}_{_slug(cname)}",
                            "target": tid,
                            "constraint_type": "domain_value",
                            "trigger_keywords": [cname],
                            "severity": "info",
                            "scope": m["schema"],
                            "description": f"字段 {m['full_tbl']}.{cname} 枚举取值范围: {vals_str}",
                            "evidence_refs": [ev_id],
                            "confidence": 0.85,
                        })

        # Pass 5: Lift physical AND inferred FKs to business ObjectType relations!
        bridge_links: dict[str, list[dict[str, Any]]] = {}
        for fk in all_fks:
            src_schema = fk["schema"]
            dst_schema = fk.get("target_schema") or src_schema
            src_tbl = fk["source_table"]
            src_col = fk["source_column"]
            dst_tbl = fk["target_table"]
            dst_col = fk["target_column"]
            src_oid = _resolve_obj_id(src_schema, src_tbl)
            dst_oid = _resolve_obj_id(dst_schema, dst_tbl)
            if src_oid not in obj_term_by_id or dst_oid not in obj_term_by_id:
                continue
            if src_oid == dst_oid:
                continue

            src_meta = table_meta.get(f"{src_schema}.{src_tbl}".lower())
            is_unique_fk = bool(src_meta and src_col.lower() in src_meta["unique_cols"])
            # Check composite PK -> usually N:1 unless single-col PK
            if src_meta and len(src_meta["pk_cols"]) > 1 and src_col.lower() in {p.lower() for p in src_meta["pk_cols"]}:
                is_unique_fk = False
            cardinality = "1:1" if is_unique_fk else "N:1"

            is_sub_entity = aggregate_root_by_obj.get(src_oid) == dst_oid
            src_name = obj_term_by_id[src_oid]["name"]
            dst_name = obj_term_by_id[dst_oid]["name"]
            join_key = {"source_table": f"{src_schema}.{src_tbl}", "source_column": src_col, "target_table": f"{dst_schema}.{dst_tbl}", "target_column": dst_col}
            cond = f"{src_schema}.{src_tbl}.{src_col} = {dst_schema}.{dst_tbl}.{dst_col}"

            rel_id = f"rel_obj_{_slug(src_oid)}_{_slug(src_col)}_{_slug(dst_oid)}"
            if rel_id not in emitted_rel_ids:
                emitted_rel_ids.add(rel_id)
                rel_entry: dict[str, Any] = {
                    "id": rel_id,
                    "source": src_oid,
                    "relation_type": "belongs_to",
                    "target": dst_oid,
                    "domain": "entity",
                    "range": "entity",
                    "cardinality": cardinality,
                    "join_keys": [join_key],
                    "connection_condition": cond,
                    "description": (
                        f"业务对象关联：{src_name} 属于 {dst_name}"
                        f"（映射键: {src_tbl}.{src_col} -> {dst_tbl}.{dst_col}）"
                    ),
                    "confidence": fk["confidence"],
                    "source_kind": fk["source_kind"],
                }
                if fk.get("sample_overlap") is not None:
                    rel_entry["sample_overlap"] = fk["sample_overlap"]
                if is_sub_entity:
                    rel_entry["boundary_relation"] = "part_of"
                    rel_entry["inverse_of"] = "contains"
                relations.append(rel_entry)

            # Emit aggregate containment edge for master -> sub-entity (Order -[contains]-> OrderItem)
            if is_sub_entity:
                c_rel_id = f"rel_contains_{_slug(dst_oid)}_{_slug(src_oid)}"
                if c_rel_id not in emitted_rel_ids:
                    emitted_rel_ids.add(c_rel_id)
                    relations.append({
                        "id": c_rel_id,
                        "source": dst_oid,
                        "relation_type": "contains",
                        "target": src_oid,
                        "domain": "entity",
                        "range": "entity",
                        "cardinality": "1:N",
                        "inverse_of": "belongs_to",
                        "join_keys": [{
                            "source_table": f"{dst_schema}.{dst_tbl}",
                            "source_column": dst_col,
                            "target_table": f"{src_schema}.{src_tbl}",
                            "target_column": src_col,
                        }],
                        "connection_condition": f"{dst_schema}.{dst_tbl}.{dst_col} = {src_schema}.{src_tbl}.{src_col}",
                        "description": f"聚合边界：{dst_name} 包含子实体 {src_name}",
                        "confidence": fk["confidence"],
                        "source_kind": "aggregate_boundary",
                        "boundary_relation": "aggregate_root",
                    })

            if src_meta and src_meta["object_kind"] == "bridge":
                bridge_links.setdefault(src_oid, []).append({
                    "target_oid": dst_oid,
                    "join_key": join_key,
                    "confidence": fk["confidence"],
                })

        # Pass 6: Lift pure 2-FK bridge tables into direct N:M ObjectType relations
        for b_oid, links in bridge_links.items():
            uniq_targets: list[dict[str, Any]] = []
            seen_t: set[str] = set()
            for lk in links:
                if lk["target_oid"] not in seen_t:
                    seen_t.add(lk["target_oid"])
                    uniq_targets.append(lk)
            if len(uniq_targets) == 2:
                a, b = uniq_targets[0], uniq_targets[1]
                a_oid, b_oid_t = a["target_oid"], b["target_oid"]
                bridge_tbl = obj_term_by_id[b_oid]["canonical_table"]
                rel_nm_id = f"rel_nm_{_slug(a_oid)}_{_slug(b_oid_t)}_via_{_slug(b_oid)}"
                if rel_nm_id not in emitted_rel_ids:
                    emitted_rel_ids.add(rel_nm_id)
                    relations.append({
                        "id": rel_nm_id,
                        "source": a_oid,
                        "relation_type": "associated_with",
                        "target": b_oid_t,
                        "domain": "entity",
                        "range": "entity",
                        "cardinality": "N:M",
                        "via_table": bridge_tbl,
                        "join_keys": [a["join_key"], b["join_key"]],
                        "connection_condition": (
                            f"{a['join_key']['target_table']}.{a['join_key']['target_column']} = {a['join_key']['source_table']}.{a['join_key']['source_column']} "
                            f"AND {b['join_key']['source_table']}.{b['join_key']['source_column']} = {b['join_key']['target_table']}.{b['join_key']['target_column']}"
                        ),
                        "description": (
                            f"多对多关联（由关联表 {bridge_tbl} 提升）："
                            f"{obj_term_by_id[a_oid]['name']} <-> {obj_term_by_id[b_oid_t]['name']}"
                        ),
                        "confidence": round(min(a["confidence"], b["confidence"]), 2),
                        "source_kind": "bridge_lift",
                    })

        # Pass 7: Cross-system entity disambiguation across candidate objects
        obj_ids_list = list(obj_members.keys())
        for i in range(len(obj_ids_list)):
            for j in range(i + 1, len(obj_ids_list)):
                oid_a, oid_b = obj_ids_list[i], obj_ids_list[j]
                ma, mb = obj_members[oid_a][0], obj_members[oid_b][0]
                if ma["object_kind"] == "bridge" or mb["object_kind"] == "bridge":
                    continue
                same_origin = (
                    ma["schema"].lower() == mb["schema"].lower()
                    and ma["system_source"].lower() == mb["system_source"].lower()
                )
                name_sim = max(
                    _similarity(obj_term_by_id[oid_a]["name"], obj_term_by_id[oid_b]["name"]),
                    _similarity(ma["core_singular"], mb["core_singular"]),
                )
                schema_jac = _jaccard(ma["col_names_clean"], mb["col_names_clean"])
                # Sample value overlap on PK/business-key/code columns (non-PII)
                best_sample_ov = 0.0
                for ca in ma["cols"]:
                    sa = ca.get("sample_values") or []
                    if not sa or is_sensitive_column_name(str(ca.get("name") or "")):
                        continue
                    for cb in mb["cols"]:
                        sb = cb.get("sample_values") or []
                        if not sb or is_sensitive_column_name(str(cb.get("name") or "")):
                            continue
                        if _clean_col_key(str(ca.get("name") or "")) == _clean_col_key(str(cb.get("name") or "")) or (ca.get("is_pk") and cb.get("is_pk")):
                            best_sample_ov = max(best_sample_ov, _sample_overlap_ratio(sa, sb))

                doc_equiv = any(
                    (
                        (_similarity(p[0], obj_term_by_id[oid_a]["name"]) >= 0.7 and _similarity(p[1], obj_term_by_id[oid_b]["name"]) >= 0.7)
                        or (_similarity(p[1], obj_term_by_id[oid_a]["name"]) >= 0.7 and _similarity(p[0], obj_term_by_id[oid_b]["name"]) >= 0.7)
                    )
                    for p in doc_concepts["raw_pairs"]
                )

                composite = round(
                    0.4 * name_sim + 0.3 * schema_jac + 0.2 * best_sample_ov + (0.2 if doc_equiv else 0.0),
                    2,
                )
                kind = ""
                suggestion = ""
                if (name_sim >= 0.8 and (schema_jac >= 0.45 or best_sample_ov >= 0.5)) or doc_equiv:
                    kind = "same_object_high_conf"
                    suggestion = "merge_object_mappings"
                elif name_sim >= 0.8 and not same_origin and schema_jac < 0.2 and best_sample_ov < 0.1:
                    kind = "homonym_conflict"
                    suggestion = "review_homonym_conflict"
                elif best_sample_ov >= 0.6 and name_sim < 0.8:
                    kind = "synonym_candidate"
                    suggestion = "merge_alias_or_link_same_as"

                if kind:
                    disambiguation_candidates.append({
                        "left_id": oid_a,
                        "left_name": obj_term_by_id[oid_a]["name"],
                        "left_table": ma["full_tbl"],
                        "right_id": oid_b,
                        "right_name": obj_term_by_id[oid_b]["name"],
                        "right_table": mb["full_tbl"],
                        "classification": kind,
                        "composite_score": min(1.0, composite),
                        "name_similarity": round(name_sim, 2),
                        "schema_jaccard": round(schema_jac, 2),
                        "sample_overlap": round(best_sample_ov, 2),
                        "doc_equivalence": doc_equiv,
                        "suggestion": suggestion,
                    })
    else:
        # Enrich an already introspected bundle (e.g. from pg_introspector)
        for fam, target in (
            ("terms", terms),
            ("mappings", mappings),
            ("relations", relations),
            ("constraints", constraints),
            ("evidence", evidence),
        ):
            for rec in schema_bundle.get(fam) or []:
                item = dict(rec)
                if "confidence" not in item:
                    item["confidence"] = 0.85 if fam in ("relations", "constraints") else 0.78
                if "source" not in item:
                    item["source"] = source_name
                if float(item.get("confidence", 1.0)) >= min_confidence:
                    target.append(item)

    # Multi-source alignment detection against existing ontology terms
    for cand in terms:
        cname = str(cand.get("name") or "")
        for ex in existing_terms:
            if str(ex.get("id")) == str(cand.get("id")):
                continue
            sim = _similarity(cname, str(ex.get("name") or ""))
            if sim >= 0.65:
                alignment_hints.append({
                    "candidate_id": cand["id"],
                    "candidate_name": cname,
                    "existing_id": ex.get("id"),
                    "existing_name": ex.get("name"),
                    "similarity": round(sim, 2),
                    "suggestion": "merge_alias_or_review",
                })

    low_confidence_ids = [
        str(t["id"]) for t in terms if float(t.get("confidence", 1.0)) < 0.7
    ]
    object_role_counts: dict[str, int] = {}
    for t in terms:
        if t.get("type") == "entity":
            rk = str(t.get("object_kind") or "entity")
            object_role_counts[rk] = object_role_counts.get(rk, 0) + 1

    return {
        "terms": terms,
        "mappings": mappings,
        "relations": relations,
        "constraints": constraints,
        "evidence": evidence,
        "alignment_hints": alignment_hints[:30],
        "disambiguation_candidates": disambiguation_candidates[:30],
        "low_confidence_ids": low_confidence_ids,
        "stats": {
            "terms": len(terms),
            "mappings": len(mappings),
            "relations": len(relations),
            "constraints": len(constraints),
            "evidence": len(evidence),
            "alignment_hints": len(alignment_hints),
            "disambiguation_candidates": len(disambiguation_candidates),
            "low_confidence": len(low_confidence_ids),
            "object_roles": object_role_counts,
        },
    }
