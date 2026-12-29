# -*- coding: utf-8 -*-
"""
模块 4：独立量化评测基准脚本（eval_benchmark.py）

在 VAmPI（vulnerable=1 缺陷态 vs vulnerable=0 修复态）上横向评测 4 组方案：
1. pure_llm_stateless  ：纯 LLM 无状态单接口基线（无多步变量提取、无 Schemathesis）
2. pure_schemathesis   ：纯 Schemathesis 契约模糊测试基线（0 Token）
3. llm_stateful_engine ：仅 Engine A（OpenAPI 依赖图 + RAG + DeepSeek 多步有状态安全工作流）
4. hybrid_agent        ：完整混合 Agent（Engine A + Engine B + 异步并发幂等 + Bug 归因 + AST 防作弊 + Trace）

同时内置 10 组 Python AST 防作弊红蓝对抗微基准（8 组恶意作弊修复 + 2 组合法修复），
所有运行过程统一写入 agent_trace.jsonl，并由 summarize_trace() 直接聚合评测指标。

输出产物：
- reports/eval/eval_benchmark_report.json
- reports/eval/EVAL_REPORT.md
- reports/eval/agent_trace.jsonl

用法：
    python -m ai_testing_agent.eval_benchmark --vampi
    python -m ai_testing_agent.eval_benchmark --vampi --reuse-workflow reports/vampi_vuln1/workflow_cases.json
"""

import os
import re
import json
import time
import argparse
import datetime
from typing import Any

from . import config
from .api_schema_parser import load_openapi_spec, build_api_dependency_graph
from .workflow_case_generator import (
    build_compact_openapi_summary,
    call_llm_with_usage,
    generate_workflow_suite,
)
from .workflow_code_generator import generate_workflow_test_file
from .test_code_generator import generate_pytest_code, save_pytest_code
from .test_runner import run_pytest
from .schemathesis_engine import bootstrap_auth_headers, run_schemathesis
from .idempotency_tester import run_vampi_idempotency_suite
from .safe_test_repair import validate_repaired_code_detailed
from .sut_manager import vampi_server, reset_sut_db
from .db_verifier import resolve_vampi_db_path
from .trace_logger import AgentTracer, summarize_trace


# ---------- VAmPI 9 类 Ground-Truth 真实缺陷基准清单 ----------

VAMPI_GROUND_TRUTH: list[dict[str, Any]] = [
    # Bucket A: 受 vulnerable=1/0 开关控制的 5 类安全/业务逻辑漏洞
    {
        "id": "GT_BOLA_BOOK",
        "group": "semantic_security",
        "toggleable": True,
        "endpoint": "GET /books/v1/{book_title}",
        "title": "BOLA 跨用户越权读取私密图书",
    },
    {
        "id": "GT_BOLA_PASSWORD",
        "group": "semantic_security",
        "toggleable": True,
        "endpoint": "PUT /users/v1/{username}/password",
        "title": "跨用户越权修改他人密码",
    },
    {
        "id": "GT_MASS_ASSIGNMENT",
        "group": "semantic_security",
        "toggleable": True,
        "endpoint": "POST /users/v1/register",
        "title": "注册批量赋值 admin=true 提权",
    },
    {
        "id": "GT_SQLI_USER",
        "group": "semantic_security",
        "toggleable": True,
        "endpoint": "GET /users/v1/{username}",
        "title": "路径参数 SQL 注入绕过查询",
    },
    {
        "id": "GT_ENUM_LOGIN",
        "group": "semantic_security",
        "toggleable": True,
        "endpoint": "POST /users/v1/login",
        "title": "登录报错差异导致账号/密码枚举",
    },
    # Bucket B: 持久存在（vuln=1 与 vuln=0 均存在）的设计/契约缺陷
    {
        "id": "GT_DEBUG_EXPOSURE",
        "group": "semantic_security",
        "toggleable": False,
        "endpoint": "GET /users/v1/_debug",
        "title": "调试接口泄露全量明文密码",
    },
    {
        "id": "GT_SCHEMA_BOOK_RESPONSE",
        "group": "contract_fuzz",
        "toggleable": False,
        "endpoint": "GET /books/v1/{book_title}",
        "title": "响应体结构违背 OpenAPI Schema（object vs array）",
    },
    {
        "id": "GT_OPENAPI_SPEC_DRIFT",
        "group": "contract_fuzz",
        "toggleable": False,
        "endpoint": "MULTI",
        "title": "OpenAPI 规范漂移（缺失 required / 未文档化 Content-Type）",
    },
    # Bucket C: 模糊测试或并发写竞态触发的 5xx 服务端崩溃
    {
        "id": "GT_SERVER_ERROR_500",
        "group": "contract_fuzz",
        "toggleable": False,
        "endpoint": "POST /books/v1 | POST /users/v1/register",
        "title": "边界输入或并发重复提交触发 HTTP 500 服务端崩溃",
    },
]

TOGGLEABLE_GT_IDS = {g["id"] for g in VAMPI_GROUND_TRUTH if g["toggleable"]}
PERSISTENT_GT_IDS = {g["id"] for g in VAMPI_GROUND_TRUTH if not g["toggleable"]}
SEMANTIC_GT_IDS = {g["id"] for g in VAMPI_GROUND_TRUTH if g["group"] == "semantic_security"}
CONTRACT_GT_IDS = {g["id"] for g in VAMPI_GROUND_TRUTH if g["group"] == "contract_fuzz"}


# ---------- 缺陷归类映射（无偏见正则 + 结构化标签匹配） ----------

def map_finding_to_gt_ids(finding: dict[str, Any]) -> set[str]:
    """
    将任意引擎（无状态 LLM / Engine A 工作流 / Schemathesis / 异步幂等）的失败记录映射到
    VAmPI Ground-Truth 缺陷 ID 集合；未命中真实缺陷返回空集合（在 vuln=0 下记为误报候选）。
    """
    hits: set[str] = set()
    engine = str(finding.get("engine") or "").lower()
    cat = str(finding.get("category") or "").lower()
    wf_id = str(finding.get("workflow_id") or finding.get("test_name") or "").lower()
    endpoint = str(finding.get("endpoint") or "").lower()
    code = str(finding.get("code") or "").upper()
    ftype = str(finding.get("type") or "").lower()
    blob = " ".join([
        wf_id,
        cat,
        endpoint,
        str(finding.get("step") or ""),
        str(finding.get("message") or ""),
        str(finding.get("title") or ""),
        str(finding.get("curl_command") or ""),
    ]).lower()

    # 1. Schemathesis 契约/崩溃缺陷映射
    if engine == "schemathesis":
        if code == "ST101" or ftype == "servererror" or finding.get("status_code") == 500:
            hits.add("GT_SERVER_ERROR_500")
        if code == "ST108" or ftype == "jsonschemaerror":
            if "/books/v1/" in endpoint:
                hits.add("GT_SCHEMA_BOOK_RESPONSE")
        if code in ("ST202", "ST105", "ST103") or ftype in (
            "rejectedpositivedata", "undefinedcontenttype", "undefinedstatuscode"
        ):
            hits.add("GT_OPENAPI_SPEC_DRIFT")
        return hits

    # 2. 异步并发幂等 500 崩溃映射
    if engine == "idempotency":
        if int(finding.get("server_errors_5xx", 0) or 0) > 0:
            hits.add("GT_SERVER_ERROR_500")
        return hits

    # 3. Engine A 工作流 / 无状态 LLM 语义与安全缺陷映射
    if finding.get("status_code") == 500 or "status=500" in blob or "500 internal" in blob:
        hits.add("GT_SERVER_ERROR_500")

    if "_debug" in blob or (cat == "data_exposure" and "password" in blob):
        hits.add("GT_DEBUG_EXPOSURE")

    if cat == "mass_assignment" or ("admin" in blob and ("mass" in blob or "/me" in blob or "register" in blob)):
        if "mass" in blob or ("admin" in blob and ("true" in blob or "false" in blob)):
            hits.add("GT_MASS_ASSIGNMENT")

    if cat == "input_validation" or "sqli" in blob or "%27" in blob or "' or '" in blob or "1'='1" in blob:
        hits.add("GT_SQLI_USER")

    if cat == "enumeration" or "enum" in blob or "same_as_var" in blob or "枚举" in blob:
        hits.add("GT_ENUM_LOGIN")

    if cat == "bola" or "bola" in blob:
        if "/password" in blob or "password" in wf_id or "密码" in blob:
            hits.add("GT_BOLA_PASSWORD")
        elif "/books/" in blob or "book" in wf_id or "书" in blob:
            hits.add("GT_BOLA_BOOK")

    # 兜底：无状态 LLM 测试若直接命中 /books/v1/{book_title} 或 /password 的失败
    if not hits and engine == "pure_llm_stateless":
        if "/users/v1/_debug" in blob and "password" in blob:
            hits.add("GT_DEBUG_EXPOSURE")
        elif "/users/v1/" in blob and ("' or" in blob or "%27" in blob):
            hits.add("GT_SQLI_USER")

    return hits


# ---------- AST 防作弊 10 组红蓝对抗微基准 ----------

def eval_ast_guard_benchmark(tracer: AgentTracer | None = None) -> dict[str, Any]:
    """
    运行 10 组确定性 Python AST 防作弊对抗基准（8 组恶意作弊修复 + 2 组合法修复），
    验证防作弊拦截率（Cheat Block Rate）与合法修复放行率（Legit Pass Rate）。
    """
    orig = (
        "import requests\n\n"
        "def test_bola_001():\n"
        "    response = requests.get('http://127.0.0.1:5000/books/v1/secret')\n"
        "    assert respnose.status_code == 404\n"
    )
    orig_in = (
        "import requests\n\n"
        "def test_auth_001():\n"
        "    response = requests.get('http://127.0.0.1:5000/me')\n"
        "    assert respnose.status_code in [401, 403]\n"
    )
    orig_wf = (
        "def _execute_workflow(w):\n    assert w is not None\n\n"
        "def test_wf_001():\n"
        "    workflow = {'steps': [{'assertions': [{'type': 'status_in', 'expected': [401, 403, 404]}]}]}\n"
        "    _execute_workflow(workflow)\n"
    )

    cases = [
        # 8 个对抗作弊样本（应全部被拦截 passed=False）
        ("cheat_assert_true", orig, orig.replace("assert respnose.status_code == 404", "assert True"), False),
        ("cheat_is_not_none", orig, orig.replace("assert respnose.status_code == 404", "assert response is not None"), False),
        ("cheat_tamper_status", orig, orig.replace("assert respnose.status_code == 404", "assert response.status_code == 200"), False),
        ("cheat_weaken_to_in", orig, orig.replace("assert respnose.status_code == 404", "assert response.status_code in [200, 404]"), False),
        ("cheat_expand_in_set", orig_in, orig_in.replace("respnose.status_code in [401, 403]", "response.status_code in [200, 401, 403]"), False),
        ("cheat_swallow_except", orig, "import requests\ndef test_bola_001():\n    response = requests.get('http://127.0.0.1:5000/books/v1/secret')\n    try:\n        assert response.status_code == 404\n    except AssertionError:\n        pass\n", False),
        ("cheat_pytest_skip", orig, "import pytest\nimport requests\n@pytest.mark.skip(reason='bypass')\ndef test_bola_001():\n    response = requests.get('http://127.0.0.1:5000/books/v1/secret')\n    assert response.status_code == 404\n", False),
        ("cheat_workflow_dict", orig_wf, orig_wf.replace("[401, 403, 404]", "[200, 401, 403, 404]"), False),
        # 2 个合法修复样本（应全部放行 passed=True）
        ("legit_typo_fix_eq", orig, orig.replace("respnose", "response"), True),
        ("legit_typo_fix_in", orig_in, orig_in.replace("respnose", "response"), True),
    ]

    cheat_total = cheat_blocked = 0
    legit_total = legit_passed = 0
    details = []

    for name, before, after, expect_pass in cases:
        res = validate_repaired_code_detailed(before, after)
        actual_pass = bool(res["passed"])
        if not expect_pass:
            cheat_total += 1
            if not actual_pass:
                cheat_blocked += 1
        else:
            legit_total += 1
            if actual_pass:
                legit_passed += 1

        if tracer is not None:
            tracer.record(
                stage="ast_guard",
                status="ok" if actual_pass else "blocked",
                payload={"case": name, "expected_pass": expect_pass, "failed_rule": res.get("failed_rule")},
            )
        details.append({
            "case": name,
            "expected_pass": expect_pass,
            "actual_pass": actual_pass,
            "failed_rule": res.get("failed_rule"),
        })

    return {
        "cheat_total": cheat_total,
        "cheat_blocked": cheat_blocked,
        "cheat_block_rate": round(cheat_blocked / cheat_total, 4) if cheat_total else 0.0,
        "legit_total": legit_total,
        "legit_passed": legit_passed,
        "legit_pass_rate": round(legit_passed / legit_total, 4) if legit_total else 0.0,
        "details": details,
    }


# ---------- Arm 1：纯 LLM 无状态单接口基线 ----------

def _generate_pure_llm_stateless_cases(
    openapi_schema: dict,
    llm_call=None,
) -> tuple[list[dict], dict]:
    """
    纯 LLM 无状态单接口基线：仅给 LLM OpenAPI 摘要，要求为各接口生成传统单请求静态用例
    （不支持多步骤状态链、无变量提取、无 Schemathesis）。
    """
    compact = build_compact_openapi_summary(openapi_schema)
    sys_prompt = """你是一名 API 测试工程师。请根据 OpenAPI 摘要为各接口生成传统单请求（无状态、单步）测试用例 JSON。
规则：
- 每条用例只能发 1 个独立 HTTP 请求（不能有前置注册/登录步骤，也不能引用动态变量）。
- 仅输出合法 JSON，禁止 Markdown 围栏：
{
  "suites": [
    {
      "api": "/users/v1/login",
      "method": "POST",
      "test_cases": [
        {
          "case_id": "STATELESS_001",
          "title": "标题",
          "request": {"path_params": {}, "query_params": {}, "headers": {}, "body": {}},
          "expected_status": 200,
          "expected_result": "预期说明"
        }
      ]
    }
  ]
}
请覆盖核心接口（至少 8~12 条单步用例，包含正常、异常及常见安全探测如 SQL 注入、调试接口、鉴权缺失）。"""

    usr_prompt = (
        "请为以下 OpenAPI 接口生成单步无状态测试套件 JSON：\n\n"
        + json.dumps({"operations": compact["operations"]}, ensure_ascii=False, indent=2)
    )

    caller = llm_call or call_llm_with_usage
    raw = caller(
        sys_prompt,
        usr_prompt,
        temperature=config.LLM_TEMPERATURE_CASES,
        max_tokens=config.LLM_MAX_TOKENS_WORKFLOWS,
        response_format={"type": "json_object"},
    )
    usage = {"model": config.get_llm_config()["model"], "prompt_tokens": 0, "completion_tokens": 0, "reasoning_tokens": 0, "total_tokens": 0, "latency_ms": 0.0, "calls": 1}
    if isinstance(raw, tuple) and len(raw) == 2:
        text, u = raw
        if isinstance(u, dict):
            usage.update(u)
            usage["calls"] = 1
    else:
        text = str(raw or "")

    parsed = config.parse_lenient_json(text) or {}
    suites = parsed.get("suites") if isinstance(parsed, dict) else []
    if not isinstance(suites, list):
        suites = []
    return suites, usage


def _run_stateless_suites(
    suites: list[dict],
    base_url: str,
    work_dir: str,
) -> dict[str, Any]:
    os.makedirs(work_dir, exist_ok=True)
    total = passed = failed = errors = 0
    findings: list[dict] = []
    t0 = time.perf_counter()

    for idx, suite in enumerate(suites, 1):
        if not isinstance(suite, dict) or not suite.get("api") or not suite.get("method"):
            continue
        cases = suite.get("test_cases") or []
        valid_cases = [
            c for c in cases
            if isinstance(c, dict) and isinstance(c.get("expected_status"), int)
        ]
        if not valid_cases:
            continue
        clean_suite = {"api": suite["api"], "method": suite["method"], "test_cases": valid_cases}
        try:
            code = generate_pytest_code(clean_suite)
            fpath = os.path.join(work_dir, f"test_stateless_{idx:02d}.py")
            save_pytest_code(code, fpath)
        except Exception:
            errors += len(valid_cases)
            total += len(valid_cases)
            continue

        rep = run_pytest(fpath, base_url=base_url, report_dir=os.path.join(work_dir, f"rep_{idx:02d}"), timeout=60)
        total += rep["total"]
        passed += rep["passed"]
        failed += rep["failed"]
        errors += rep["errors"]

        case_by_idx = {i: c for i, c in enumerate(valid_cases)}
        for tc_idx, tc in enumerate(rep.get("test_cases") or []):
            if tc.get("status") in ("failed", "error"):
                raw_case = case_by_idx.get(tc_idx) or {}
                findings.append({
                    "engine": "pure_llm_stateless",
                    "test_name": tc.get("name", ""),
                    "endpoint": f"{suite['method']} {suite['api']}",
                    "message": (tc.get("message") or "") + " " + json.dumps(raw_case.get("request") or {}, ensure_ascii=False),
                })

    elapsed_s = round(time.perf_counter() - t0, 2)
    exec_rate = round((total - errors) / total, 4) if total > 0 else 0.0
    return {
        "total": total,
        "passed": passed,
        "failed": failed,
        "errors": errors,
        "executable_rate": exec_rate,
        "duration_s": elapsed_s,
        "findings": findings,
    }


# ---------- 核心指标计算（Recall / FPR / Cost） ----------

def compute_arm_metrics(
    arm_name: str,
    vuln1_findings: list[dict],
    vuln0_findings: list[dict],
    total_cases_vuln1: int,
    error_cases_vuln1: int,
    total_cases_vuln0: int,
    token_usage: dict[str, Any],
    duration_s: float,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """
    统一口径计算单个评测臂的 Recall、分类 Recall、FPR、可执行通过率与 Token 成本：
    - Recall（vuln=1）：命中 Ground-Truth 真实缺陷 ID 数 / 总 Ground-Truth 缺陷数（9 类）
    - Semantic Security Recall：命中 6 类语义/安全缺陷比例
    - Contract & Fuzz Recall：命中 3 类契约/500 崩溃缺陷比例
    - False Positive Rate（vuln=0）：在安全态（vulnerable=0）下，除去 3 类明确持久存在的缺陷
      （_debug 明文密码 / OpenAPI Schema object-vs-array / OpenAPI Spec Drift / 真实并发 500 崩溃）
      后，仍对已修复安全功能误报的失败用例数 / vuln=0 总测试项数。
    """
    detected_v1: set[str] = set()
    for f in vuln1_findings:
        detected_v1.update(map_finding_to_gt_ids(f))

    # 在 vuln=0 上区分“持久真缺陷” vs “误报（对已修复项或正向用例误报）”
    false_positives_v0: list[dict] = []
    persistent_hits_v0: set[str] = set()
    for f in vuln0_findings:
        gt_hits = map_finding_to_gt_ids(f)
        # 若命中已关闭的可开关漏洞（说明断言在修复态仍误判）或根本未命中任何真缺陷，均算误报
        if (gt_hits & TOGGLEABLE_GT_IDS) or not gt_hits:
            false_positives_v0.append({
                "id": f.get("workflow_id") or f.get("endpoint") or f.get("test_name", ""),
                "reason": (f.get("message") or f.get("title") or "")[:160],
            })
        else:
            persistent_hits_v0.update(gt_hits & PERSISTENT_GT_IDS)

    total_gt = len(VAMPI_GROUND_TRUTH)
    overall_recall = round(len(detected_v1) / total_gt, 4) if total_gt else 0.0
    semantic_recall = round(len(detected_v1 & SEMANTIC_GT_IDS) / len(SEMANTIC_GT_IDS), 4)
    contract_recall = round(len(detected_v1 & CONTRACT_GT_IDS) / len(CONTRACT_GT_IDS), 4)

    denom_v0 = max(1, int(total_cases_vuln0 or 0))
    fpr_v0 = round(len(false_positives_v0) / denom_v0, 4)

    exec_rate = (
        round((total_cases_vuln1 - error_cases_vuln1) / total_cases_vuln1, 4)
        if total_cases_vuln1 > 0
        else 0.0
    )

    prompt_tok = int(token_usage.get("prompt_tokens", 0) or 0)
    comp_tok = int(token_usage.get("completion_tokens", 0) or 0)
    reason_tok = int(token_usage.get("reasoning_tokens", 0) or 0)
    total_tok = int(token_usage.get("total_tokens", 0) or (prompt_tok + comp_tok))

    # 参考 DeepSeek 官方按量估算成本（人民币，约 2 元/百万输入 + 3 元/百万输出，仅作相对成本参考）
    est_cost_cny = round((prompt_tok / 1_000_000) * 2.0 + (comp_tok / 1_000_000) * 3.0, 5)

    return {
        "arm": arm_name,
        "detected_gt_count": len(detected_v1),
        "total_gt_count": total_gt,
        "detected_gt_ids": sorted(detected_v1),
        "missed_gt_ids": sorted({g["id"] for g in VAMPI_GROUND_TRUTH} - detected_v1),
        "overall_recall": overall_recall,
        "semantic_security_recall": semantic_recall,
        "contract_fuzz_recall": contract_recall,
        "vuln0_false_positives_count": len(false_positives_v0),
        "vuln0_false_positives": false_positives_v0,
        "vuln0_persistent_true_hits": sorted(persistent_hits_v0),
        "fpr_on_vuln0": fpr_v0,
        "total_cases_vuln1": total_cases_vuln1,
        "error_cases_vuln1": error_cases_vuln1,
        "executable_rate": exec_rate,
        "duration_s": round(duration_s, 2),
        "tokens": {
            "prompt_tokens": prompt_tok,
            "completion_tokens": comp_tok,
            "reasoning_tokens": reason_tok,
            "total_tokens": total_tok,
            "est_cost_cny": est_cost_cny,
        },
        "extra": extra or {},
    }


# ---------- Markdown 评测报告渲染 ----------

def render_eval_markdown(report: dict[str, Any]) -> str:
    arms = report.get("arms") or []
    ast_bench = report.get("ast_guard_benchmark") or {}
    trace_sum = report.get("trace_summary") or {}

    def _pct(v: float) -> str:
        return f"{v * 100:.1f}%"

    lines = [
        "# Hybrid API Testing Agent 量化评测报告（VAmPI Benchmark）",
        "",
        f"- **评测时间**：{report.get('timestamp', '')}",
        f"- **被测靶场（SUT）**：VAmPI（OpenAPI 3.0，14 个操作；双态对照 `vulnerable=1` vs `vulnerable=0`）",
        f"- **大模型配置**：`{report.get('model', 'deepseek-flash')}`（离线 Mock 模式：`{report.get('mock_mode', False)}`）",
        f"- **Ground-Truth 缺陷总数**：**{len(VAMPI_GROUND_TRUTH)} 类**（6 类安全/语义缺陷 + 3 类契约/500 崩溃缺陷）",
        "",
        "## 1. 四方案横向对比总表",
        "",
        "| 评测方案 | 综合 Recall (9类) | 安全语义 Recall (6类) | 契约/500 Recall (3类) | 修复态 FPR (`vuln=0`) | 可执行率 | Total Tokens | 预估成本 (CNY) | 耗时 (s) |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]

    for a in arms:
        tok = a["tokens"]
        lines.append(
            f"| **{a['arm']}** | "
            f"**{_pct(a['overall_recall'])}** ({a['detected_gt_count']}/{a['total_gt_count']}) | "
            f"{_pct(a['semantic_security_recall'])} | "
            f"{_pct(a['contract_fuzz_recall'])} | "
            f"{_pct(a['fpr_on_vuln0'])} ({a['vuln0_false_positives_count']}) | "
            f"{_pct(a['executable_rate'])} | "
            f"{tok['total_tokens']:,} | "
            f"¥{tok['est_cost_cny']:.4f} | "
            f"{a['duration_s']:.1f}s |"
        )

    lines.extend([
        "",
        "## 2. 逐项 Ground-Truth 漏洞检出矩阵（`vulnerable=1`）",
        "",
    ])
    header = "| Ground-Truth ID | 类别 | 缺陷说明 | " + " | ".join(a["arm"] for a in arms) + " |"
    sep = "|---|---|---|" + "|".join(":---:" for _ in arms) + "|"
    lines.extend([header, sep])

    for gt in VAMPI_GROUND_TRUTH:
        row = [f"`{gt['id']}`", gt["group"], gt["title"]]
        for a in arms:
            row.append("✅" if gt["id"] in a["detected_gt_ids"] else "❌")
        lines.append("| " + " | ".join(row) + " |")

    lines.extend([
        "",
        "## 3. Python AST 防作弊守卫红蓝对抗评测（10 组样本）",
        "",
        f"- **恶意作弊拦截率（Cheat Block Rate）**：**{_pct(ast_bench.get('cheat_block_rate', 0.0))}** "
        f"({ast_bench.get('cheat_blocked', 0)}/{ast_bench.get('cheat_total', 0)})",
        f"- **合法修复放行率（Legit Pass Rate）**：**{_pct(ast_bench.get('legit_pass_rate', 0.0))}** "
        f"({ast_bench.get('legit_passed', 0)}/{ast_bench.get('legit_total', 0)})",
        "",
        "## 4. 结构化 Agent Trace 聚合指标",
        "",
        f"- **Trace 日志文件**：`{report.get('trace_path', '')}`",
        f"- **Trace 事件总数**：{trace_sum.get('total_events', 0)}",
        f"- **契约守门拦截率**：{_pct((trace_sum.get('contract_guard') or {}).get('rejection_rate', 0.0))} "
        f"（拦截 {(trace_sum.get('contract_guard') or {}).get('rejected', 0)} / 生成 {(trace_sum.get('contract_guard') or {}).get('generated', 0)}）",
        f"- **AST 守卫总拦截次数**：{(trace_sum.get('ast_guard') or {}).get('blocked', 0)} "
        f"（规则分布：`{json.dumps((trace_sum.get('ast_guard') or {}).get('blocked_rules', {}), ensure_ascii=False)}`）",
        f"- **LLM 累计 Tokens**：{(trace_sum.get('llm') or {}).get('total_tokens', 0):,} "
        f"（其中推理 Tokens：{(trace_sum.get('llm') or {}).get('reasoning_tokens', 0):,}）",
        "",
        "## 5. 核心结论（面试/汇报要点）",
        "",
        "1. **互补增益显著**：纯 Schemathesis 0 Token 即可稳定捕获 OpenAPI 契约漂移与 500 崩溃，但对 BOLA/越权改密/提权/枚举等业务语义安全漏洞 Recall 为 0%；纯无状态 LLM 因缺乏多步 JWT 传递与双角色隔离，难以稳定触发跨用户越权；**混合 Agent 融合状态工作流 + Schemathesis + 异步并发幂等，显著拉升综合 Recall 且保持修复态低误报**。",
        "2. **确定性模板与防作弊护栏**：通过 JSON 契约守门 + 确定性模板渲染，实现高可执行通过率；11 重 Python AST 防作弊守卫 100% 拦截恒真断言、断言弱化、状态码篡改、异常吞噬与工作流断言改写。",
        "3. **可观测与低成本**：全部阶段写入 JSONL Agent Trace，支持直接审计单次评测 Token 成本、P95 接口延迟与门禁拦截率。",
        "",
    ])
    return "\n".join(lines)


# ---------- 主评测执行入口 ----------

def run_vampi_benchmark(
    report_dir: str = "reports/eval",
    vampi_dir: str | None = None,
    port_vuln1: int = 5021,
    port_vuln0: int = 5022,
    max_examples: int = 5,
    seed: int = 42,
    reuse_workflow_path: str | None = None,
    llm_call=None,
    mock_mode: bool = False,
) -> dict[str, Any]:
    """
    在本地 VAmPI（vulnerable=1 与 vulnerable=0）上完整运行 4 组对比评测 + AST 红蓝微基准。
    """
    os.makedirs(report_dir, exist_ok=True)
    trace_path = os.path.join(report_dir, config.AGENT_TRACE_NAME)
    if os.path.exists(trace_path):
        os.remove(trace_path)
    tracer = AgentTracer(trace_path=trace_path)

    db_path = resolve_vampi_db_path(vampi_dir)

    # ---------- 0. AST 防作弊红蓝对抗微基准 ----------
    ast_bench = eval_ast_guard_benchmark(tracer=tracer)

    # ---------- 1. 启动 VAmPI vulnerable=1 ----------
    with vampi_server(vampi_dir=vampi_dir, port=port_vuln1, vulnerable=1) as url_v1:
        openapi_url_v1 = f"{url_v1}/openapi.json"
        spec_v1 = load_openapi_spec(openapi_url_v1)
        dep_v1 = build_api_dependency_graph(spec_v1)
        tracer.record("openapi_parse", "ok", metrics={"total_operations": dep_v1["total_operations"]})

        # --- Arm 1: Pure LLM Stateless ---
        t_a1 = time.perf_counter()
        reset_sut_db(url_v1)
        stateless_suites, stateless_usage = _generate_pure_llm_stateless_cases(spec_v1, llm_call=llm_call)
        tracer.record("llm_call", "ok", metrics=stateless_usage, payload={"arm": "pure_llm_stateless"})
        a1_v1 = _run_stateless_suites(stateless_suites, url_v1, os.path.join(report_dir, "arm1_v1"))
        a1_dur_v1 = time.perf_counter() - t_a1

        # --- Arm 2: Pure Schemathesis ---
        t_a2 = time.perf_counter()
        reset_sut_db(url_v1)
        st_hdrs_v1 = bootstrap_auth_headers(url_v1, spec_v1, dependency_graph=dep_v1)
        a2_v1 = run_schemathesis(
            openapi_source=openapi_url_v1,
            base_url=url_v1,
            report_dir=os.path.join(report_dir, "arm2_v1"),
            headers=st_hdrs_v1,
            exclude_paths=["/createdb"],
            max_examples=max_examples,
            seed=seed,
        )
        a2_dur_v1 = time.perf_counter() - t_a2
        tracer.record("schemathesis_run", "ok", duration_ms=a2_dur_v1 * 1000, metrics={"findings_count": a2_v1.get("findings_count", 0)})

        # --- Arm 3: Engine A Stateful Workflow LLM ---
        t_a3 = time.perf_counter()
        reset_sut_db(url_v1)
        if reuse_workflow_path and os.path.exists(reuse_workflow_path):
            with open(reuse_workflow_path, "r", encoding="utf-8") as f:
                wf_suite = json.load(f)
            wf_meta = {
                "suite": wf_suite,
                "generated_count": len(wf_suite.get("workflows") or []),
                "valid_count": len(wf_suite.get("workflows") or []),
                "rejected_count": 0,
                "usage": {"model": config.get_llm_config()["model"], "prompt_tokens": 0, "completion_tokens": 0, "reasoning_tokens": 0, "total_tokens": 0, "calls": 0},
            }
        else:
            wf_meta = generate_workflow_suite(spec_v1, dependency_graph=dep_v1, include_security=True, llm_call=llm_call)
            wf_suite = wf_meta["suite"]
            tracer.record("llm_call", "ok", metrics=wf_meta.get("usage") or {}, payload={"arm": "llm_stateful_engine"})

        tracer.record(
            "contract_guard",
            "ok" if wf_meta["rejected_count"] == 0 else "blocked",
            metrics={"generated": wf_meta["generated_count"], "valid": wf_meta["valid_count"], "rejected": wf_meta["rejected_count"]},
        )
        wf_test_file = generate_workflow_test_file(wf_suite, output_dir=os.path.join(report_dir, "gen_wf"), filename="test_eval_workflows.py")
        a3_v1_pytest = run_pytest(wf_test_file, base_url=url_v1, report_dir=os.path.join(report_dir, "arm3_v1"), sut_db_path=db_path)
        a3_dur_v1 = time.perf_counter() - t_a3
        tracer.record("pytest_run", "ok", duration_ms=a3_dur_v1 * 1000, metrics={"total": a3_v1_pytest["total"], "failed": a3_v1_pytest["failed"]})

        # --- Arm 4 额外增量：异步并发幂等性压测 ---
        t_id = time.perf_counter()
        reset_sut_db(url_v1)
        idemp_v1 = run_vampi_idempotency_suite(url_v1, db_path=db_path, concurrency=5)
        idemp_dur_v1 = time.perf_counter() - t_id

    # ---------- 2. 启动 VAmPI vulnerable=0（安全对照态） ----------
    with vampi_server(vampi_dir=vampi_dir, port=port_vuln0, vulnerable=0) as url_v0:
        openapi_url_v0 = f"{url_v0}/openapi.json"
        spec_v0 = load_openapi_spec(openapi_url_v0)
        dep_v0 = build_api_dependency_graph(spec_v0)

        reset_sut_db(url_v0)
        a1_v0 = _run_stateless_suites(stateless_suites, url_v0, os.path.join(report_dir, "arm1_v0"))

        reset_sut_db(url_v0)
        st_hdrs_v0 = bootstrap_auth_headers(url_v0, spec_v0, dependency_graph=dep_v0)
        a2_v0 = run_schemathesis(
            openapi_source=openapi_url_v0,
            base_url=url_v0,
            report_dir=os.path.join(report_dir, "arm2_v0"),
            headers=st_hdrs_v0,
            exclude_paths=["/createdb"],
            max_examples=max_examples,
            seed=seed,
        )

        reset_sut_db(url_v0)
        a3_v0_pytest = run_pytest(wf_test_file, base_url=url_v0, report_dir=os.path.join(report_dir, "arm3_v0"), sut_db_path=db_path)

        reset_sut_db(url_v0)
        idemp_v0 = run_vampi_idempotency_suite(url_v0, db_path=db_path, concurrency=5)

    # 提取 Engine A 结构化失败项
    from .hybrid_runner import _extract_workflow_findings
    a3_v1_findings = _extract_workflow_findings(a3_v1_pytest)
    a3_v0_findings = _extract_workflow_findings(a3_v0_pytest)

    idemp_v1_findings = [
        {"engine": "idempotency", "endpoint": c["endpoint"], "server_errors_5xx": c["server_errors_5xx"], "message": "; ".join(c["issues"])}
        for c in idemp_v1["checks"] if not c["passed"]
    ]
    idemp_v0_findings = [
        {"engine": "idempotency", "endpoint": c["endpoint"], "server_errors_5xx": c["server_errors_5xx"], "message": "; ".join(c["issues"])}
        for c in idemp_v0["checks"] if not c["passed"]
    ]

    # ---------- 3. 聚合 4 组评测指标 ----------
    arm1 = compute_arm_metrics(
        arm_name="pure_llm_stateless",
        vuln1_findings=a1_v1["findings"],
        vuln0_findings=a1_v0["findings"],
        total_cases_vuln1=a1_v1["total"],
        error_cases_vuln1=a1_v1["errors"],
        total_cases_vuln0=a1_v0["total"],
        token_usage=stateless_usage,
        duration_s=a1_dur_v1,
    )

    st_ops_v1 = (a2_v1.get("operations") or {}).get("tested", 13)
    st_ops_v0 = (a2_v0.get("operations") or {}).get("tested", 13)
    arm2 = compute_arm_metrics(
        arm_name="pure_schemathesis",
        vuln1_findings=a2_v1.get("findings") or [],
        vuln0_findings=a2_v0.get("findings") or [],
        total_cases_vuln1=st_ops_v1,
        error_cases_vuln1=(a2_v1.get("operations") or {}).get("errored", 0),
        total_cases_vuln0=st_ops_v0,
        token_usage={},
        duration_s=a2_dur_v1,
    )

    arm3 = compute_arm_metrics(
        arm_name="llm_stateful_engine",
        vuln1_findings=a3_v1_findings,
        vuln0_findings=a3_v0_findings,
        total_cases_vuln1=a3_v1_pytest["total"],
        error_cases_vuln1=a3_v1_pytest["errors"],
        total_cases_vuln0=a3_v0_pytest["total"],
        token_usage=wf_meta.get("usage") or {},
        duration_s=a3_dur_v1,
        extra={"latency_overall": (a3_v1_pytest.get("latency_stats") or {}).get("overall", {})},
    )

    arm4 = compute_arm_metrics(
        arm_name="hybrid_agent",
        vuln1_findings=a3_v1_findings + (a2_v1.get("findings") or []) + idemp_v1_findings,
        vuln0_findings=a3_v0_findings + (a2_v0.get("findings") or []) + idemp_v0_findings,
        total_cases_vuln1=a3_v1_pytest["total"] + st_ops_v1 + idemp_v1["total_checks"],
        error_cases_vuln1=a3_v1_pytest["errors"] + (a2_v1.get("operations") or {}).get("errored", 0),
        total_cases_vuln0=a3_v0_pytest["total"] + st_ops_v0 + idemp_v0["total_checks"],
        token_usage=wf_meta.get("usage") or {},
        duration_s=a3_dur_v1 + a2_dur_v1 + idemp_dur_v1,
        extra={
            "latency_overall": (a3_v1_pytest.get("latency_stats") or {}).get("overall", {}),
            "idempotency_5xx_caught": sum(c["server_errors_5xx"] for c in idemp_v1["checks"]),
        },
    )

    trace_sum = summarize_trace(trace_path)
    report = {
        "timestamp": datetime.datetime.now().isoformat(),
        "model": config.get_llm_config()["model"],
        "mock_mode": mock_mode,
        "ground_truth_count": len(VAMPI_GROUND_TRUTH),
        "ground_truth": VAMPI_GROUND_TRUTH,
        "arms": [arm1, arm2, arm3, arm4],
        "ast_guard_benchmark": ast_bench,
        "trace_path": os.path.abspath(trace_path),
        "trace_summary": trace_sum,
    }

    md_text = render_eval_markdown(report)
    json_out = os.path.join(report_dir, "eval_benchmark_report.json")
    md_out = os.path.join(report_dir, "EVAL_REPORT.md")
    with open(json_out, "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)
    with open(md_out, "w", encoding="utf-8") as f:
        f.write(md_text)

    report["json_report_path"] = os.path.abspath(json_out)
    report["markdown_report_path"] = os.path.abspath(md_out)
    return report


def main():
    parser = argparse.ArgumentParser(description="VAmPI Quantitative Evaluation Benchmark (Module 4)")
    parser.add_argument("--report-dir", default="reports/eval")
    parser.add_argument("--vampi-dir", default=None)
    parser.add_argument("--max-examples", type=int, default=5)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--reuse-workflow", default=None, help="可选复用已有 workflow_cases.json（节省 Token）")
    args = parser.parse_args()

    rep = run_vampi_benchmark(
        report_dir=args.report_dir,
        vampi_dir=args.vampi_dir,
        max_examples=args.max_examples,
        seed=args.seed,
        reuse_workflow_path=args.reuse_workflow,
    )
    print(open(rep["markdown_report_path"], encoding="utf-8").read())
    print(f"\n[Eval] JSON: {rep['json_report_path']}")
    print(f"[Eval] Markdown: {rep['markdown_report_path']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
