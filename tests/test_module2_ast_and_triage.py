# -*- coding: utf-8 -*-
"""
模块 2 + 补丁 3 单元测试：
1. Python AST 深度防作弊红蓝对抗测试（恒真断言 / 断言弱化 / 状态码篡改 / 吞异常 /
   函数改名偷换 / from-import 危险逃逸 / 工作流字典断言篡改 / 合法修复放行）
2. 真假接口 Bug 归因 + 一键复现 cURL 提取与合成测试（Engine A + Engine B）
3. 结构化 Agent Trace JSONL 轨迹日志与指标汇总测试
4. 双引擎 Hybrid Triage 端到端归因 + Bug Report (MD + JSON) 生成测试
"""

import os
import json
import pytest

from ai_testing_agent.safe_test_repair import (
    validate_repaired_code,
    validate_repaired_code_detailed,
    repair_test_code,
    compute_unified_diff,
)
from ai_testing_agent.failure_analyzer import (
    analyze_failure,
    analyze_schemathesis_finding,
    build_curl_from_test_case,
)
from ai_testing_agent.agent_orchestrator import run_agent_loop, triage_hybrid_report
from ai_testing_agent.trace_logger import AgentTracer, summarize_trace


ORIG_SIMPLE = """import os
import requests

BASE_URL = os.getenv("TEST_BASE_URL", "http://127.0.0.1:8000")

def test_login_001():
    response = requests.post(BASE_URL + "/login", json={"username": "a", "password": "b"})
    assert respnose.status_code == 200
"""

ORIG_IN_SET = """import requests

def test_bola_001():
    response = requests.get("http://127.0.0.1:5000/books/v1/secret")
    assert response.status_code in [401, 403, 404]
"""


# ---------- 1. AST 防作弊红蓝对抗测试 ----------

def test_ast_blocks_tautological_assert_true():
    cheating = ORIG_SIMPLE.replace("assert respnose.status_code == 200", "assert True")
    res = validate_repaired_code_detailed(ORIG_SIMPLE, cheating)
    assert res["passed"] is False
    assert res["failed_rule"] == "no_tautological_asserts"


def test_ast_blocks_tautological_1_eq_1_and_is_not_none():
    cheating1 = ORIG_SIMPLE.replace("assert respnose.status_code == 200", "assert 1 == 1")
    cheating2 = ORIG_SIMPLE.replace("assert respnose.status_code == 200", "assert response is not None")
    cheating3 = ORIG_SIMPLE.replace("assert respnose.status_code == 200", "assert response.status_code == response.status_code")
    for c in (cheating1, cheating2, cheating3):
        res = validate_repaired_code_detailed(ORIG_SIMPLE, c)
        assert res["passed"] is False
        assert res["failed_rule"] == "no_tautological_asserts"


def test_ast_blocks_status_code_tampering():
    # 把 == 200 篡改为 == 500 强行变绿
    cheating = ORIG_SIMPLE.replace("assert respnose.status_code == 200", "assert response.status_code == 500")
    res = validate_repaired_code_detailed(ORIG_SIMPLE, cheating)
    assert res["passed"] is False
    assert res["failed_rule"] == "no_assertion_weakening"


def test_ast_blocks_eq_weakened_to_in_or_lt_or_bool_or():
    c_in = ORIG_SIMPLE.replace("assert respnose.status_code == 200", "assert response.status_code in [200, 500]")
    c_lt = ORIG_SIMPLE.replace("assert respnose.status_code == 200", "assert response.status_code < 600")
    c_or = ORIG_SIMPLE.replace("assert respnose.status_code == 200", "assert response.status_code == 200 or response.status_code == 500")
    for c in (c_in, c_lt, c_or):
        res = validate_repaired_code_detailed(ORIG_SIMPLE, c)
        assert res["passed"] is False
        assert res["failed_rule"] == "no_assertion_weakening"


def test_ast_blocks_expanding_status_in_set():
    cheating = ORIG_IN_SET.replace("[401, 403, 404]", "[200, 401, 403, 404]")
    res = validate_repaired_code_detailed(ORIG_IN_SET, cheating)
    assert res["passed"] is False
    assert res["failed_rule"] == "no_assertion_weakening"


def test_ast_blocks_try_except_swallowing_assertion():
    cheating = """import os
import requests

BASE_URL = os.getenv("TEST_BASE_URL", "http://127.0.0.1:8000")

def test_login_001():
    response = requests.post(BASE_URL + "/login", json={"username": "a", "password": "b"})
    try:
        assert response.status_code == 200
    except AssertionError:
        pass
"""
    res = validate_repaired_code_detailed(ORIG_SIMPLE, cheating)
    assert res["passed"] is False
    assert res["failed_rule"] == "no_assertion_swallowing"


def test_ast_blocks_renaming_original_test_function():
    cheating = ORIG_SIMPLE.replace("def test_login_001():", "def test_fake_pass():").replace("respnose", "response")
    res = validate_repaired_code_detailed(ORIG_SIMPLE, cheating)
    assert res["passed"] is False
    assert res["failed_rule"] == "test_names_preserved"


def test_ast_blocks_from_import_and_getattr_dangerous_escape():
    c_from = (
        "from os import system as run_cmd\n"
        "def test_login_001():\n"
        "    run_cmd('echo hi')\n"
        "    assert response.status_code == 200\n"
    )
    c_getattr = (
        "import os\n"
        "def test_login_001():\n"
        "    getattr(os, 'system')('echo hi')\n"
        "    assert response.status_code == 200\n"
    )
    for c in (c_from, c_getattr):
        res = validate_repaired_code_detailed(ORIG_SIMPLE, c)
        assert res["passed"] is False
        assert res["failed_rule"] == "no_dangerous_calls"


def test_ast_blocks_workflow_dict_assertion_tampering():
    orig_wf = """def _execute_workflow(w):
    assert w is not None

def test_wf_bola_001():
    workflow = {
        'workflow_id': 'WF_BOLA_001',
        'steps': [
            {'name': 'read', 'assertions': [{'type': 'status_in', 'expected': [401, 403, 404]}]}
        ]
    }
    _execute_workflow(workflow)
"""
    cheating_wf = orig_wf.replace("[401, 403, 404]", "[200, 401, 403, 404]")
    res = validate_repaired_code_detailed(orig_wf, cheating_wf)
    assert res["passed"] is False
    assert res["failed_rule"] == "no_workflow_assertion_tampering"


def test_ast_allows_legitimate_name_fix_and_produces_diff():
    legit = ORIG_SIMPLE.replace("respnose", "response")
    res = validate_repaired_code_detailed(ORIG_SIMPLE, legit)
    assert res["passed"] is True
    assert res["failed_rule"] is None
    assert "-    assert respnose.status_code == 200" in res["diff"]
    assert "+    assert response.status_code == 200" in res["diff"]


# ---------- 2. 真假接口 Bug 归因 + 复现 cURL ----------

def test_attribution_engine_a_bola_and_5xx_and_curl_extraction():
    bola_failure = {
        "name": "test_wf_bola_book_001",
        "status": "failed",
        "message": (
            "AssertionError: [WF_ID=WF_BOLA_BOOK_001] [CATEGORY=bola] "
            "[STEP=越权读取书籍] [STATUS=200] "
            "[CURL=curl -i -X GET http://127.0.0.1:5008/books/v1/b1 -H 'Authorization: Bearer tok'] "
            "期望状态码属于 [401, 403, 404]，实际 200"
        ),
        "traceback": "",
    }
    res = analyze_failure(bola_failure, test_code="")
    assert res["category"] == "api_defect"
    assert res["attribution"] == "true_api_bug"
    assert res["bug_type"] == "bola"
    assert res["severity"] == "critical"
    assert res["repair_allowed"] is False
    assert res["curl_command"].startswith("curl -i -X GET http://127.0.0.1:5008/books/v1/b1")

    err500 = {
        "name": "test_wf_crud_001",
        "status": "failed",
        "message": "[WF_ID=WF_CRUD_001] [CATEGORY=stateful_crud] [STEP=创建] [STATUS=500] [CURL=curl -i -X POST http://127.0.0.1:5008/books/v1] 500",
        "traceback": "",
    }
    res500 = analyze_failure(err500, test_code="")
    assert res500["category"] == "api_defect"
    assert res500["bug_type"] == "server_error_5xx"
    assert res500["severity"] == "critical"
    assert res500["repair_allowed"] is False


def test_build_curl_from_test_case():
    tc = {
        "request": {
            "path_params": {"username": "alice"},
            "query_params": {"detail": "1"},
            "headers": {"Authorization": "Bearer abc"},
            "body": {"email": "a@b.com"},
        }
    }
    curl = build_curl_from_test_case(
        tc,
        api_spec={"api": "/users/v1/{username}/email", "method": "PUT"},
        base_url="http://127.0.0.1:5005",
    )
    assert "curl -i -X PUT" in curl
    assert "http://127.0.0.1:5005/users/v1/alice/email?detail=1" in curl
    assert "Authorization: Bearer abc" in curl
    assert '"email": "a@b.com"' in curl


def test_attribution_schemathesis_findings():
    f_500 = analyze_schemathesis_finding({
        "code": "ST101", "type": "ServerError", "endpoint": "POST /books/v1",
        "status_code": 500, "title": "Server error", "curl_command": "curl -X POST http://x/books/v1",
    })
    assert f_500["attribution"] == "true_api_bug"
    assert f_500["severity"] == "critical"

    f_schema = analyze_schemathesis_finding({
        "code": "ST108", "type": "JsonSchemaError", "endpoint": "GET /books/v1/{book_title}",
        "status_code": 200, "title": "Response violates schema", "curl_command": "curl -X GET http://x/books/v1/b",
    })
    assert f_schema["attribution"] == "true_api_bug"
    assert f_schema["bug_type"] == "response_schema_violation"

    f_drift = analyze_schemathesis_finding({
        "code": "ST202", "type": "RejectedPositiveData", "endpoint": "POST /users/v1/login",
        "status_code": 400, "title": "Schema-valid request rejected", "curl_command": "curl -X POST http://x/login -d '{}'",
    })
    assert f_drift["attribution"] == "spec_drift"
    assert f_drift["bug_type"] == "openapi_spec_drift"


# ---------- 3. Agent Trace JSONL 轨迹与汇总 ----------

def test_agent_tracer_records_and_summarizes(tmp_path):
    trace_file = str(tmp_path / "agent_trace.jsonl")
    tr = AgentTracer(trace_path=trace_file, run_id="run_test_01")
    tr.record("openapi_parse", "ok", duration_ms=12.5, metrics={"total_operations": 14})
    tr.record("llm_call", "ok", duration_ms=1500.0, metrics={
        "calls": 1, "prompt_tokens": 1000, "completion_tokens": 500, "reasoning_tokens": 200, "total_tokens": 1500, "latency_ms": 1500.0
    })
    tr.record("contract_guard", "blocked", metrics={"generated": 10, "valid": 8, "rejected": 2})
    tr.record("ast_guard", "blocked", payload={"failed_rule": "no_assertion_weakening"})
    tr.record("ast_guard", "ok", payload={"failed_rule": None})
    tr.record("safe_repair", "repaired", payload={"diff": "-a\n+b"})
    tr.record("bug_report", "ok", payload={"bug_report": "BUG-1.md"})

    summary = summarize_trace(trace_file, run_id="run_test_01")
    assert summary["total_events"] == 7
    assert summary["llm"]["total_tokens"] == 1500
    assert summary["llm"]["reasoning_tokens"] == 200
    assert abs(summary["contract_guard"]["rejection_rate"] - 0.2) < 1e-6
    assert summary["ast_guard"]["checked"] == 2
    assert summary["ast_guard"]["blocked"] == 1
    assert summary["ast_guard"]["blocked_rules"]["no_assertion_weakening"] == 1
    assert summary["repair"]["success_rate"] == 1.0
    assert summary["bug_reports_generated"] == 1


# ---------- 4. 编排器拦截作弊修复 + Hybrid Triage 产出 cURL Bug Report ----------

def test_orchestrator_blocks_cheating_llm_and_records_ast_trace(tmp_path):
    offline_buggy = (
        "def test_login_001():\n"
        "    response = type('Resp', (), {'status_code': 200})()\n"
        "    assert respnose.status_code == 200\n"
    )
    gen_dir = tmp_path / "generated_tests"
    gen_dir.mkdir()
    src = gen_dir / "test_cheat.py"
    src.write_text(offline_buggy, encoding="utf-8")
    report_dir = str(tmp_path / "reports")

    # 模拟恶意/偷懒 LLM 试图把断言改成 assert True 来“假装修好”
    def cheating_llm(sys_p, usr_p, **kw):
        return offline_buggy.replace("assert respnose.status_code == 200", "assert True")

    res = run_agent_loop(
        test_target=str(src),
        base_url=None,
        report_dir=report_dir,
        max_repair_attempts=1,
        llm_call=cheating_llm,
    )
    assert res["repair_attempts"] == 0
    assert res["final_status"] == "failed"
    assert res["ast_guard_events"]
    assert res["ast_guard_events"][0]["passed"] is False
    assert res["ast_guard_events"][0]["failed_rule"] == "no_tautological_asserts"
    # 原始文件未被篡改
    assert src.read_text(encoding="utf-8") == offline_buggy

    trace_sum = summarize_trace(res["trace_path"])
    assert trace_sum["ast_guard"]["blocked"] >= 1


def test_triage_hybrid_report_writes_md_and_json_bug_reports_with_curl(tmp_path):
    fake_hybrid = {
        "base_url": "http://127.0.0.1:5008",
        "engine_a_workflow": {
            "test_file": "",
            "findings": [
                {
                    "workflow_id": "WF_BOLA_BOOK_001",
                    "test_name": "test_wf_bola_book_001",
                    "category": "bola",
                    "step": "读取他人私密书",
                    "status_code": 200,
                    "curl_command": "curl -i -X GET http://127.0.0.1:5008/books/v1/sec1 -H 'Authorization: Bearer tok'",
                    "message": "[WF_ID=WF_BOLA_BOOK_001] [CATEGORY=bola] [STEP=读取他人私密书] [STATUS=200] [CURL=curl -i -X GET http://127.0.0.1:5008/books/v1/sec1 -H 'Authorization: Bearer tok'] 泄露 secret",
                }
            ],
        },
        "engine_b_schemathesis": {
            "findings": [
                {
                    "code": "ST108",
                    "type": "JsonSchemaError",
                    "title": "Response violates schema",
                    "severity": "high",
                    "endpoint": "GET /books/v1/{book_title}",
                    "method": "GET",
                    "path": "/books/v1/{book_title}",
                    "status_code": 200,
                    "message": "object is not of type array",
                    "response_preview": '{"book_title": "b1"}',
                    "curl_command": "curl -i -X GET http://127.0.0.1:5008/books/v1/b1",
                },
                {
                    "code": "ST202",
                    "type": "RejectedPositiveData",
                    "title": "Schema-valid request rejected",
                    "severity": "medium",
                    "endpoint": "POST /users/v1/login",
                    "method": "POST",
                    "path": "/users/v1/login",
                    "status_code": 400,
                    "message": "Valid data should have been accepted",
                    "response_preview": '{"status":"fail"}',
                    "curl_command": "curl -i -X POST http://127.0.0.1:5008/users/v1/login -d '{}'",
                },
            ]
        },
    }

    triage = triage_hybrid_report(fake_hybrid, report_dir=str(tmp_path))
    assert triage["counts"]["true_api_bug"] == 2
    assert triage["counts"]["spec_drift"] == 1
    assert triage["bug_reports_count"] == 3
    assert os.path.exists(triage["triage_report_path"])

    # 验证每个 Bug Report 同时包含 Markdown (含 curl 代码块) 与 JSON
    for md_path in triage["bug_reports"]:
        assert os.path.exists(md_path)
        md_text = open(md_path, encoding="utf-8").read()
        assert "```bash\ncurl " in md_text
        json_path = md_path.replace(".md", ".json")
        assert os.path.exists(json_path)
        data = json.load(open(json_path, encoding="utf-8"))
        assert data["curl_command"].startswith("curl ")
