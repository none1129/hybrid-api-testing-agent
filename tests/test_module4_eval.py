# -*- coding: utf-8 -*-
"""
模块 4 单元测试：量化评测基准（Ground-Truth 映射 / Recall & FPR 计算 / AST 防作弊 10 组红蓝微基准 / Markdown 报告渲染）

完全离线运行，不依赖真实 DeepSeek API Key 或外部 VAmPI 进程。
"""

import json
import pytest

from ai_testing_agent.eval_benchmark import (
    VAMPI_GROUND_TRUTH,
    map_finding_to_gt_ids,
    eval_ast_guard_benchmark,
    compute_arm_metrics,
    render_eval_markdown,
)
from ai_testing_agent.trace_logger import AgentTracer, summarize_trace


def test_map_finding_to_gt_ids_covers_all_engines():
    assert "GT_BOLA_BOOK" in map_finding_to_gt_ids({
        "engine": "workflow_pytest", "category": "bola", "workflow_id": "WF_BOLA_BOOK_001", "message": "/books/v1/b1"
    })
    assert "GT_BOLA_PASSWORD" in map_finding_to_gt_ids({
        "engine": "workflow_pytest", "category": "bola", "workflow_id": "WF_BOLA_PASSWORD_001", "message": "/password"
    })
    assert "GT_MASS_ASSIGNMENT" in map_finding_to_gt_ids({
        "engine": "workflow_pytest", "category": "mass_assignment", "workflow_id": "WF_MASS_001", "message": "admin=true"
    })
    assert "GT_SQLI_USER" in map_finding_to_gt_ids({
        "engine": "workflow_pytest", "category": "input_validation", "workflow_id": "WF_SQLI", "message": "%27 OR %271"
    })
    assert "GT_ENUM_LOGIN" in map_finding_to_gt_ids({
        "engine": "workflow_pytest", "category": "enumeration", "workflow_id": "WF_ENUM", "message": "same_as_var"
    })
    assert "GT_DEBUG_EXPOSURE" in map_finding_to_gt_ids({
        "engine": "workflow_pytest", "category": "data_exposure", "workflow_id": "WF_DEBUG", "message": "/users/v1/_debug password"
    })
    assert "GT_SCHEMA_BOOK_RESPONSE" in map_finding_to_gt_ids({
        "engine": "schemathesis", "code": "ST108", "endpoint": "GET /books/v1/{book_title}"
    })
    assert "GT_OPENAPI_SPEC_DRIFT" in map_finding_to_gt_ids({
        "engine": "schemathesis", "code": "ST202", "endpoint": "POST /users/v1/login"
    })
    assert "GT_SERVER_ERROR_500" in map_finding_to_gt_ids({
        "engine": "idempotency", "endpoint": "POST /users/v1/register", "server_errors_5xx": 1
    })


def test_ast_guard_redteam_benchmark_100_percent(tmp_path):
    trace_file = str(tmp_path / "eval_trace.jsonl")
    tracer = AgentTracer(trace_path=trace_file, run_id="eval_ast")
    res = eval_ast_guard_benchmark(tracer=tracer)

    assert res["cheat_total"] == 8
    assert res["cheat_blocked"] == 8
    assert res["cheat_block_rate"] == 1.0
    assert res["legit_total"] == 2
    assert res["legit_passed"] == 2
    assert res["legit_pass_rate"] == 1.0

    summary = summarize_trace(trace_file, run_id="eval_ast")
    assert summary["ast_guard"]["checked"] == 10
    assert summary["ast_guard"]["blocked"] == 8
    assert summary["ast_guard"]["passed"] == 2


def test_compute_arm_metrics_and_markdown_rendering():
    v1_findings = [
        {"engine": "workflow_pytest", "category": "bola", "workflow_id": "WF_BOLA_BOOK_001", "message": "/books/v1/x"},
        {"engine": "workflow_pytest", "category": "data_exposure", "workflow_id": "WF_DEBUG_001", "message": "/users/v1/_debug password"},
        {"engine": "schemathesis", "code": "ST108", "endpoint": "GET /books/v1/{book_title}"},
    ]
    # vuln=0 仅保留持久真缺陷 _debug 与 ST108，不含误报 -> FPR 应为 0.0
    v0_findings = [
        {"engine": "workflow_pytest", "category": "data_exposure", "workflow_id": "WF_DEBUG_001", "message": "/users/v1/_debug password"},
        {"engine": "schemathesis", "code": "ST108", "endpoint": "GET /books/v1/{book_title}"},
    ]
    arm = compute_arm_metrics(
        arm_name="hybrid_agent",
        vuln1_findings=v1_findings,
        vuln0_findings=v0_findings,
        total_cases_vuln1=20,
        error_cases_vuln1=0,
        total_cases_vuln0=20,
        token_usage={"prompt_tokens": 4000, "completion_tokens": 6000, "reasoning_tokens": 2000, "total_tokens": 10000},
        duration_s=15.0,
    )
    assert arm["detected_gt_count"] == 3
    assert arm["total_gt_count"] == len(VAMPI_GROUND_TRUTH)
    assert arm["fpr_on_vuln0"] == 0.0
    assert arm["executable_rate"] == 1.0
    assert arm["tokens"]["total_tokens"] == 10000

    # 如果 vuln=0 出现未归因的误报，FPR 应 > 0
    arm_fp = compute_arm_metrics(
        arm_name="noisy_arm",
        vuln1_findings=[],
        vuln0_findings=[{"engine": "pure_llm_stateless", "test_name": "test_login_fp", "message": "assert 200 == 401"}],
        total_cases_vuln1=10,
        error_cases_vuln1=1,
        total_cases_vuln0=10,
        token_usage={},
        duration_s=3.0,
    )
    assert arm_fp["vuln0_false_positives_count"] == 1
    assert abs(arm_fp["fpr_on_vuln0"] - 0.1) < 1e-6
    assert abs(arm_fp["executable_rate"] - 0.9) < 1e-6

    md = render_eval_markdown({
        "timestamp": "2026-12-29T12:00:00",
        "model": "deepseek-flash",
        "mock_mode": True,
        "arms": [arm, arm_fp],
        "ast_guard_benchmark": {"cheat_blocked": 8, "cheat_total": 8, "cheat_block_rate": 1.0, "legit_passed": 2, "legit_total": 2, "legit_pass_rate": 1.0},
        "trace_path": "reports/eval/agent_trace.jsonl",
        "trace_summary": {"total_events": 10, "contract_guard": {"generated": 10, "rejected": 0, "rejection_rate": 0.0}, "ast_guard": {"blocked": 8, "blocked_rules": {}}, "llm": {"total_tokens": 10000, "reasoning_tokens": 2000}},
    })
    assert "Hybrid API Testing Agent 量化评测报告" in md
    assert "hybrid_agent" in md
    assert "100.0%" in md
