# -*- coding: utf-8 -*-
"""
AI 原生双入口：FastMCP Server（模块 3）

将 Hybrid API Testing Agent 的全部核心能力以标准 Model Context Protocol (MCP) 工具暴露给
Cursor / Claude Desktop / Windsurf / IDE Agent 直接调用：

Tools:
1. analyze_openapi_dependencies  - 解析 OpenAPI 规范并构建鉴权拓扑与资源依赖图
2. detect_changed_endpoints      - 基于 Git Diff 精准识别受影响的 API 端点与前置依赖链
3. run_hybrid_api_tests          - 执行双引擎混合测试（状态工作流 + Schemathesis + Allure + Bug 归因）
4. run_idempotency_audit         - 发起 httpx.AsyncClient 异步并发重复提交幂等与竞态检查
5. triage_and_repair_test        - 运行 AST 11 重防作弊自愈闭环与真假 Bug 归因
6. evaluate_quality_gate         - 对测试报告执行 CI 质量门禁校验并输出 Markdown 摘要
7. get_agent_trace_summary       - 聚合结构化 JSONL Trace 指标（Token / 耗时 / 守卫拦截率）

Resources:
- agent://status                 - 当前 Agent 运行环境与工具能力状态摘要

运行方式：
    python -m ai_testing_agent.mcp_server
    python -m ai_testing_agent.mcp_server --transport streamable-http --port 8766
"""

import os
import argparse
from typing import Any

from fastmcp import FastMCP

from . import config
from .api_schema_parser import load_openapi_spec, build_api_dependency_graph
from .git_diff_analyzer import analyze_git_diff_impact
from .hybrid_runner import run_hybrid_pipeline
from .idempotency_tester import run_concurrent_idempotency_check_async
from .agent_orchestrator import run_agent_loop
from .ci_quality_gate import evaluate_from_files
from .trace_logger import summarize_trace


mcp = FastMCP(
    name="hybrid-api-testing-agent",
    instructions=(
        "Hybrid API Testing Agent MCP Server：提供 OpenAPI 依赖分析、Git Diff 变更接口精准触发、"
        "双引擎（状态工作流 + Schemathesis）自动化测试、AST 防作弊自愈、并发幂等压测、"
        "CI 质量门禁评估与 Agent Trace 指标查询。"
    ),
)


@mcp.resource("agent://status")
def agent_status() -> dict[str, Any]:
    """返回 Hybrid API Testing Agent 当前配置状态（绝不泄露 API Key）"""
    llm_cfg = config.get_llm_config()
    return {
        "name": "hybrid-api-testing-agent",
        "llm_configured": config.has_llm_api_key(),
        "llm_model": llm_cfg["model"],
        "llm_base_url": llm_cfg["base_url"],
        "default_reports_dir": config.REPORTS_DIR,
        "repair_confidence_threshold": config.REPAIR_CONFIDENCE_THRESHOLD,
        "max_repair_attempts": config.MAX_REPAIR_ATTEMPTS,
    }


@mcp.tool()
def analyze_openapi_dependencies(openapi_source: str) -> dict[str, Any]:
    """
    解析本地 YAML/JSON 文件或 HTTP URL 的 OpenAPI 规范，返回接口总数、鉴权方案、受保护端点与资源依赖链。
    """
    spec = load_openapi_spec(openapi_source)
    return build_api_dependency_graph(spec)


@mcp.tool()
def detect_changed_endpoints(
    repo_path: str,
    openapi_source: str,
    base_ref: str = "HEAD~1",
    head_ref: str = "HEAD",
    diff_text: str | None = None,
) -> dict[str, Any]:
    """
    解析指定仓库的 Git Diff（或直接传入 diff_text），精准映射受影响的 OpenAPI 接口与前置依赖链，
    返回 include_paths 与回归范围缩减比例（scope_reduction_pct）。
    """
    return analyze_git_diff_impact(
        openapi_source=openapi_source,
        repo_path=repo_path,
        base_ref=base_ref,
        head_ref=head_ref,
        diff_text=diff_text,
    )


@mcp.tool()
def run_hybrid_api_tests(
    openapi_source: str,
    base_url: str,
    engines: str = "both",
    include_paths: list[str] | None = None,
    max_examples: int = 5,
    seed: int = 42,
    workers: str | None = None,
    sut_db_path: str | None = None,
    run_idempotency: bool = False,
    use_rag: bool = True,
    report_dir: str = "reports/mcp_run",
) -> dict[str, Any]:
    """
    执行双引擎混合 API 测试（Engine A 状态安全工作流 + Engine B Schemathesis 模糊测试 + Allure + Bug 归因 + Trace）。
    支持通过 include_paths 仅对 Git Diff 变更接口做精准增量回归。
    """
    report = run_hybrid_pipeline(
        openapi_source=openapi_source,
        base_url=base_url,
        engines=engines,
        report_dir=report_dir,
        use_rag=use_rag,
        max_examples=max_examples,
        seed=seed,
        workers=workers,
        sut_db_path=sut_db_path,
        run_idempotency=run_idempotency,
        include_paths=include_paths,
    )
    return {
        "api_summary": report.get("api_summary"),
        "scope_filter": report.get("scope_filter"),
        "summary": report.get("summary"),
        "triage": report.get("triage"),
        "trace": report.get("trace"),
        "report_path": report.get("report_path"),
    }


@mcp.tool()
async def run_idempotency_audit(
    base_url: str,
    method: str,
    path: str,
    payload: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    concurrency: int = 5,
    db_path: str | None = None,
    db_table: str | None = None,
    db_where: dict[str, Any] | None = None,
    cleanup_run_id: str | None = None,
) -> dict[str, Any]:
    """
    使用 httpx.AsyncClient 并发重复提交同一写接口请求，检测并发竞态 5xx 崩溃、重复写入缺陷与 P95 延迟。
    """
    return await run_concurrent_idempotency_check_async(
        base_url=base_url,
        method=method,
        path=path,
        payload=payload,
        headers=headers,
        concurrency=concurrency,
        db_path=db_path,
        db_table=db_table,
        db_where=db_where,
        cleanup_run_id=cleanup_run_id,
    )


@mcp.tool()
def triage_and_repair_test(
    test_target: str,
    base_url: str | None = None,
    max_repair_attempts: int = 1,
    report_dir: str = "reports/mcp_repair",
) -> dict[str, Any]:
    """
    对指定 generated_tests/ 下的测试文件运行失败分析、11 重 AST 防作弊自愈闭环与带复现 cURL 的 Bug 归因。
    """
    return run_agent_loop(
        test_target=test_target,
        base_url=base_url,
        report_dir=report_dir,
        max_repair_attempts=max_repair_attempts,
    )


@mcp.tool()
def evaluate_quality_gate(
    hybrid_report_path: str,
    max_critical_bugs: int = 0,
    max_high_bugs: int = 0,
    max_spec_drifts: int | None = None,
    max_p95_ms: float | None = None,
    max_idempotency_failures: int | None = None,
) -> dict[str, Any]:
    """
    按 CI 质量门禁规则评估 hybrid_report.json，返回 PASS/BLOCKED 状态、违背项与 Markdown 汇总报告。
    """
    return evaluate_from_files(
        hybrid_report_path=hybrid_report_path,
        max_critical_bugs=max_critical_bugs,
        max_high_bugs=max_high_bugs,
        max_spec_drifts=max_spec_drifts,
        max_p95_ms=max_p95_ms,
        max_idempotency_failures=max_idempotency_failures,
    )


@mcp.tool()
def get_agent_trace_summary(
    trace_path: str = "reports/agent_trace.jsonl",
    run_id: str | None = None,
) -> dict[str, Any]:
    """
    汇总结构化 Agent Trace JSONL 轨迹指标（Token 消耗、平均延迟、契约拦截率、AST 防作弊拦截分布与自愈率）。
    """
    return summarize_trace(trace_path=trace_path, run_id=run_id)


def main():
    parser = argparse.ArgumentParser(description="Hybrid API Testing Agent FastMCP Server")
    parser.add_argument(
        "--transport",
        choices=["stdio", "sse", "streamable-http"],
        default="stdio",
        help="MCP 传输协议（默认 stdio，适配 Cursor / Claude Desktop）",
    )
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8766)
    args = parser.parse_args()

    if args.transport == "stdio":
        mcp.run(transport="stdio")
    else:
        mcp.run(transport=args.transport, host=args.host, port=args.port)


if __name__ == "__main__":
    main()
