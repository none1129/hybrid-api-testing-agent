# -*- coding: utf-8 -*-
"""
模块 1 总编排器：双引擎混合 API 测试运行器（Engine A + Engine B + Unified Allure）

工作流：
1. Stage 1：加载 OpenAPI 规范（文件或 URL）并构建接口鉴权拓扑与资源依赖图
2. Engine A（状态依赖与安全语义引擎）：
   - DeepSeek + RAG 生成多步有状态 & OWASP 安全工作流
   - 确定性契约守门校验（validate_workflow_suite）
   - 确定性 Pytest + Httpx + Allure 代码生成 + compile()
   - 执行 pytest 并写入共享 allure-results/
3. Engine B（Schemathesis 契约与模糊测试引擎）：
   - 自动引导获取有效 Bearer JWT Token
   - 自动排除 /createdb 等数据库重置接口
   - 运行 Schemathesis 模糊测试并将原生结果写入同一 allure-results/
4. 聚合输出统一 hybrid_report.json（含双引擎缺陷明细、去重汇总、Token 消耗与 Allure 目录）。
"""

import os
import re
import time
import json
import shutil
import argparse
import datetime

from . import config
from .api_schema_parser import load_openapi_spec, build_api_dependency_graph
from .workflow_case_generator import generate_workflow_suite
from .workflow_code_generator import generate_workflow_test_file
from .test_runner import run_pytest
from .schemathesis_engine import bootstrap_auth_headers, run_schemathesis
from .sut_manager import vampi_server, reset_sut_db
from .trace_logger import AgentTracer, summarize_trace
from .agent_orchestrator import triage_hybrid_report
from .db_verifier import resolve_vampi_db_path
from .idempotency_tester import run_vampi_idempotency_suite
from .git_diff_analyzer import analyze_git_diff_impact


_TAG_RE = re.compile(r"\[(WF_ID|CATEGORY|STEP|STATUS|CURL)=([^\]]+)\]")


def _extract_workflow_findings(pytest_report: dict) -> list[dict]:
    """从 Engine A 的 pytest 报告中提取结构化失败项（含 workflow_id / category / curl）"""
    findings = []
    for tc in pytest_report.get("test_cases") or []:
        if tc.get("status") not in ("failed", "error"):
            continue
        blob = (tc.get("message") or "") + "\n" + (tc.get("traceback") or "")
        tags = dict(_TAG_RE.findall(blob))
        findings.append({
            "engine": "workflow_pytest",
            "test_name": tc.get("name", ""),
            "workflow_id": tags.get("WF_ID", tc.get("name", "")),
            "category": tags.get("CATEGORY", "unknown"),
            "step": tags.get("STEP", ""),
            "status_code": int(tags["STATUS"]) if tags.get("STATUS", "").isdigit() else None,
            "curl_command": tags.get("CURL", ""),
            "message": (tc.get("message") or "").strip()[:500],
        })
    return findings


def merge_hybrid_reports(
    openapi_source: str,
    base_url: str,
    dependency_graph: dict,
    engine_a_meta: dict | None,
    engine_a_pytest: dict | None,
    engine_b_result: dict | None,
    allure_dir: str,
) -> dict:
    """合并 Engine A 与 Engine B 结果为统一的 Hybrid Report JSON"""
    a_findings = _extract_workflow_findings(engine_a_pytest) if engine_a_pytest else []
    b_findings = list((engine_b_result or {}).get("findings") or [])

    allure_files = 0
    if allure_dir and os.path.isdir(allure_dir):
        allure_files = len([f for f in os.listdir(allure_dir) if f.endswith("-result.json")])

    return {
        "timestamp": datetime.datetime.now().isoformat(),
        "openapi_source": openapi_source,
        "base_url": base_url,
        "api_summary": {
            "title": dependency_graph.get("title", ""),
            "total_operations": dependency_graph.get("total_operations", 0),
            "protected_endpoints": len(dependency_graph.get("protected_endpoints") or []),
            "resource_chains": len(dependency_graph.get("resource_chains") or []),
        },
        "engine_a_workflow": {
            "enabled": engine_a_pytest is not None,
            "generated_workflows": (engine_a_meta or {}).get("generated_count", 0),
            "valid_workflows": (engine_a_meta or {}).get("valid_count", 0),
            "rejected_workflows": (engine_a_meta or {}).get("rejected_workflows", []),
            "llm_usage": (engine_a_meta or {}).get("usage", {}),
            "test_file": (engine_a_meta or {}).get("test_file", ""),
            "pytest": {
                "total": (engine_a_pytest or {}).get("total", 0),
                "passed": (engine_a_pytest or {}).get("passed", 0),
                "failed": (engine_a_pytest or {}).get("failed", 0),
                "errors": (engine_a_pytest or {}).get("errors", 0),
                "duration": (engine_a_pytest or {}).get("duration", 0.0),
                "workers": (engine_a_pytest or {}).get("workers"),
                "latency_stats": (engine_a_pytest or {}).get("latency_stats", {}),
            } if engine_a_pytest else None,
            "findings_count": len(a_findings),
            "findings": a_findings,
        },
        "engine_b_schemathesis": {
            "enabled": engine_b_result is not None,
            "success": (engine_b_result or {}).get("success", False) if engine_b_result else False,
            "auth_bootstrapped": (engine_b_result or {}).get("auth_bootstrapped", False) if engine_b_result else False,
            "running_time": (engine_b_result or {}).get("running_time", 0.0) if engine_b_result else 0.0,
            "operations": (engine_b_result or {}).get("operations", {}) if engine_b_result else {},
            "test_cases": (engine_b_result or {}).get("test_cases", {}) if engine_b_result else {},
            "findings_count": len(b_findings),
            "findings": b_findings,
            "error": (engine_b_result or {}).get("error") if engine_b_result else None,
        },
        "summary": {
            "total_findings": len(a_findings) + len(b_findings),
            "engine_a_findings": len(a_findings),
            "engine_b_findings": len(b_findings),
            "allure_results_dir": os.path.abspath(allure_dir) if allure_dir else "",
            "allure_result_files": allure_files,
        },
    }


def _try_load_rag_context(dep_graph: dict) -> tuple[str, bool]:
    """尝试从本地 Chroma RAG 检索测试规范上下文，失败则安全降级"""
    try:
        from .test_case_generator import load_vectorstore, retrieve_context
        vs = load_vectorstore()
        query = (
            f"{dep_graph.get('title', 'REST API')} 接口测试、状态依赖、鉴权越权、参数校验、边界值测试规范"
        )
        ctx, _ = retrieve_context(vs, query, top_k=3)
        return ctx, True
    except Exception:
        return "", False


def run_hybrid_pipeline(
    openapi_source: str,
    base_url: str,
    engines: str = "both",
    report_dir: str = config.REPORTS_DIR,
    allure_dir: str | None = None,
    generated_dir: str = config.GENERATED_TESTS_DIR,
    clean_allure: bool = True,
    use_rag: bool = True,
    workflow_suite_override: dict | None = None,
    llm_call=None,
    max_examples: int = 5,
    seed: int = 42,
    schemathesis_phases: tuple[str, ...] = ("examples", "coverage", "fuzzing"),
    reset_before_each_engine: bool = True,
    run_triage: bool = True,
    tracer: AgentTracer | None = None,
    workers: str | int | None = None,
    sut_db_path: str | None = None,
    run_idempotency: bool = False,
    idempotency_concurrency: int = 5,
    include_paths: list[str] | None = None,
) -> dict:
    """
    执行双引擎混合 API 测试流水线，返回 unified hybrid report dict 并持久化到 report_dir/hybrid_report.json。
    同步写入结构化 Agent Trace JSONL（agent_trace.jsonl）及可选真假 Bug 归因报告（triage_report.json）。
    """
    os.makedirs(report_dir, exist_ok=True)
    active_tracer = tracer or AgentTracer(report_dir=report_dir)
    target_allure = allure_dir or os.path.join(report_dir, "allure-results")
    if clean_allure and os.path.isdir(target_allure):
        shutil.rmtree(target_allure, ignore_errors=True)
    os.makedirs(target_allure, exist_ok=True)

    # Stage 1: 加载 OpenAPI 与依赖图
    t_s1 = time.perf_counter()
    openapi_schema = load_openapi_spec(openapi_source)
    dep_graph = build_api_dependency_graph(openapi_schema)
    active_tracer.record(
        stage="openapi_parse",
        status="ok",
        duration_ms=(time.perf_counter() - t_s1) * 1000,
        metrics={
            "total_operations": dep_graph.get("total_operations", 0),
            "protected_endpoints": len(dep_graph.get("protected_endpoints") or []),
            "resource_chains": len(dep_graph.get("resource_chains") or []),
        },
        payload={"openapi_source": openapi_source, "title": dep_graph.get("title", "")},
    )
    reset_eps = dep_graph.get("reset_endpoints") or []

    def _maybe_reset():
        if reset_before_each_engine and reset_eps:
            ep = reset_eps[0]
            reset_sut_db(base_url, ep["path"], ep["method"])

    engine_a_meta = None
    engine_a_pytest = None
    engine_b_result = None

    # Engine A: 多接口状态依赖 + 安全语义 Pytest
    if engines in ("both", "workflow"):
        _maybe_reset()
        if workflow_suite_override is not None:
            from .workflow_case_generator import validate_workflow_suite
            cleaned, rejected = validate_workflow_suite(workflow_suite_override, openapi_schema)
            if include_paths:
                inc_set = set(include_paths)
                cleaned["workflows"] = [
                    wf for wf in cleaned["workflows"]
                    if any(
                        (s.get("openapi_route") or s.get("path")) in inc_set
                        for s in wf.get("steps") or []
                    )
                ]
            engine_a_meta = {
                "suite": cleaned,
                "rejected_workflows": rejected,
                "usage": {},
                "generated_count": len(workflow_suite_override.get("workflows") or []),
                "valid_count": len(cleaned["workflows"]),
                "rejected_count": len(rejected),
            }
        else:
            t_rag = time.perf_counter()
            rag_ctx, rag_used = _try_load_rag_context(dep_graph) if use_rag else ("", False)
            active_tracer.record(
                stage="rag_retrieve",
                status="ok" if rag_used else "skipped",
                duration_ms=(time.perf_counter() - t_rag) * 1000,
                metrics={"context_chars": len(rag_ctx)},
                payload={"rag_used": rag_used},
            )
            t_gen = time.perf_counter()
            engine_a_meta = generate_workflow_suite(
                openapi_schema=openapi_schema,
                dependency_graph=dep_graph,
                rag_context=rag_ctx,
                include_security=True,
                llm_call=llm_call,
                include_paths=include_paths,
            )
            engine_a_meta["rag_used"] = rag_used
            usage = engine_a_meta.get("usage") or {}
            active_tracer.record(
                stage="llm_call",
                status="ok" if engine_a_meta["generated_count"] > 0 else "failed",
                duration_ms=(time.perf_counter() - t_gen) * 1000,
                metrics=usage,
                payload={"purpose": "workflow_generation", "generated_count": engine_a_meta["generated_count"]},
            )

        active_tracer.record(
            stage="contract_guard",
            status="ok" if engine_a_meta["rejected_count"] == 0 else "blocked",
            metrics={
                "generated": engine_a_meta["generated_count"],
                "valid": engine_a_meta["valid_count"],
                "rejected": engine_a_meta["rejected_count"],
            },
            payload={"rejected_workflows": engine_a_meta.get("rejected_workflows", [])},
        )

        # 保存生成的 Workflow Suite JSON
        wf_json_path = os.path.join(report_dir, config.WORKFLOW_CASES_NAME)
        with open(wf_json_path, "w", encoding="utf-8") as f:
            json.dump(engine_a_meta["suite"], f, ensure_ascii=False, indent=2)

        if engine_a_meta["valid_count"] > 0:
            t_cg = time.perf_counter()
            test_file = generate_workflow_test_file(
                engine_a_meta["suite"],
                output_dir=generated_dir,
            )
            engine_a_meta["test_file"] = test_file
            active_tracer.record(
                stage="codegen",
                status="ok",
                duration_ms=(time.perf_counter() - t_cg) * 1000,
                metrics={"workflows": engine_a_meta["valid_count"]},
                payload={"test_file": test_file},
            )
            t_pt = time.perf_counter()
            engine_a_pytest = run_pytest(
                test_target=test_file,
                base_url=base_url,
                report_dir=report_dir,
                timeout=config.PYTEST_TIMEOUT,
                allure_dir=target_allure,
                workers=workers,
                sut_db_path=sut_db_path,
            )
            active_tracer.record(
                stage="pytest_run",
                status="ok" if (engine_a_pytest["failed"] == 0 and engine_a_pytest["errors"] == 0) else "failed",
                duration_ms=(time.perf_counter() - t_pt) * 1000,
                metrics={
                    "total": engine_a_pytest["total"],
                    "passed": engine_a_pytest["passed"],
                    "failed": engine_a_pytest["failed"],
                    "errors": engine_a_pytest["errors"],
                    "latency_overall": (engine_a_pytest.get("latency_stats") or {}).get("overall", {}),
                },
                payload={"test_file": test_file, "engine": "workflow_pytest", "workers": workers},
            )
        else:
            engine_a_pytest = {
                "success": False,
                "total": 0, "passed": 0, "failed": 0, "errors": 0, "duration": 0.0,
                "test_cases": [],
                "error": "无通过契约校验的有效工作流用例",
            }

    # Engine B: Schemathesis 契约与模糊测试
    if engines in ("both", "schemathesis"):
        _maybe_reset()
        t_st = time.perf_counter()
        auth_headers = bootstrap_auth_headers(base_url, openapi_schema, dependency_graph=dep_graph)
        exclude_paths = [ep["path"] for ep in reset_eps]
        engine_b_result = run_schemathesis(
            openapi_source=openapi_source,
            base_url=base_url,
            report_dir=report_dir,
            allure_dir=target_allure,
            headers=auth_headers,
            exclude_paths=exclude_paths,
            include_paths=include_paths,
            max_examples=max_examples,
            seed=seed,
            phases=schemathesis_phases,
        )
        active_tracer.record(
            stage="schemathesis_run",
            status="ok" if engine_b_result.get("success") else "failed",
            duration_ms=(time.perf_counter() - t_st) * 1000,
            metrics={
                "findings_count": engine_b_result.get("findings_count", 0),
                "generated_cases": (engine_b_result.get("test_cases") or {}).get("generated", 0),
            },
            payload={"auth_bootstrapped": engine_b_result.get("auth_bootstrapped", False)},
        )

    hybrid_report = merge_hybrid_reports(
        openapi_source=openapi_source,
        base_url=base_url,
        dependency_graph=dep_graph,
        engine_a_meta=engine_a_meta,
        engine_a_pytest=engine_a_pytest,
        engine_b_result=engine_b_result,
        allure_dir=target_allure,
    )
    hybrid_report["scope_filter"] = {
        "targeted": bool(include_paths),
        "include_paths": list(include_paths or []),
    }

    if run_idempotency:
        _maybe_reset()
        t_id = time.perf_counter()
        idemp_res = run_vampi_idempotency_suite(
            base_url=base_url,
            db_path=sut_db_path,
            concurrency=idempotency_concurrency,
        )
        hybrid_report["idempotency"] = idemp_res
        active_tracer.record(
            stage="idempotency_check",
            status="ok" if idemp_res["failed_checks"] == 0 else "failed",
            duration_ms=(time.perf_counter() - t_id) * 1000,
            metrics={
                "total_checks": idemp_res["total_checks"],
                "passed_checks": idemp_res["passed_checks"],
                "failed_checks": idemp_res["failed_checks"],
            },
            payload={"run_tag": idemp_res["run_tag"]},
        )

    if run_triage:
        triage = triage_hybrid_report(
            hybrid_report=hybrid_report,
            report_dir=report_dir,
            llm_call=llm_call,
            tracer=active_tracer,
        )
        hybrid_report["triage"] = {
            "counts": triage["counts"],
            "bug_reports_count": triage["bug_reports_count"],
            "triage_report_path": triage["triage_report_path"],
        }

    hybrid_report["trace"] = {
        "run_id": active_tracer.run_id,
        "trace_path": active_tracer.trace_path,
        "summary": summarize_trace(active_tracer.trace_path, run_id=active_tracer.run_id),
    }

    out_path = os.path.join(report_dir, config.HYBRID_REPORT_NAME)
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(hybrid_report, f, ensure_ascii=False, indent=2)
    hybrid_report["report_path"] = os.path.abspath(out_path)
    return hybrid_report


def main():
    parser = argparse.ArgumentParser(description="Hybrid API Testing Agent (Engine A + Engine B + Allure)")
    parser.add_argument("--openapi", help="OpenAPI 文件路径或 URL（使用 --vampi 时可省略）")
    parser.add_argument("--base-url", help="被测服务地址（使用 --vampi 时自动填充）")
    parser.add_argument("--vampi", action="store_true", help="自动拉起本地 VAmPI 靶场进行测试")
    parser.add_argument("--vampi-dir", default=None, help="VAmPI 本地目录（默认自动定位相邻 VAmPI 目录）")
    parser.add_argument("--vulnerable", type=int, choices=[0, 1], default=1, help="VAmPI 漏洞开关 (1=开启, 0=关闭)")
    parser.add_argument("--port", type=int, default=config.DEFAULT_VAMPI_PORT, help="VAmPI 监听端口")
    parser.add_argument("--engines", choices=["both", "workflow", "schemathesis"], default="both")
    parser.add_argument("--max-examples", type=int, default=5, help="Schemathesis 每接口最大 fuzz 样本数")
    parser.add_argument("--seed", type=int, default=42, help="Schemathesis 随机种子")
    parser.add_argument("--report-dir", default=config.REPORTS_DIR)
    parser.add_argument("--no-rag", action="store_true", help="跳过本地 RAG 检索")
    parser.add_argument("--workers", default=None, help="pytest-xdist 并发数（如 auto 或 4）")
    parser.add_argument("--sut-db", default=None, help="被测 SQLite 数据库路径（用于落库校验与自动清理）")
    parser.add_argument("--idempotency", action="store_true", help="开启异步并发写接口幂等性检测")
    parser.add_argument("--include-path", action="append", default=None, help="定向测试的 OpenAPI 路径（可多次指定）")
    parser.add_argument("--git-diff-repo", default=None, help="启用 Git Diff 精准触发：指定被测代码 Git 仓库目录")
    parser.add_argument("--base-ref", default="HEAD~1", help="Git Diff 基准分支/提交")
    parser.add_argument("--head-ref", default="HEAD", help="Git Diff 目标分支/提交")
    args = parser.parse_args()

    def _resolve_include_paths(openapi_src: str) -> list[str] | None:
        paths = list(args.include_path or [])
        if args.git_diff_repo:
            diff_res = analyze_git_diff_impact(
                openapi_source=openapi_src,
                repo_path=args.git_diff_repo,
                base_ref=args.base_ref,
                head_ref=args.head_ref,
            )
            print(
                f"[GitDiff] 变更接口 {len(diff_res['direct_changed_endpoints'])}/"
                f"{diff_res['total_operations']}（缩减 {diff_res['scope_reduction_pct']}%）: "
                f"{diff_res['direct_changed_endpoints']}"
            )
            paths.extend(diff_res["include_paths"])
        return sorted(set(paths)) if paths else None

    if args.vampi:
        with vampi_server(vampi_dir=args.vampi_dir, port=args.port, vulnerable=args.vulnerable) as base_url:
            openapi_src = args.openapi or f"{base_url}/openapi.json"
            sut_db = args.sut_db or resolve_vampi_db_path(args.vampi_dir)
            inc_paths = _resolve_include_paths(openapi_src)
            print(f"[Hybrid] VAmPI 就绪: {base_url} (vulnerable={args.vulnerable})")
            report = run_hybrid_pipeline(
                openapi_source=openapi_src,
                base_url=base_url,
                engines=args.engines,
                report_dir=args.report_dir,
                use_rag=not args.no_rag,
                max_examples=args.max_examples,
                seed=args.seed,
                workers=args.workers,
                sut_db_path=sut_db,
                run_idempotency=args.idempotency,
                include_paths=inc_paths,
            )
    else:
        if not args.openapi or not args.base_url:
            parser.error("非 --vampi 模式必须同时提供 --openapi 与 --base-url")
        inc_paths = _resolve_include_paths(args.openapi)
        report = run_hybrid_pipeline(
            openapi_source=args.openapi,
            base_url=args.base_url,
            engines=args.engines,
            report_dir=args.report_dir,
            use_rag=not args.no_rag,
            max_examples=args.max_examples,
            seed=args.seed,
            workers=args.workers,
            sut_db_path=args.sut_db,
            run_idempotency=args.idempotency,
            include_paths=inc_paths,
        )

    print("\n========== Hybrid Testing Summary ==========")
    print(f"API          : {report['api_summary']['title']} ({report['api_summary']['total_operations']} ops)")
    print(f"Engine A     : pytest={report['engine_a_workflow']['pytest']} | findings={report['summary']['engine_a_findings']}")
    print(f"Engine B     : findings={report['summary']['engine_b_findings']} | auth={report['engine_b_schemathesis']['auth_bootstrapped']}")
    print(f"Allure Dir   : {report['summary']['allure_results_dir']} ({report['summary']['allure_result_files']} result files)")
    print(f"Hybrid Report: {report['report_path']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
