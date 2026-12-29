# -*- coding: utf-8 -*-
"""
Agent 编排器 - AI 测试流水线第五阶段（模块 2 升级版）

功能：
1. 编排受控的 Agent Repair Loop（支持 11 重 AST 防作弊校验 + 备份 + Unified Diff 审计 + JSONL Trace）
2. 为所有 api_defect 自动产出含一键复现 `curl` 命令的 Markdown + JSON 缺陷报告
3. 提供 triage_hybrid_report()：对模块 1 双引擎（Engine A 工作流 + Engine B Schemathesis）
   产物进行统一真假接口 Bug 归因与缺陷报告生成，严禁篡改真漏洞的测试断言。

严格限制：
- max_repair_attempts 默认 1，最多 2，禁止 while True 无限循环
- 每次修复留下备份 + audit.jsonl（含 Unified Diff）+ agent_trace.jsonl
- 只允许修改 generated_tests/ 下文件
- api_defect 绝不修复测试，只生成带复现 cURL 的 Bug Report
"""

import os
import json
import time
import datetime

from . import config
from .test_runner import run_pytest
from .failure_analyzer import analyze_failure, analyze_schemathesis_finding
from .safe_test_repair import (
    repair_test_code,
    validate_repaired_code_detailed,
    is_repair_allowed,
    apply_repair_to_file,
    compute_unified_diff,
)
from .trace_logger import AgentTracer


def _read_test_code(test_target: str) -> str:
    try:
        with open(test_target, "r", encoding="utf-8") as f:
            return f.read()
    except OSError:
        return ""


def _summary(report: dict) -> dict:
    return {
        "total": report.get("total", 0),
        "passed": report.get("passed", 0),
        "failed": report.get("failed", 0),
        "errors": report.get("errors", 0),
    }


def _write_bug_report(
    test_name: str,
    failure: dict,
    analysis: dict,
    test_case: dict | None,
    api_spec: dict | None,
    test_code: str,
    report_dir: str,
) -> str:
    """
    为 api_defect 生成 Markdown + JSON 缺陷报告（内置一键复现 cURL）。
    证据不充分时不写 "Confirmed API Defect"，写 "Potential API Defect"。
    """
    bug_dir = os.path.join(report_dir, "bug_reports")
    os.makedirs(bug_dir, exist_ok=True)
    safe_name = "".join(c if c.isalnum() else "-" for c in test_name).strip("-") or "defect"
    safe_name = safe_name[:80]
    ts = datetime.datetime.now().strftime("%Y%m%d")
    md_path = os.path.join(bug_dir, f"BUG-{safe_name}-{ts}.md")
    json_path = os.path.join(bug_dir, f"BUG-{safe_name}-{ts}.json")

    confidence = float(analysis.get("confidence", 0) or 0)
    attribution = analysis.get("attribution", "true_api_bug")
    if attribution == "spec_drift":
        title_prefix = "OpenAPI Spec Drift"
    elif confidence >= 0.85:
        title_prefix = "Confirmed API Defect"
    else:
        title_prefix = "Potential API Defect"

    curl_cmd = str(analysis.get("curl_command") or failure.get("curl_command") or "").strip()
    curl_section = f"```bash\n{curl_cmd}\n```" if curl_cmd else "_（未提取到直接请求 cURL）_"

    content = f"""# {title_prefix}: {test_name}

- **Date**: {datetime.datetime.now().isoformat()}
- **Category**: {analysis.get('category', 'unknown')}
- **Attribution**: `{attribution}`
- **Bug Type**: `{analysis.get('bug_type') or 'unspecified'}`
- **Severity**: `{analysis.get('severity') or 'medium'}`
- **Confidence**: {confidence}

## One-Click Repro (cURL)
{curl_section}

## API
```json
{json.dumps(api_spec or {}, ensure_ascii=False, indent=2)}
```

## Test Case
```json
{json.dumps(test_case or {}, ensure_ascii=False, indent=2)}
```

## Failure Message
{failure.get('message', '')}

## Traceback / Raw Evidence
```
{failure.get('traceback') or failure.get('response_preview') or ''}
```

## Agent Attribution Analysis
- **root_cause**: {analysis.get('root_cause', '')}
- **evidence**: {json.dumps(analysis.get('evidence', []), ensure_ascii=False)}
- **recommended_action**: {analysis.get('recommended_action', '')}

## Test Code Snapshot
```python
{test_code[:3000]}
```

> 本报告由 Hybrid API Testing Agent 自动归因生成；真接口缺陷严格禁止自动改写测试断言。
"""
    with open(md_path, "w", encoding="utf-8") as f:
        f.write(content)

    structured = {
        "title": f"{title_prefix}: {test_name}",
        "timestamp": datetime.datetime.now().isoformat(),
        "test_name": test_name,
        "category": analysis.get("category", "unknown"),
        "attribution": attribution,
        "bug_type": analysis.get("bug_type", ""),
        "severity": analysis.get("severity", "medium"),
        "confidence": confidence,
        "root_cause": analysis.get("root_cause", ""),
        "evidence": analysis.get("evidence", []),
        "recommended_action": analysis.get("recommended_action", ""),
        "curl_command": curl_cmd,
        "markdown_report": md_path,
    }
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(structured, f, ensure_ascii=False, indent=2)

    return md_path


def run_agent_loop(
    test_target: str,
    base_url: str | None = None,
    report_dir: str = config.REPORTS_DIR,
    api_spec: dict | None = None,
    test_cases: dict | None = None,
    max_repair_attempts: int = config.DEFAULT_REPAIR_ATTEMPTS,
    timeout: int = config.PYTEST_TIMEOUT,
    llm_call=None,
    tracer: AgentTracer | None = None,
    allure_dir: str | None = None,
) -> dict:
    """
    执行受控 Agent Repair Loop：
    run_pytest -> analyze_failure -> AST 防作弊守卫 -> backup & apply_repair -> rerun -> Report & Trace
    """
    max_repair_attempts = max(0, min(max_repair_attempts, config.MAX_REPAIR_ATTEMPTS))
    os.makedirs(report_dir, exist_ok=True)
    active_tracer = tracer or AgentTracer(report_dir=report_dir)

    failures_out = []
    bug_reports: list[str] = []
    ast_guard_events: list[dict] = []
    repair_attempts = 0

    # ---------- 1. 初次运行 ----------
    print(f"[Agent] 初次运行 pytest: {test_target}")
    t0 = time.perf_counter()
    initial = run_pytest(
        test_target,
        base_url=base_url,
        report_dir=report_dir,
        timeout=timeout,
        allure_dir=allure_dir,
    )
    initial_summary = _summary(initial)
    active_tracer.record(
        stage="pytest_run",
        status="ok" if (initial_summary["failed"] == 0 and initial_summary["errors"] == 0) else "failed",
        duration_ms=(time.perf_counter() - t0) * 1000,
        metrics=initial_summary,
        payload={"test_target": test_target, "phase": "initial"},
    )

    failing_cases = [
        tc for tc in initial.get("test_cases", [])
        if tc.get("status") in ("failed", "error")
    ]

    if (not failing_cases) or (
        initial_summary["failed"] == 0 and initial_summary["errors"] == 0
    ):
        result = {
            "initial_run": initial_summary,
            "failures": [],
            "rerun": None,
            "final_status": "passed" if initial.get("success") else "failed",
            "repair_attempts": 0,
            "bug_reports": [],
            "ast_guard_events": [],
            "trace_path": active_tracer.trace_path,
        }
        _save_agent_report(result, report_dir)
        return result

    # ---------- 2. 逐个分析失败并归因 ----------
    test_code = _read_test_code(test_target)
    repairable = []

    for tc in failing_cases:
        test_name = tc.get("name", "")
        case = test_cases.get(test_name) if isinstance(test_cases, dict) else None

        ta0 = time.perf_counter()
        analysis = analyze_failure(
            failure=tc,
            test_code=test_code,
            test_case=case,
            api_spec=api_spec,
            llm_call=llm_call,
            base_url=base_url,
        )
        active_tracer.record(
            stage="failure_analysis",
            status="ok",
            duration_ms=(time.perf_counter() - ta0) * 1000,
            metrics={"confidence": analysis.get("confidence", 0.0)},
            payload={
                "test": test_name,
                "category": analysis.get("category"),
                "attribution": analysis.get("attribution"),
                "bug_type": analysis.get("bug_type"),
                "repair_allowed": analysis.get("repair_allowed"),
                "has_curl": bool(analysis.get("curl_command")),
            },
        )

        allowed, _ = is_repair_allowed(analysis)

        bug_path = ""
        if analysis.get("category") == "api_defect":
            bug_path = _write_bug_report(
                test_name, tc, analysis, case, api_spec, test_code, report_dir
            )
            bug_reports.append(bug_path)
            active_tracer.record(
                stage="bug_report",
                status="ok",
                payload={
                    "test": test_name,
                    "attribution": analysis.get("attribution"),
                    "severity": analysis.get("severity"),
                    "bug_report": bug_path,
                    "curl_command": analysis.get("curl_command", ""),
                },
            )

        failures_out.append({
            "test": test_name,
            "analysis": {
                "category": analysis.get("category"),
                "attribution": analysis.get("attribution"),
                "bug_type": analysis.get("bug_type"),
                "severity": analysis.get("severity"),
                "confidence": analysis.get("confidence"),
                "root_cause": analysis.get("root_cause"),
                "repair_allowed": analysis.get("repair_allowed"),
                "curl_command": analysis.get("curl_command", ""),
            },
            "bug_report": bug_path,
            "repair_attempted": False,
            "repair_success": False,
        })

        if allowed:
            repairable.append((tc, analysis, case))

    # ---------- 3. 受控修复（AST 防作弊守卫） ----------
    rerun_summary = None
    final_status = "failed"

    if repairable and repair_attempts < max_repair_attempts:
        combined_analysis = dict(repairable[0][1])
        all_evidence = []
        all_root_causes = []
        for _f, a, _c in repairable:
            all_evidence.extend(a.get("evidence", []))
            all_root_causes.append(a.get("root_cause", ""))
        combined_analysis["evidence"] = list(dict.fromkeys(all_evidence))
        combined_analysis["root_cause"] = " || ".join(filter(None, all_root_causes))

        print(f"[Agent] 尝试修复测试代码（attempt {repair_attempts + 1}/{max_repair_attempts}）")
        tr0 = time.perf_counter()
        validation_report: dict = {}
        repaired_code = repair_test_code(
            original_code=test_code,
            analysis=combined_analysis,
            test_case=repairable[0][2],
            api_spec=api_spec,
            llm_call=llm_call,
            validation_report_out=validation_report,
        )

        if validation_report:
            ast_event = {
                "passed": bool(validation_report.get("passed")),
                "failed_rule": validation_report.get("failed_rule"),
                "reason": validation_report.get("reason", ""),
            }
            ast_guard_events.append(ast_event)
            active_tracer.record(
                stage="ast_guard",
                status="ok" if ast_event["passed"] else "blocked",
                duration_ms=(time.perf_counter() - tr0) * 1000,
                payload=ast_event,
            )

        if repaired_code is not None:
            detailed = validate_repaired_code_detailed(test_code, repaired_code)
            if detailed["passed"]:
                try:
                    diff_text = compute_unified_diff(
                        test_code, repaired_code, os.path.basename(test_target)
                    )
                    apply_repair_to_file(
                        original_path=test_target,
                        repaired_code=repaired_code,
                        analysis=combined_analysis,
                        attempt=repair_attempts + 1,
                    )
                    repair_attempts += 1
                    print(f"[Agent] 修复已写入并备份: {test_target}")

                    for entry in failures_out:
                        entry["repair_attempted"] = True

                    print("[Agent] 重新运行 pytest")
                    t_re = time.perf_counter()
                    rerun = run_pytest(
                        test_target,
                        base_url=base_url,
                        report_dir=report_dir,
                        timeout=timeout,
                        allure_dir=allure_dir,
                    )
                    rerun_summary = _summary(rerun)
                    active_tracer.record(
                        stage="pytest_run",
                        status="ok" if (rerun_summary["failed"] == 0 and rerun_summary["errors"] == 0) else "failed",
                        duration_ms=(time.perf_counter() - t_re) * 1000,
                        metrics=rerun_summary,
                        payload={"test_target": test_target, "phase": "rerun"},
                    )

                    rerun_failures = [
                        tc for tc in rerun.get("test_cases", [])
                        if tc.get("status") in ("failed", "error")
                    ]
                    if (
                        not rerun_failures
                        and rerun_summary["failed"] == 0
                        and rerun_summary["errors"] == 0
                    ):
                        final_status = "passed"
                        for entry in failures_out:
                            entry["repair_success"] = True
                    else:
                        final_status = "failed"

                    active_tracer.record(
                        stage="safe_repair",
                        status="repaired" if final_status == "passed" else "failed",
                        payload={
                            "test_target": test_target,
                            "attempt": repair_attempts,
                            "final_status": final_status,
                            "diff": diff_text[:4000],
                        },
                    )
                except Exception as e:
                    print(f"[Agent] 应用修复失败: {e}")
                    final_status = "failed"
                    active_tracer.record(
                        stage="safe_repair",
                        status="failed",
                        payload={"test_target": test_target, "error": str(e)},
                    )
            else:
                print(f"[Agent] 修复后安全验证失败: {detailed['reason']}")
                final_status = "failed"
        else:
            print("[Agent] repair_test_code 返回 None（准入不满足/LLM 失败/AST 防作弊拦截）")
            final_status = "failed"
    else:
        if not repairable:
            print("[Agent] 无可修复失败（均为非 test_code_error 或准入不满足），仅输出分析报告")
        else:
            print(f"[Agent] 已达 max_repair_attempts={max_repair_attempts}，停止修复")
        final_status = "failed"

    result = {
        "initial_run": initial_summary,
        "failures": failures_out,
        "rerun": rerun_summary,
        "final_status": final_status,
        "repair_attempts": repair_attempts,
        "bug_reports": bug_reports,
        "ast_guard_events": ast_guard_events,
        "trace_path": active_tracer.trace_path,
    }
    _save_agent_report(result, report_dir)
    return result


def triage_hybrid_report(
    hybrid_report: dict,
    report_dir: str = config.REPORTS_DIR,
    llm_call=None,
    tracer: AgentTracer | None = None,
) -> dict:
    """
    对模块 1 双引擎产物（hybrid_report）进行统一真假接口 Bug 归因与缺陷报告生成：
    - Engine A 失败用例 -> analyze_failure（区分真实安全/业务 Bug vs 测试代码错误 vs 测试数据错误）
    - Engine B Schemathesis 缺陷 -> analyze_schemathesis_finding（区分 5xx/Schema 违背 vs OpenAPI 规范漂移）
    - 为所有 api_defect 自动生成含一键复现 cURL 的 Markdown + JSON Bug Reports
    """
    os.makedirs(report_dir, exist_ok=True)
    active_tracer = tracer or AgentTracer(report_dir=report_dir)

    test_file = (hybrid_report.get("engine_a_workflow") or {}).get("test_file", "")
    test_code = _read_test_code(test_file) if test_file else ""
    base_url = hybrid_report.get("base_url")

    triaged_items: list[dict] = []
    bug_reports: list[str] = []
    counts = {
        "true_api_bug": 0,
        "spec_drift": 0,
        "test_code_bug": 0,
        "test_data_bug": 0,
        "environment_issue": 0,
        "inconclusive": 0,
    }

    # 1. Engine A 归因
    for f in (hybrid_report.get("engine_a_workflow") or {}).get("findings") or []:
        failure_obj = {
            "name": f.get("test_name") or f.get("workflow_id", "workflow"),
            "status": "failed",
            "message": f.get("message", ""),
            "traceback": f.get("message", ""),
            "curl_command": f.get("curl_command", ""),
        }
        analysis = analyze_failure(
            failure=failure_obj,
            test_code=test_code,
            test_case={"workflow_id": f.get("workflow_id"), "category": f.get("category"), "step": f.get("step")},
            api_spec={"base_url": base_url, "step": f.get("step")},
            llm_call=llm_call,
            base_url=base_url,
        )
        attr = analysis.get("attribution", "inconclusive")
        counts[attr] = counts.get(attr, 0) + 1

        bug_path = ""
        if analysis.get("category") == "api_defect":
            bug_path = _write_bug_report(
                test_name=f.get("workflow_id") or failure_obj["name"],
                failure=failure_obj,
                analysis=analysis,
                test_case={"workflow_id": f.get("workflow_id"), "category": f.get("category"), "step": f.get("step")},
                api_spec={"engine": "workflow_pytest", "base_url": base_url},
                test_code=test_code,
                report_dir=report_dir,
            )
            bug_reports.append(bug_path)
            active_tracer.record(
                stage="bug_report",
                status="ok",
                payload={
                    "engine": "workflow_pytest",
                    "id": f.get("workflow_id"),
                    "attribution": attr,
                    "bug_type": analysis.get("bug_type"),
                    "severity": analysis.get("severity"),
                    "bug_report": bug_path,
                    "curl_command": analysis.get("curl_command", ""),
                },
            )

        active_tracer.record(
            stage="failure_analysis",
            status="ok",
            metrics={"confidence": analysis.get("confidence", 0.0)},
            payload={
                "engine": "workflow_pytest",
                "id": f.get("workflow_id"),
                "category": analysis.get("category"),
                "attribution": attr,
                "bug_type": analysis.get("bug_type"),
            },
        )
        triaged_items.append({
            "engine": "workflow_pytest",
            "id": f.get("workflow_id"),
            "analysis": analysis,
            "bug_report": bug_path,
        })

    # 2. Engine B 归因
    for idx, f in enumerate((hybrid_report.get("engine_b_schemathesis") or {}).get("findings") or [], 1):
        analysis = analyze_schemathesis_finding(f)
        attr = analysis.get("attribution", "inconclusive")
        counts[attr] = counts.get(attr, 0) + 1

        bug_id = f"ST-{f.get('code') or idx}-{f.get('method', '')}-{f.get('path', '')}"
        bug_path = ""
        if analysis.get("category") == "api_defect":
            bug_path = _write_bug_report(
                test_name=bug_id,
                failure={
                    "message": f.get("message", f.get("title", "")),
                    "response_preview": f.get("response_preview", ""),
                    "curl_command": f.get("curl_command", ""),
                },
                analysis=analysis,
                test_case={"engine": "schemathesis", "code": f.get("code"), "type": f.get("type")},
                api_spec={"endpoint": f.get("endpoint"), "method": f.get("method"), "path": f.get("path")},
                test_code="# Generated by Schemathesis contract & fuzzing engine",
                report_dir=report_dir,
            )
            bug_reports.append(bug_path)
            active_tracer.record(
                stage="bug_report",
                status="ok",
                payload={
                    "engine": "schemathesis",
                    "id": bug_id,
                    "attribution": attr,
                    "bug_type": analysis.get("bug_type"),
                    "severity": analysis.get("severity"),
                    "bug_report": bug_path,
                    "curl_command": analysis.get("curl_command", ""),
                },
            )

        active_tracer.record(
            stage="failure_analysis",
            status="ok",
            metrics={"confidence": analysis.get("confidence", 0.0)},
            payload={
                "engine": "schemathesis",
                "id": bug_id,
                "category": analysis.get("category"),
                "attribution": attr,
                "bug_type": analysis.get("bug_type"),
            },
        )
        triaged_items.append({
            "engine": "schemathesis",
            "id": bug_id,
            "endpoint": f.get("endpoint", ""),
            "analysis": analysis,
            "bug_report": bug_path,
        })

    triage_report = {
        "timestamp": datetime.datetime.now().isoformat(),
        "base_url": base_url,
        "counts": counts,
        "total_triaged": len(triaged_items),
        "bug_reports_count": len(bug_reports),
        "bug_reports": bug_reports,
        "items": triaged_items,
        "trace_path": active_tracer.trace_path,
    }
    out_path = os.path.join(report_dir, config.TRIAGE_REPORT_NAME)
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(triage_report, f, ensure_ascii=False, indent=2)
    triage_report["triage_report_path"] = os.path.abspath(out_path)
    return triage_report


def _save_agent_report(result: dict, report_dir: str) -> str:
    os.makedirs(report_dir, exist_ok=True)
    path = os.path.join(report_dir, config.AGENT_REPORT_NAME)
    result["agent_report"] = path
    with open(path, "w", encoding="utf-8") as f:
        json.dump(result, f, ensure_ascii=False, indent=2)
    return path
