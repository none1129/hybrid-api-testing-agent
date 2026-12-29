# -*- coding: utf-8 -*-
"""
CI 质量门禁评估器（模块 3）

职责：
1. 读取 hybrid_report.json / triage_report.json / agent_trace.jsonl，按照可配置阈值执行质量门禁判定：
   - critical / high 级真接口缺陷（true_api_bug）数量校验（默认严格为 0）
   - OpenAPI 规范漂移（spec_drift）可选上限校验
   - 接口响应 P95 延迟可选 SLA 校验
   - 异步并发幂等性检查失败数可选校验
   - 汇总 AST 防作弊守卫拦截次数与自愈通过率（防止 CI 被假通过蒙蔽）
2. 渲染结构化 Markdown 门禁报告（直接写入 GitHub Actions `$GITHUB_STEP_SUMMARY`）。
3. CLI 入口按门禁结果返回退出码 `0`（通过）或 `1`（阻断合并）。
"""

import os
import json
import argparse
from typing import Any

from .trace_logger import summarize_trace


def evaluate_quality_gate(
    hybrid_report: dict[str, Any] | None = None,
    triage_report: dict[str, Any] | None = None,
    trace_summary: dict[str, Any] | None = None,
    max_critical_bugs: int = 0,
    max_high_bugs: int = 0,
    max_spec_drifts: int | None = None,
    max_p95_ms: float | None = None,
    max_idempotency_failures: int | None = None,
) -> dict[str, Any]:
    """
    评估 CI 质量门禁，返回结构化判定结果（含 passed / violations / metrics / markdown_summary）。
    """
    hybrid = hybrid_report or {}
    triage = triage_report or {}
    trace = trace_summary or (hybrid.get("trace") or {}).get("summary") or {}

    # 1. 统计各严重级别的 true_api_bug 与 spec_drift
    critical_bugs = 0
    high_bugs = 0
    medium_bugs = 0
    spec_drifts = 0
    bug_highlights: list[dict] = []

    items = triage.get("items") or []
    for item in items:
        analysis = item.get("analysis") or {}
        attr = analysis.get("attribution", "")
        sev = str(analysis.get("severity") or "medium").lower()
        if attr == "true_api_bug":
            if sev in ("blocker", "critical"):
                critical_bugs += 1
            elif sev == "high":
                high_bugs += 1
            else:
                medium_bugs += 1
            bug_highlights.append({
                "id": item.get("id", ""),
                "engine": item.get("engine", ""),
                "severity": sev,
                "bug_type": analysis.get("bug_type", ""),
                "root_cause": analysis.get("root_cause", ""),
                "curl_command": analysis.get("curl_command", ""),
            })
        elif attr == "spec_drift":
            spec_drifts += 1

    # 若未传 triage 明细，回退读取 hybrid_report.triage.counts
    if not items and isinstance(hybrid.get("triage"), dict):
        counts = hybrid["triage"].get("counts") or {}
        spec_drifts = int(counts.get("spec_drift", 0) or 0)

    # 2. 读取延迟 P95 与并发幂等失败数
    pt = (hybrid.get("engine_a_workflow") or {}).get("pytest") or {}
    lat_overall = (pt.get("latency_stats") or {}).get("overall") or {}
    p95_ms = float(lat_overall.get("p95_ms", 0.0) or 0.0)
    avg_ms = float(lat_overall.get("avg_ms", 0.0) or 0.0)

    idemp = hybrid.get("idempotency") or {}
    idemp_failed = int(idemp.get("failed_checks", 0) or 0) if idemp else 0

    # 3. 校验门禁规则
    violations: list[dict[str, Any]] = []

    if critical_bugs > max_critical_bugs:
        violations.append({
            "rule": "max_critical_bugs",
            "actual": critical_bugs,
            "threshold": max_critical_bugs,
            "message": f"检出 {critical_bugs} 个 Critical 级真接口缺陷（门禁阈值 <= {max_critical_bugs}）",
        })

    if high_bugs > max_high_bugs:
        violations.append({
            "rule": "max_high_bugs",
            "actual": high_bugs,
            "threshold": max_high_bugs,
            "message": f"检出 {high_bugs} 个 High 级真接口缺陷（门禁阈值 <= {max_high_bugs}）",
        })

    if max_spec_drifts is not None and spec_drifts > max_spec_drifts:
        violations.append({
            "rule": "max_spec_drifts",
            "actual": spec_drifts,
            "threshold": max_spec_drifts,
            "message": f"检出 {spec_drifts} 处 OpenAPI 规范漂移（门禁阈值 <= {max_spec_drifts}）",
        })

    if max_p95_ms is not None and p95_ms > max_p95_ms:
        violations.append({
            "rule": "max_p95_ms",
            "actual": p95_ms,
            "threshold": max_p95_ms,
            "message": f"接口响应 P95={p95_ms:.2f}ms 超过 SLA 阈值 {max_p95_ms:.2f}ms",
        })

    if max_idempotency_failures is not None and idemp_failed > max_idempotency_failures:
        violations.append({
            "rule": "max_idempotency_failures",
            "actual": idemp_failed,
            "threshold": max_idempotency_failures,
            "message": f"异步并发幂等校验失败 {idemp_failed} 项（门禁阈值 <= {max_idempotency_failures}）",
        })

    metrics = {
        "critical_bugs": critical_bugs,
        "high_bugs": high_bugs,
        "medium_bugs": medium_bugs,
        "spec_drifts": spec_drifts,
        "avg_latency_ms": avg_ms,
        "p95_latency_ms": p95_ms,
        "idempotency_failures": idemp_failed,
        "llm_total_tokens": (trace.get("llm") or {}).get("total_tokens", 0),
        "ast_guard_blocked": (trace.get("ast_guard") or {}).get("blocked", 0),
        "contract_guard_rejected": (trace.get("contract_guard") or {}).get("rejected", 0),
    }

    result = {
        "passed": len(violations) == 0,
        "status": "PASS" if len(violations) == 0 else "BLOCKED",
        "violations": violations,
        "metrics": metrics,
        "bug_highlights": bug_highlights[:10],
    }
    result["markdown_summary"] = render_gate_markdown(result)
    return result


def render_gate_markdown(gate_result: dict[str, Any]) -> str:
    """将门禁评估结果渲染为适用于 GitHub Actions Step Summary 的 Markdown 报告"""
    status = gate_result["status"]
    badge = "✅ PASS" if gate_result["passed"] else "❌ BLOCKED"
    m = gate_result["metrics"]

    lines = [
        f"## Hybrid API Testing Quality Gate: {badge}",
        "",
        "| 指标 | 实测值 |",
        "|---|---|",
        f"| Critical 真接口缺陷 | **{m['critical_bugs']}** |",
        f"| High 真接口缺陷 | **{m['high_bugs']}** |",
        f"| Medium 真接口缺陷 | {m['medium_bugs']} |",
        f"| OpenAPI 规范漂移 (spec_drift) | {m['spec_drifts']} |",
        f"| 接口响应 Avg / P95 (ms) | {m['avg_latency_ms']} / {m['p95_latency_ms']} |",
        f"| 并发幂等失败数 | {m['idempotency_failures']} |",
        f"| AST 防作弊守卫拦截次数 | {m['ast_guard_blocked']} |",
        f"| 契约守门拦截用例数 | {m['contract_guard_rejected']} |",
        f"| LLM Total Tokens | {m['llm_total_tokens']} |",
        "",
    ]

    if gate_result["violations"]:
        lines.append("### 门禁阻断原因")
        for v in gate_result["violations"]:
            lines.append(f"- **{v['rule']}**: {v['message']}")
        lines.append("")

    if gate_result["bug_highlights"]:
        lines.append("### 高危真接口缺陷摘要")
        for b in gate_result["bug_highlights"]:
            lines.append(
                f"- `[{b['severity'].upper()}]` **{b['id']}** ({b['engine']} / `{b['bug_type']}`): {b['root_cause']}"
            )
        lines.append("")

    return "\n".join(lines)


def evaluate_from_files(
    hybrid_report_path: str,
    triage_report_path: str | None = None,
    trace_path: str | None = None,
    **thresholds,
) -> dict[str, Any]:
    """从落盘报告文件加载并评估质量门禁"""
    with open(hybrid_report_path, "r", encoding="utf-8") as f:
        hybrid = json.load(f)

    triage = None
    t_path = triage_report_path or (hybrid.get("triage") or {}).get("triage_report_path")
    if t_path and os.path.exists(t_path):
        with open(t_path, "r", encoding="utf-8") as f:
            triage = json.load(f)

    trace_sum = None
    tr_path = trace_path or (hybrid.get("trace") or {}).get("trace_path")
    if tr_path and os.path.exists(tr_path):
        run_id = (hybrid.get("trace") or {}).get("run_id")
        trace_sum = summarize_trace(tr_path, run_id=run_id)

    return evaluate_quality_gate(
        hybrid_report=hybrid,
        triage_report=triage,
        trace_summary=trace_sum,
        **thresholds,
    )


def main():
    parser = argparse.ArgumentParser(description="Hybrid API Testing CI Quality Gate")
    parser.add_argument("--hybrid-report", required=True, help="hybrid_report.json 路径")
    parser.add_argument("--triage-report", default=None, help="可选 triage_report.json 路径")
    parser.add_argument("--trace-path", default=None, help="可选 agent_trace.jsonl 路径")
    parser.add_argument("--max-critical-bugs", type=int, default=0)
    parser.add_argument("--max-high-bugs", type=int, default=0)
    parser.add_argument("--max-spec-drifts", type=int, default=None)
    parser.add_argument("--max-p95-ms", type=float, default=None)
    parser.add_argument("--max-idempotency-failures", type=int, default=None)
    parser.add_argument("--summary-file", default=None, help="可选输出 Markdown 报告文件路径（或 $GITHUB_STEP_SUMMARY）")
    args = parser.parse_args()

    res = evaluate_from_files(
        hybrid_report_path=args.hybrid_report,
        triage_report_path=args.triage_report,
        trace_path=args.trace_path,
        max_critical_bugs=args.max_critical_bugs,
        max_high_bugs=args.max_high_bugs,
        max_spec_drifts=args.max_spec_drifts,
        max_p95_ms=args.max_p95_ms,
        max_idempotency_failures=args.max_idempotency_failures,
    )

    print(res["markdown_summary"])
    summary_target = args.summary_file or os.getenv("GITHUB_STEP_SUMMARY")
    if summary_target:
        with open(summary_target, "a", encoding="utf-8") as f:
            f.write("\n" + res["markdown_summary"] + "\n")

    return 0 if res["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
