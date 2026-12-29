# -*- coding: utf-8 -*-
"""
结构化 Agent Trace 轨迹日志记录器（补丁 3）

将流水线全链路节点落盘为 append-only JSONL（reports/agent_trace.jsonl）：
- openapi_parse：OpenAPI 解析与依赖图构建
- rag_retrieve：RAG 检索命中规范片段
- llm_call：DeepSeek 模型调用耗时、Prompt/Completion/Reasoning Token 统计
- contract_guard：确定性契约守门拦截条目
- codegen：确定性 Pytest 模板生成与编译校验
- pytest_run：Pytest 执行统计与失败明细
- schemathesis_run：Schemathesis 模糊测试结果
- failure_analysis：真假接口 Bug 归因结论
- ast_guard：Python AST 防作弊静态校验判定与拦截原因
- safe_repair：自愈前后 Unified Diff 与备份审计
- bug_report：自动生成的复现 cURL 缺陷报告

供模块 4 eval_benchmark.py 直接读取计算工具调用成功率、幻觉拦截率、自愈通过率、平均延迟与成本。
"""

import os
import json
import uuid
import datetime
from typing import Any

from . import config


class AgentTracer:
    """轻量级结构化 JSONL 轨迹日志记录器"""

    def __init__(
        self,
        trace_path: str | None = None,
        run_id: str | None = None,
        report_dir: str = config.REPORTS_DIR,
    ):
        self.run_id = run_id or uuid.uuid4().hex[:12]
        self.trace_path = os.path.abspath(
            trace_path or os.path.join(report_dir, config.AGENT_TRACE_NAME)
        )
        self._events: list[dict] = []

    def record(
        self,
        stage: str,
        status: str = "ok",
        duration_ms: float = 0.0,
        metrics: dict[str, Any] | None = None,
        payload: dict[str, Any] | None = None,
    ) -> dict:
        entry = {
            "run_id": self.run_id,
            "timestamp": datetime.datetime.now().isoformat(),
            "stage": str(stage),
            "status": str(status),
            "duration_ms": round(float(duration_ms or 0.0), 2),
            "metrics": metrics or {},
            "payload": payload or {},
        }
        self._events.append(entry)
        parent = os.path.dirname(self.trace_path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(self.trace_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
        return entry

    @property
    def events(self) -> list[dict]:
        return list(self._events)


def load_trace_events(trace_path: str, run_id: str | None = None) -> list[dict]:
    """读取 JSONL Trace 日志（可按 run_id 过滤）"""
    if not trace_path or not os.path.exists(trace_path):
        return []
    events = []
    with open(trace_path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(item, dict):
                continue
            if run_id and item.get("run_id") != run_id:
                continue
            events.append(item)
    return events


def summarize_trace(trace_path: str, run_id: str | None = None) -> dict:
    """
    从结构化 JSONL Trace 中聚合关键评测指标：
    - Token 消耗（prompt / completion / reasoning / total）与平均 LLM 延迟
    - 契约守门拦截率（幻觉/非法用例拦截数）
    - AST 防作弊守卫拦截次数与拦截规则分布
    - 自愈尝试次数与成功次数
    - Bug Report 生成数
    """
    events = load_trace_events(trace_path, run_id=run_id)
    summary = {
        "run_id": run_id or "all",
        "total_events": len(events),
        "stages": [],
        "llm": {
            "calls": 0,
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "reasoning_tokens": 0,
            "total_tokens": 0,
            "total_latency_ms": 0.0,
            "avg_latency_ms": 0.0,
        },
        "contract_guard": {
            "generated": 0,
            "valid": 0,
            "rejected": 0,
            "rejection_rate": 0.0,
        },
        "ast_guard": {
            "checked": 0,
            "passed": 0,
            "blocked": 0,
            "blocked_rules": {},
        },
        "repair": {
            "attempted": 0,
            "succeeded": 0,
            "success_rate": 0.0,
        },
        "bug_reports_generated": 0,
    }

    seen_stages = []
    for ev in events:
        stage = ev.get("stage", "")
        status = ev.get("status", "")
        metrics = ev.get("metrics") or {}
        payload = ev.get("payload") or {}
        if stage and stage not in seen_stages:
            seen_stages.append(stage)

        if stage == "llm_call":
            calls = int(metrics.get("calls", 1) or 1)
            summary["llm"]["calls"] += calls
            summary["llm"]["prompt_tokens"] += int(metrics.get("prompt_tokens", 0) or 0)
            summary["llm"]["completion_tokens"] += int(metrics.get("completion_tokens", 0) or 0)
            summary["llm"]["reasoning_tokens"] += int(metrics.get("reasoning_tokens", 0) or 0)
            summary["llm"]["total_tokens"] += int(metrics.get("total_tokens", 0) or 0)
            summary["llm"]["total_latency_ms"] += float(
                metrics.get("latency_ms", ev.get("duration_ms", 0.0)) or 0.0
            )
        elif stage == "contract_guard":
            summary["contract_guard"]["generated"] += int(metrics.get("generated", 0) or 0)
            summary["contract_guard"]["valid"] += int(metrics.get("valid", 0) or 0)
            summary["contract_guard"]["rejected"] += int(metrics.get("rejected", 0) or 0)
        elif stage == "ast_guard":
            summary["ast_guard"]["checked"] += 1
            if status == "ok":
                summary["ast_guard"]["passed"] += 1
            else:
                summary["ast_guard"]["blocked"] += 1
                rule = str(payload.get("failed_rule") or "unknown")
                summary["ast_guard"]["blocked_rules"][rule] = (
                    summary["ast_guard"]["blocked_rules"].get(rule, 0) + 1
                )
        elif stage == "safe_repair":
            summary["repair"]["attempted"] += 1
            if status == "repaired":
                summary["repair"]["succeeded"] += 1
        elif stage == "bug_report":
            summary["bug_reports_generated"] += 1

    summary["stages"] = seen_stages
    if summary["llm"]["calls"] > 0:
        summary["llm"]["total_latency_ms"] = round(summary["llm"]["total_latency_ms"], 2)
        summary["llm"]["avg_latency_ms"] = round(
            summary["llm"]["total_latency_ms"] / summary["llm"]["calls"], 2
        )
    cg_gen = summary["contract_guard"]["generated"]
    if cg_gen > 0:
        summary["contract_guard"]["rejection_rate"] = round(
            summary["contract_guard"]["rejected"] / cg_gen, 4
        )
    rep_att = summary["repair"]["attempted"]
    if rep_att > 0:
        summary["repair"]["success_rate"] = round(
            summary["repair"]["succeeded"] / rep_att, 4
        )

    return summary
