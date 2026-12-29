# -*- coding: utf-8 -*-
"""
Engine A（Stage 3 升级版）：多接口有状态工作流确定性 Pytest + Httpx + Allure 代码生成器

设计原则：
1. 100% 确定性 Python 模板渲染，绝不让 LLM 直接编写可执行测试代码，消除语法/导入错误。
2. 生成代码基于 httpx.Client + pytest + allure-pytest：
   - 支持跨步骤变量插值（{{run_id}} 与前置步骤 extract 变量）
   - 路径参数自动 URL 编码（安全支持含空格/引号的负向输入验证用例）
   - 每个步骤自动记录 Allure Step，并附带请求详情、响应详情与可一键复现的 curl 命令
   - 断言失败信息附带结构化元数据（[WF_ID] [CATEGORY] [STEP] [CURL]），直接支撑模块 2 Bug 归因
3. 落盘前强制 compile() 编译校验。
"""

import os
import re
from pprint import pformat


_RUNTIME_PREAMBLE = '''# -*- coding: utf-8 -*-
"""
Auto-generated Stateful & Security API Workflow Test Suite (Engine A)
Generated deterministically from validated Workflow JSON. Do not hand-edit blindly.
"""

import os
import re
import json
import time
import uuid
import shlex
from urllib.parse import quote, urlencode

import allure
import httpx
import pytest

try:
    from ai_testing_agent.db_verifier import SQLiteDBVerifier
except Exception:  # pragma: no cover
    SQLiteDBVerifier = None


BASE_URL = os.getenv("TEST_BASE_URL", "http://127.0.0.1:8000")
_VAR_RE = re.compile(r"\\{\\{\\s*([a-zA-Z_][a-zA-Z0-9_]*)\\s*\\}\\}")

_SEVERITY_MAP = {
    "blocker": allure.severity_level.BLOCKER,
    "critical": allure.severity_level.CRITICAL,
    "normal": allure.severity_level.NORMAL,
    "minor": allure.severity_level.MINOR,
    "trivial": allure.severity_level.TRIVIAL,
}


def _render_value(value, ctx):
    """递归将字符串/字典/列表中的 {{var}} 替换为上下文实际值"""
    if isinstance(value, str):
        def _repl(match):
            key = match.group(1)
            if key not in ctx:
                raise KeyError(f"工作流上下文缺少变量: {key}")
            return str(ctx[key])
        return _VAR_RE.sub(_repl, value)
    if isinstance(value, dict):
        return {_render_value(k, ctx): _render_value(v, ctx) for k, v in value.items()}
    if isinstance(value, list):
        return [_render_value(item, ctx) for item in value]
    return value


def _build_url(path_template, path_params, ctx):
    path = _render_value(path_template, ctx)
    rendered_pp = _render_value(path_params or {}, ctx)
    for k, v in rendered_pp.items():
        path = path.replace("{" + str(k) + "}", quote(str(v), safe=""))
    return BASE_URL.rstrip("/") + "/" + path.lstrip("/")


def _extract_json_path(data, expr):
    """按点分路径（支持数组下标如 users.0.username）提取 JSON 字段"""
    cur = data
    for part in str(expr).split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        elif isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
            cur = cur[int(part)]
        else:
            return False, None
    return True, cur


def _format_curl(method, url, headers=None, query_params=None, body=None):
    """生成可直接粘贴复现的 curl 命令"""
    full_url = url
    if query_params:
        sep = "&" if "?" in full_url else "?"
        full_url = full_url + sep + urlencode(query_params, doseq=True)
    parts = ["curl", "-i", "-X", str(method).upper(), shlex.quote(full_url)]
    for hk, hv in (headers or {}).items():
        parts.extend(["-H", shlex.quote(f"{hk}: {hv}")])
    if body is not None:
        if not any(k.lower() == "content-type" for k in (headers or {})):
            parts.extend(["-H", shlex.quote("Content-Type: application/json")])
        payload = json.dumps(body, ensure_ascii=False)
        parts.extend(["-d", shlex.quote(payload)])
    return " ".join(parts)


def _safe_response_json(response):
    try:
        return response.json()
    except Exception:
        return None


def _check_assertion(response, assertion, ctx, meta):
    atype = assertion["type"]
    resp_json = _safe_response_json(response)
    body_preview = (response.text or "")[:600]
    tag = (
        f"[WF_ID={meta['workflow_id']}] [CATEGORY={meta['category']}] "
        f"[STEP={meta['step_name']}] [STATUS={response.status_code}] "
        f"[CURL={meta['curl']}]"
    )

    if atype == "status_code":
        expected = assertion["expected"]
        assert response.status_code == expected, (
            f"{tag} 期望状态码 {expected}，实际 {response.status_code}；响应: {body_preview}"
        )
    elif atype == "status_in":
        expected = assertion["expected"]
        assert response.status_code in expected, (
            f"{tag} 期望状态码属于 {expected}，实际 {response.status_code}；响应: {body_preview}"
        )
    elif atype == "status_not_in":
        forbidden = assertion["expected"]
        assert response.status_code not in forbidden, (
            f"{tag} 状态码不应属于 {forbidden}，实际 {response.status_code}；响应: {body_preview}"
        )
    elif atype == "not_server_error":
        assert response.status_code < 500, (
            f"{tag} 服务端返回 5xx 错误 {response.status_code}；响应: {body_preview}"
        )
    elif atype == "json_field_equals":
        path = assertion["path"]
        expected = _render_value(assertion.get("expected"), ctx)
        found, actual = _extract_json_path(resp_json, path)
        assert found and actual == expected, (
            f"{tag} 字段 {path} 期望 {expected!r}，实际 found={found} val={actual!r}；响应: {body_preview}"
        )
    elif atype == "json_field_not_equals":
        path = assertion["path"]
        forbidden = _render_value(assertion.get("expected"), ctx)
        found, actual = _extract_json_path(resp_json, path)
        assert (not found) or (actual != forbidden), (
            f"{tag} 字段 {path} 不应等于 {forbidden!r}，实际 {actual!r}；响应: {body_preview}"
        )
    elif atype == "json_field_exists":
        path = assertion["path"]
        found, actual = _extract_json_path(resp_json, path)
        assert found and actual not in (None, ""), (
            f"{tag} 期望响应 JSON 包含非空字段 {path}，实际 found={found} val={actual!r}；响应: {body_preview}"
        )
    elif atype == "json_field_absent":
        path = assertion["path"]
        found, actual = _extract_json_path(resp_json, path)
        assert not found, (
            f"{tag} 期望响应 JSON 不包含敏感/禁止字段 {path}，但实际存在 val={actual!r}；响应: {body_preview}"
        )
    elif atype == "body_contains":
        expected = str(_render_value(assertion["expected"], ctx))
        assert expected in (response.text or ""), (
            f"{tag} 响应体应包含 {expected!r}；实际响应: {body_preview}"
        )
    elif atype == "body_not_contains":
        forbidden = str(_render_value(assertion["expected"], ctx))
        assert forbidden not in (response.text or ""), (
            f"{tag} 响应体泄露了禁止内容 {forbidden!r}；实际响应: {body_preview}"
        )
    elif atype == "same_as_var":
        path = assertion["path"]
        var_name = assertion["var"]
        expected = ctx.get(var_name)
        found, actual = _extract_json_path(resp_json, path)
        assert found and actual == expected, (
            f"{tag} 字段 {path} 应与前置变量 {var_name}={expected!r} 一致，实际 {actual!r}（可能存在枚举差异）；响应: {body_preview}"
        )
    else:
        raise ValueError(f"未知断言类型: {atype}")


def _record_latency(method, route_path, status_code, elapsed_ms):
    """将单次请求耗时落盘到 TEST_LATENCY_LOG（JSONL），供 test_runner 统计 Avg / P95"""
    log_path = os.getenv("TEST_LATENCY_LOG", "").strip()
    if not log_path:
        return
    rec = {
        "endpoint": f"{str(method).upper()} {route_path}",
        "method": str(method).upper(),
        "path": route_path,
        "status_code": int(status_code),
        "elapsed_ms": round(float(elapsed_ms), 2),
        "worker": os.getenv("PYTEST_XDIST_WORKER", "main"),
    }
    try:
        with open(log_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\\n")
    except OSError:
        pass


def _execute_workflow(workflow):
    worker = os.getenv("PYTEST_XDIST_WORKER", "main")
    run_id = f"{worker}_{uuid.uuid4().hex[:8]}"
    ctx = {"run_id": run_id}
    for k, v in (workflow.get("variables") or {}).items():
        ctx[k] = _render_value(v, ctx)

    db_path = os.getenv("SUT_DB_PATH", "").strip()
    verifier = (
        SQLiteDBVerifier(db_path)
        if (SQLiteDBVerifier is not None and db_path and os.path.isfile(db_path))
        else None
    )

    try:
        with httpx.Client(timeout=15.0, follow_redirects=True) as client:
            for step in workflow["steps"]:
                step_name = step["name"]
                with allure.step(step_name):
                    method = step["method"].upper()
                    url = _build_url(step["path"], step.get("path_params"), ctx)
                    query_params = _render_value(step.get("query_params") or {}, ctx)
                    headers = _render_value(step.get("headers") or {}, ctx)
                    body = _render_value(step.get("body"), ctx) if step.get("body") is not None else None
                    curl_cmd = _format_curl(method, url, headers=headers, query_params=query_params, body=body)

                    allure.attach(
                        json.dumps(
                            {
                                "method": method,
                                "url": url,
                                "headers": headers,
                                "query_params": query_params,
                                "body": body,
                            },
                            ensure_ascii=False,
                            indent=2,
                        ),
                        name=f"Request - {step_name}",
                        attachment_type=allure.attachment_type.JSON,
                    )
                    allure.attach(
                        curl_cmd,
                        name=f"Reproduce cURL - {step_name}",
                        attachment_type=allure.attachment_type.TEXT,
                    )

                    req_kwargs = {
                        "method": method,
                        "url": url,
                        "params": query_params or None,
                        "headers": headers or None,
                    }
                    if body is not None:
                        req_kwargs["json"] = body

                    t0 = time.perf_counter()
                    response = client.request(**req_kwargs)
                    elapsed_ms = (time.perf_counter() - t0) * 1000.0
                    _record_latency(method, step.get("openapi_route") or step["path"], response.status_code, elapsed_ms)

                    allure.attach(
                        json.dumps(
                            {
                                "status_code": response.status_code,
                                "elapsed_ms": round(elapsed_ms, 2),
                                "headers": dict(response.headers),
                                "body": (response.text or "")[:2000],
                            },
                            ensure_ascii=False,
                            indent=2,
                        ),
                        name=f"Response - {step_name}",
                        attachment_type=allure.attachment_type.JSON,
                    )

                    resp_json = _safe_response_json(response)
                    for var_name, expr in (step.get("extract") or {}).items():
                        found, val = _extract_json_path(resp_json, expr)
                        assert found, (
                            f"[WF_ID={workflow['workflow_id']}] [CATEGORY={workflow['category']}] "
                            f"[STEP={step_name}] [STATUS={response.status_code}] [CURL={curl_cmd}] "
                            f"未能从响应中提取变量 {var_name} (path={expr})；响应: {(response.text or '')[:600]}"
                        )
                        ctx[var_name] = val

                    meta = {
                        "workflow_id": workflow["workflow_id"],
                        "category": workflow["category"],
                        "step_name": step_name,
                        "curl": curl_cmd,
                    }
                    for assertion in step.get("assertions") or []:
                        _check_assertion(response, assertion, ctx, meta)

                    # 可选数据库落库校验（仅在配置 SUT_DB_PATH 且步骤声明 db_checks 时执行）
                    if verifier is not None:
                        for db_chk in step.get("db_checks") or []:
                            table = db_chk["table"]
                            where = _render_value(db_chk.get("where") or {}, ctx)
                            expected = _render_value(db_chk.get("expected") or {}, ctx)
                            mode = db_chk.get("mode", "exists")
                            if mode == "absent":
                                verifier.assert_row_absent(table, where)
                            else:
                                verifier.assert_row_exists(table, where, expected_fields=expected)
    finally:
        # 自动按 run_id 清理本次测试写入 SQLite 的脏数据，保证零残留与并发隔离
        if verifier is not None:
            try:
                verifier.cleanup_by_run_id(run_id)
            except Exception:
                pass
'''


def _normalize_workflow_func_name(workflow_id: str, index: int) -> str:
    if not workflow_id:
        base = f"workflow_{index:03d}"
    else:
        base = re.sub(r"[^a-zA-Z0-9]", "_", str(workflow_id)).lower()
        base = re.sub(r"_+", "_", base).strip("_")
        if not base:
            base = f"workflow_{index:03d}"
        elif base[0].isdigit():
            base = "_" + base
    return base if base.startswith("test_") else f"test_{base}"


def generate_workflow_pytest_code(suite: dict) -> str:
    """
    将校验通过的 Workflow Suite JSON 转为可执行 Pytest + Httpx + Allure 代码。
    """
    if not isinstance(suite, dict) or not isinstance(suite.get("workflows"), list):
        raise ValueError("suite 必须是包含 workflows 列表的 dict")

    workflows = suite["workflows"]
    lines = [_RUNTIME_PREAMBLE.rstrip(), "", ""]

    used_names: set[str] = set()
    for idx, wf in enumerate(workflows, 1):
        wf_id = wf.get("workflow_id", f"WF_{idx:03d}")
        func_name = _normalize_workflow_func_name(wf_id, idx)
        if func_name in used_names:
            func_name = f"{func_name}_{idx}"
        used_names.add(func_name)

        feature = wf.get("feature", "API Workflows")
        story = wf.get("story", wf.get("category", "workflow"))
        title = wf.get("title", wf_id)
        severity = wf.get("severity", "normal")
        description = wf.get("description", "")

        lines.append(f"@allure.feature({pformat(feature)})")
        lines.append(f"@allure.story({pformat(story)})")
        lines.append(f"@allure.title({pformat(f'[{wf_id}] {title}')})")
        lines.append(f"@allure.severity(_SEVERITY_MAP.get({pformat(severity)}, allure.severity_level.NORMAL))")
        if description:
            lines.append(f"@allure.description({pformat(description)})")
        lines.append(f"def {func_name}():")
        lines.append(f"    workflow = {pformat(wf, width=100, sort_dicts=False)}")
        lines.append("    _execute_workflow(workflow)")
        lines.append("")
        lines.append("")

    code = "\n".join(lines)
    # 强制编译验证
    compile(code, "<generated_workflow_pytest>", "exec")
    return code


def generate_workflow_test_file(
    suite: dict,
    output_dir: str = "generated_tests",
    filename: str | None = None,
) -> str:
    """生成并保存工作流测试文件（生成前执行 compile 校验）"""
    code = generate_workflow_pytest_code(suite)
    if not filename:
        raw_name = str(suite.get("suite_name") or "workflows")
        slug = re.sub(r"[^a-zA-Z0-9]+", "_", raw_name).strip("_").lower() or "workflows"
        if not slug.startswith("test_"):
            slug = f"test_{slug}"
        filename = f"{slug}.py"
    os.makedirs(output_dir, exist_ok=True)
    out_path = os.path.join(output_dir, filename)
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(code)
    return out_path
