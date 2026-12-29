# -*- coding: utf-8 -*-
"""
Engine B：Schemathesis 契约校验与模糊测试引擎

职责：
1. 自动从 OpenAPI 依赖图引导获取有效 JWT Bearer Token（防止所有受保护接口卡在 401）。
2. 调用 Schemathesis 4.x 执行 Examples / Coverage / Fuzzing 多阶段属性模糊测试：
   - 自动排除破坏性重置接口（如 /createdb）
   - 同步输出机器可读 JSON 报告、NDJSON 事件流以及原生 Allure 结果文件（写入共享 allure-results/）
3. 解析 JSON + NDJSON，提炼标准化缺陷列表（附带最小复现 curl 命令与请求/响应摘要），
   与 Engine A（多接口状态依赖 Pytest）形成完整互补。
"""

import os
import sys
import json
import uuid
import base64
import shlex
import shutil
import subprocess

import httpx

from . import config
from .api_schema_parser import parse_openapi, build_api_dependency_graph


def _find_schemathesis_executable() -> str:
    """定位当前虚拟环境中的 schemathesis CLI 可执行文件（跨 Windows/Linux）"""
    py_dir = os.path.dirname(sys.executable)
    candidates = [
        os.path.join(py_dir, "schemathesis.exe"),
        os.path.join(py_dir, "schemathesis"),
    ]
    for path in candidates:
        if os.path.exists(path):
            return path
    found = shutil.which("schemathesis")
    if found:
        return found
    raise FileNotFoundError("未找到 schemathesis CLI，请确认已在当前环境安装 schemathesis")


def _extract_example_payload(iface: dict) -> dict:
    """从接口 requestBody schema 中提取各字段 example 构造默认请求体"""
    schema = (
        (iface.get("request_body") or {})
        .get("content", {})
        .get("application/json", {})
        .get("schema", {})
    )
    props = schema.get("properties") if isinstance(schema, dict) else {}
    payload = {}
    if isinstance(props, dict):
        for name, sub in props.items():
            if isinstance(sub, dict) and "example" in sub:
                payload[name] = sub["example"]
    return payload


def _find_token_in_dict(obj) -> str | None:
    if not isinstance(obj, dict):
        return None
    for key in ("auth_token", "access_token", "token", "jwt"):
        val = obj.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    for v in obj.values():
        if isinstance(v, dict):
            found = _find_token_in_dict(v)
            if found:
                return found
    return None


def bootstrap_auth_headers(
    base_url: str,
    openapi_schema: dict,
    dependency_graph: dict | None = None,
    credentials: dict | None = None,
    timeout: float = 10.0,
) -> dict:
    """
    自动为 Schemathesis 引导获取 Bearer JWT 鉴权 Header。

    策略：
    1. 若显式传入 credentials（如 {"username": ..., "password": ...}），优先用其登录；
    2. 否则尝试用 OpenAPI login 接口 schema 的 example 凭据登录；
    3. 若仍未拿到 Token 且存在 register 接口，自动注册临时 fuzz 用户后再登录。
    """
    dep = dependency_graph or build_api_dependency_graph(openapi_schema)
    auth_eps = dep.get("auth_endpoints") or []
    login_ep = next((e for e in auth_eps if e.get("role") == "login"), None)
    register_ep = next((e for e in auth_eps if e.get("role") == "register"), None)

    if not login_ep:
        return {}

    interfaces = parse_openapi(openapi_schema)
    login_iface = next(
        (i for i in interfaces if i["path"] == login_ep["path"] and i["method"] == login_ep["method"]),
        None,
    )
    register_iface = (
        next(
            (i for i in interfaces if i["path"] == register_ep["path"] and i["method"] == register_ep["method"]),
            None,
        )
        if register_ep
        else None
    )

    login_url = base_url.rstrip("/") + "/" + login_ep["path"].lstrip("/")

    # 尝试 1：直接用传入凭据或 OpenAPI example 登录
    payload = dict(credentials) if credentials else (_extract_example_payload(login_iface) if login_iface else {})
    if payload:
        try:
            resp = httpx.post(login_url, json=payload, timeout=timeout)
            token = _find_token_in_dict(resp.json()) if resp.status_code < 400 else None
            if token:
                return {"Authorization": f"Bearer {token}"}
        except Exception:
            pass

    # 尝试 2：自动注册一个临时用户再登录
    if register_ep and register_iface:
        reg_url = base_url.rstrip("/") + "/" + register_ep["path"].lstrip("/")
        suffix = uuid.uuid4().hex[:8]
        reg_payload = _extract_example_payload(register_iface)
        reg_payload["username"] = f"st_fuzz_{suffix}"
        reg_payload["password"] = f"FuzzPass_{suffix}!"
        if "email" in reg_payload or "email" in (register_ep.get("request_fields") or []):
            reg_payload["email"] = f"st_fuzz_{suffix}@example.com"
        try:
            httpx.post(reg_url, json=reg_payload, timeout=timeout)
            login_body = {
                "username": reg_payload["username"],
                "password": reg_payload["password"],
            }
            resp = httpx.post(login_url, json=login_body, timeout=timeout)
            token = _find_token_in_dict(resp.json()) if resp.status_code < 400 else None
            if token:
                return {"Authorization": f"Bearer {token}"}
        except Exception:
            pass

    return {}


def _decode_maybe_base64(value) -> str:
    """解码 Schemathesis NDJSON 中的 {"$base64": "..."} 载荷"""
    if value is None:
        return ""
    if isinstance(value, dict) and "$base64" in value:
        try:
            raw = base64.b64decode(value["$base64"])
            return raw.decode("utf-8", errors="replace")
        except Exception:
            return ""
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False)
    return str(value)


def _build_curl_from_request(req: dict) -> str:
    method = str(req.get("method") or "GET").upper()
    uri = str(req.get("uri") or "")
    headers = req.get("headers") or {}
    body = _decode_maybe_base64(req.get("body"))

    parts = ["curl", "-i", "-X", method, shlex.quote(uri)]
    if isinstance(headers, dict):
        for k, v in headers.items():
            if k.lower() in ("host", "content-length", "user-agent", "accept-encoding"):
                continue
            val = v[0] if isinstance(v, list) and v else v
            parts.extend(["-H", shlex.quote(f"{k}: {val}")])
    if body:
        parts.extend(["-d", shlex.quote(body)])
    return " ".join(parts)


def parse_schemathesis_ndjson(ndjson_path: str) -> dict[tuple[str, str], dict]:
    """
    解析 Schemathesis 4.x NDJSON 事件流，按 (operation_label, code/title/check_name)
    提取具体的请求/响应与 curl 复现详情。
    """
    details: dict[tuple[str, str], dict] = {}
    if not ndjson_path or not os.path.exists(ndjson_path):
        return details

    with open(ndjson_path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue

            if not isinstance(event, dict) or "ScenarioFinished" not in event:
                continue
            sf = event["ScenarioFinished"]
            recorder = sf.get("recorder") if isinstance(sf, dict) else None
            if not isinstance(recorder, dict):
                continue

            label = str(recorder.get("label") or "")
            checks_map = recorder.get("checks") or {}
            interactions = recorder.get("interactions") or {}
            if not isinstance(checks_map, dict):
                continue

            for case_id, check_nodes in checks_map.items():
                if not isinstance(check_nodes, list):
                    continue
                interaction = interactions.get(case_id) if isinstance(interactions, dict) else None
                req = (interaction or {}).get("request") or {}
                resp = (interaction or {}).get("response") or {}

                for node in check_nodes:
                    if not isinstance(node, dict):
                        continue
                    status = str(node.get("status") or "").lower()
                    if status != "failure":
                        continue
                    check_name = str(node.get("name") or "")
                    raw_finfo = node.get("failure_info") or {}
                    finfo = raw_finfo.get("failure") if isinstance(raw_finfo.get("failure"), dict) else raw_finfo
                    title = str(finfo.get("title") or check_name)
                    message = str(finfo.get("message") or "")
                    code = str(finfo.get("code") or "")
                    op_label = str(finfo.get("operation") or label)

                    curl_cmd = _build_curl_from_request(req) if req else ""
                    resp_preview = _decode_maybe_base64(resp.get("content"))[:400]
                    item = {
                        "operation": op_label,
                        "check_name": check_name,
                        "code": code,
                        "title": title,
                        "message": message[:800],
                        "status_code": resp.get("status_code"),
                        "request_uri": req.get("uri", ""),
                        "request_method": req.get("method", ""),
                        "response_preview": resp_preview,
                        "curl_command": curl_cmd,
                    }
                    # 用多键索引，便于与 summary JSON 匹配
                    details[(op_label, title)] = item
                    if code:
                        details[(op_label, code)] = item
                    if check_name:
                        details[(op_label, check_name)] = item

    return details


def parse_schemathesis_report(report_json_path: str, ndjson_path: str | None = None) -> dict:
    """将 Schemathesis JSON + NDJSON 解析为统一结构化报告"""
    if not os.path.exists(report_json_path):
        raise FileNotFoundError(f"Schemathesis JSON 报告不存在: {report_json_path}")

    with open(report_json_path, "r", encoding="utf-8") as f:
        raw = json.load(f)

    nd_details = parse_schemathesis_ndjson(ndjson_path) if ndjson_path else {}

    findings = []
    for item in raw.get("failures") or []:
        ftype = str(item.get("type") or "")
        code = str(item.get("code") or "")
        title = str(item.get("title") or ftype)
        severity = str(item.get("severity") or "medium").lower()
        ops = item.get("operations") or []
        for op in ops:
            parts = str(op).split(" ", 1)
            method = parts[0] if len(parts) == 2 else ""
            path = parts[1] if len(parts) == 2 else str(op)
            detail = (
                nd_details.get((op, code))
                or nd_details.get((op, title))
                or {}
            )
            findings.append({
                "engine": "schemathesis",
                "type": ftype,
                "code": code,
                "title": title,
                "severity": severity,
                "endpoint": op,
                "method": method,
                "path": path,
                "status_code": detail.get("status_code"),
                "message": detail.get("message", title),
                "response_preview": detail.get("response_preview", ""),
                "curl_command": detail.get("curl_command", ""),
            })

    ops_stats = raw.get("operations") or {}
    tc_stats = raw.get("test_cases") or {}

    return {
        "engine": "schemathesis",
        "schemathesis_version": raw.get("schemathesis_version", ""),
        "seed": raw.get("seed"),
        "running_time": round(float(raw.get("running_time") or 0.0), 3),
        "complete": bool(raw.get("complete", False)),
        "exit_code": raw.get("exit_code"),
        "operations": ops_stats,
        "test_cases": tc_stats,
        "findings_count": len(findings),
        "findings": findings,
        "warnings": raw.get("warnings") or {},
        "raw_report_path": report_json_path,
    }


def run_schemathesis(
    openapi_source: str,
    base_url: str,
    report_dir: str = config.REPORTS_DIR,
    allure_dir: str | None = None,
    headers: dict | None = None,
    exclude_paths: list[str] | None = None,
    include_paths: list[str] | None = None,
    max_examples: int = 5,
    seed: int = 42,
    phases: tuple[str, ...] = ("examples", "coverage", "fuzzing"),
    request_timeout: float = 5.0,
    timeout: int = 120,
) -> dict:
    """
    执行 Schemathesis 4.x 契约与模糊测试，输出统一结构化报告并可选写入共享 Allure 目录。
    """
    os.makedirs(report_dir, exist_ok=True)
    json_path = os.path.abspath(os.path.join(report_dir, config.SCHEMATHESIS_REPORT_NAME))
    ndjson_path = os.path.abspath(os.path.join(report_dir, "schemathesis_events.ndjson"))

    for p in (json_path, ndjson_path):
        if os.path.exists(p):
            try:
                os.remove(p)
            except OSError:
                pass

    st_exe = _find_schemathesis_executable()
    report_formats = ["json", "ndjson"]
    cmd = [
        st_exe,
        "run",
        openapi_source,
        "--url", base_url,
        "--phases", ",".join(phases),
        "-n", str(max(1, int(max_examples))),
        "--seed", str(int(seed)),
        "--generation-database", "none",
        "--request-timeout", str(request_timeout),
        "--output-sanitize", "false",
    ]

    for hk, hv in (headers or {}).items():
        cmd.extend(["-H", f"{hk}: {hv}"])

    for ep in (exclude_paths or []):
        cmd.extend(["--exclude-path", ep])

    for ip in (include_paths or []):
        cmd.extend(["--include-path", ip])

    if allure_dir:
        abs_allure = os.path.abspath(allure_dir)
        os.makedirs(abs_allure, exist_ok=True)
        report_formats.append("allure")
        cmd.extend(["--report-allure-path", abs_allure])

    cmd.extend([
        "--report", ",".join(report_formats),
        "--report-json-path", json_path,
        "--report-ndjson-path", ndjson_path,
    ])

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            shell=False,
        )
    except subprocess.TimeoutExpired:
        return {
            "success": False,
            "engine": "schemathesis",
            "error": f"Schemathesis 执行超时（{timeout}s）",
            "findings_count": 0,
            "findings": [],
            "allure_dir": os.path.abspath(allure_dir) if allure_dir else "",
        }
    except Exception as e:
        return {
            "success": False,
            "engine": "schemathesis",
            "error": f"Schemathesis 启动失败: {e}",
            "findings_count": 0,
            "findings": [],
            "allure_dir": os.path.abspath(allure_dir) if allure_dir else "",
        }

    if not os.path.exists(json_path):
        return {
            "success": False,
            "engine": "schemathesis",
            "return_code": proc.returncode,
            "error": f"Schemathesis 未生成 JSON 报告: {(proc.stderr or proc.stdout)[:400]}",
            "findings_count": 0,
            "findings": [],
            "allure_dir": os.path.abspath(allure_dir) if allure_dir else "",
        }

    parsed = parse_schemathesis_report(json_path, ndjson_path=ndjson_path)
    parsed["success"] = True
    parsed["return_code"] = proc.returncode
    parsed["allure_dir"] = os.path.abspath(allure_dir) if allure_dir else ""
    parsed["auth_bootstrapped"] = bool(headers and any(k.lower() == "authorization" for k in headers))
    return parsed
