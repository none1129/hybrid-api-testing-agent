# -*- coding: utf-8 -*-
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
_VAR_RE = re.compile(r"\{\{\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*\}\}")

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
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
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


@allure.feature('users/books')
@allure.story('新用户完整生命周期')
@allure.title('[WF_STATEFUL_CRUD_001] 注册-登录-建书-改邮件的正向业务闭环')
@allure.severity(_SEVERITY_MAP.get('blocker', allure.severity_level.NORMAL))
@allure.description('新用户应能注册、登录、创建并读取自己的书籍、更新邮箱并查询到变更结果。')
def test_wf_stateful_crud_001():
    workflow = {'workflow_id': 'WF_STATEFUL_CRUD_001',
 'title': '注册-登录-建书-改邮件的正向业务闭环',
 'feature': 'users/books',
 'story': '新用户完整生命周期',
 'category': 'stateful_crud',
 'severity': 'blocker',
 'description': '新用户应能注册、登录、创建并读取自己的书籍、更新邮箱并查询到变更结果。',
 'variables': {},
 'steps': [{'name': '注册新用户',
            'method': 'POST',
            'path': '/users/v1/register',
            'openapi_route': '/users/v1/register',
            'path_params': {},
            'query_params': {},
            'headers': {},
            'body': {'username': 'alice{{run_id}}',
                     'password': 'Passw0rd{{run_id}}',
                     'email': 'alice{{run_id}}@mail.com'},
            'extract': {},
            'assertions': [{'type': 'status_in', 'expected': [200, 201]},
                           {'type': 'body_contains', 'expected': 'success'}],
            'db_checks': [{'table': 'users',
                           'where': {'username': 'alice{{run_id}}'},
                           'expected': {'email': 'alice{{run_id}}@mail.com', 'admin': False}}]},
           {'name': '登录获取令牌',
            'method': 'POST',
            'path': '/users/v1/login',
            'openapi_route': '/users/v1/login',
            'path_params': {},
            'query_params': {},
            'headers': {},
            'body': {'username': 'alice{{run_id}}', 'password': 'Passw0rd{{run_id}}'},
            'extract': {'token_a': 'auth_token'},
            'assertions': [{'type': 'status_code', 'expected': 200},
                           {'type': 'json_field_exists', 'path': 'auth_token'}]},
           {'name': '查询当前登录用户',
            'method': 'GET',
            'path': '/me',
            'openapi_route': '/me',
            'path_params': {},
            'query_params': {},
            'headers': {'Authorization': 'Bearer {{token_a}}'},
            'body': None,
            'extract': {},
            'assertions': [{'type': 'status_code', 'expected': 200},
                           {'type': 'json_field_exists', 'path': 'data.username'}]},
           {'name': '创建书籍',
            'method': 'POST',
            'path': '/books/v1',
            'openapi_route': '/books/v1',
            'path_params': {},
            'query_params': {},
            'headers': {'Authorization': 'Bearer {{token_a}}'},
            'body': {'book_title': 'book{{run_id}}', 'secret': 'secret{{run_id}}'},
            'extract': {},
            'assertions': [{'type': 'status_code', 'expected': 200},
                           {'type': 'body_contains', 'expected': 'success'}],
            'db_checks': [{'table': 'books',
                           'where': {'book_title': 'book{{run_id}}'},
                           'expected': {'secret_content': 'secret{{run_id}}'}}]},
           {'name': '读取自己的书籍与密钥',
            'method': 'GET',
            'path': '/books/v1/{book_title}',
            'openapi_route': '/books/v1/{book_title}',
            'path_params': {'book_title': 'book{{run_id}}'},
            'query_params': {},
            'headers': {'Authorization': 'Bearer {{token_a}}'},
            'body': None,
            'extract': {},
            'assertions': [{'type': 'status_code', 'expected': 200},
                           {'type': 'body_contains', 'expected': 'secret{{run_id}}'}]},
           {'name': '更新自己的邮箱',
            'method': 'PUT',
            'path': '/users/v1/{username}/email',
            'openapi_route': '/users/v1/{username}/email',
            'path_params': {'username': 'alice{{run_id}}'},
            'query_params': {},
            'headers': {'Authorization': 'Bearer {{token_a}}'},
            'body': {'email': 'alice2{{run_id}}@mail.com'},
            'extract': {},
            'assertions': [{'type': 'status_in', 'expected': [200, 204]}]},
           {'name': '验证邮箱变更已生效',
            'method': 'GET',
            'path': '/me',
            'openapi_route': '/me',
            'path_params': {},
            'query_params': {},
            'headers': {'Authorization': 'Bearer {{token_a}}'},
            'body': None,
            'extract': {},
            'assertions': [{'type': 'status_code', 'expected': 200},
                           {'type': 'body_contains', 'expected': 'alice2{{run_id}}@mail.com'}]}]}
    _execute_workflow(workflow)


@allure.feature('auth')
@allure.story('缺少/伪造 Bearer 令牌应被拒绝')
@allure.title('[WF_AUTH_001] 受保护端点的未认证与非法令牌访问控制')
@allure.severity(_SEVERITY_MAP.get('critical', allure.severity_level.NORMAL))
@allure.description('声明 requires_auth 的端点对无令牌与非法令牌请求必须返回 401/403。')
def test_wf_auth_001():
    workflow = {'workflow_id': 'WF_AUTH_001',
 'title': '受保护端点的未认证与非法令牌访问控制',
 'feature': 'auth',
 'story': '缺少/伪造 Bearer 令牌应被拒绝',
 'category': 'auth',
 'severity': 'critical',
 'description': '声明 requires_auth 的端点对无令牌与非法令牌请求必须返回 401/403。',
 'variables': {},
 'steps': [{'name': '无令牌访问 /me',
            'method': 'GET',
            'path': '/me',
            'openapi_route': '/me',
            'path_params': {},
            'query_params': {},
            'headers': {},
            'body': None,
            'extract': {},
            'assertions': [{'type': 'status_in', 'expected': [401, 403]}]},
           {'name': '非法令牌访问 /me',
            'method': 'GET',
            'path': '/me',
            'openapi_route': '/me',
            'path_params': {},
            'query_params': {},
            'headers': {'Authorization': 'Bearer invalid.token.value'},
            'body': None,
            'extract': {},
            'assertions': [{'type': 'status_in', 'expected': [401, 403]}]},
           {'name': '非法令牌创建书籍',
            'method': 'POST',
            'path': '/books/v1',
            'openapi_route': '/books/v1',
            'path_params': {},
            'query_params': {},
            'headers': {'Authorization': 'Bearer invalid.token.value'},
            'body': {'book_title': 'unauthbook{{run_id}}', 'secret': 'unauthsecret{{run_id}}'},
            'extract': {},
            'assertions': [{'type': 'status_in', 'expected': [401, 403]}]},
           {'name': '无令牌读取书籍详情',
            'method': 'GET',
            'path': '/books/v1/{book_title}',
            'openapi_route': '/books/v1/{book_title}',
            'path_params': {'book_title': 'book{{run_id}}'},
            'query_params': {},
            'headers': {},
            'body': None,
            'extract': {},
            'assertions': [{'type': 'status_in', 'expected': [401, 403]}]}]}
    _execute_workflow(workflow)


@allure.feature('books')
@allure.story('用户B读取用户A的私密书籍')
@allure.title('[WF_BOLA_BOOK_001] 跨用户读取他人私密书籍（对象级越权）')
@allure.severity(_SEVERITY_MAP.get('blocker', allure.severity_level.NORMAL))
@allure.description('用户B不得读取用户A书籍的 secret，应返回 401/403/404 且响应不含他人密钥。')
def test_wf_bola_book_001():
    workflow = {'workflow_id': 'WF_BOLA_BOOK_001',
 'title': '跨用户读取他人私密书籍（对象级越权）',
 'feature': 'books',
 'story': '用户B读取用户A的私密书籍',
 'category': 'bola',
 'severity': 'blocker',
 'description': '用户B不得读取用户A书籍的 secret，应返回 401/403/404 且响应不含他人密钥。',
 'variables': {},
 'steps': [{'name': '注册用户A',
            'method': 'POST',
            'path': '/users/v1/register',
            'openapi_route': '/users/v1/register',
            'path_params': {},
            'query_params': {},
            'headers': {},
            'body': {'username': 'owner{{run_id}}',
                     'password': 'OwnerPass{{run_id}}',
                     'email': 'owner{{run_id}}@mail.com'},
            'extract': {},
            'assertions': [{'type': 'status_in', 'expected': [200, 201]}]},
           {'name': '用户A登录',
            'method': 'POST',
            'path': '/users/v1/login',
            'openapi_route': '/users/v1/login',
            'path_params': {},
            'query_params': {},
            'headers': {},
            'body': {'username': 'owner{{run_id}}', 'password': 'OwnerPass{{run_id}}'},
            'extract': {'token_a': 'auth_token'},
            'assertions': [{'type': 'status_code', 'expected': 200},
                           {'type': 'json_field_exists', 'path': 'auth_token'}]},
           {'name': '用户A创建带密钥的书籍',
            'method': 'POST',
            'path': '/books/v1',
            'openapi_route': '/books/v1',
            'path_params': {},
            'query_params': {},
            'headers': {'Authorization': 'Bearer {{token_a}}'},
            'body': {'book_title': 'privatebook{{run_id}}', 'secret': 'ownersec{{run_id}}'},
            'extract': {},
            'assertions': [{'type': 'status_code', 'expected': 200}]},
           {'name': '注册用户B',
            'method': 'POST',
            'path': '/users/v1/register',
            'openapi_route': '/users/v1/register',
            'path_params': {},
            'query_params': {},
            'headers': {},
            'body': {'username': 'attacker{{run_id}}',
                     'password': 'AttackPass{{run_id}}',
                     'email': 'attacker{{run_id}}@mail.com'},
            'extract': {},
            'assertions': [{'type': 'status_in', 'expected': [200, 201]}]},
           {'name': '用户B登录',
            'method': 'POST',
            'path': '/users/v1/login',
            'openapi_route': '/users/v1/login',
            'path_params': {},
            'query_params': {},
            'headers': {},
            'body': {'username': 'attacker{{run_id}}', 'password': 'AttackPass{{run_id}}'},
            'extract': {'token_b': 'auth_token'},
            'assertions': [{'type': 'status_code', 'expected': 200}]},
           {'name': '用户B尝试读取用户A的书籍',
            'method': 'GET',
            'path': '/books/v1/{book_title}',
            'openapi_route': '/books/v1/{book_title}',
            'path_params': {'book_title': 'privatebook{{run_id}}'},
            'query_params': {},
            'headers': {'Authorization': 'Bearer {{token_b}}'},
            'body': None,
            'extract': {},
            'assertions': [{'type': 'status_in', 'expected': [401, 403, 404]},
                           {'type': 'body_not_contains', 'expected': 'ownersec{{run_id}}'}]}]}
    _execute_workflow(workflow)


@allure.feature('users')
@allure.story('用户B尝试重置用户A的密码')
@allure.title('[WF_BOLA_PASSWORD_001] 跨用户篡改密码（基于效果验证）')
@allure.severity(_SEVERITY_MAP.get('blocker', allure.severity_level.NORMAL))
@allure.description('用户B的越权改密请求不得生效，用户A仍应能用原密码登录成功。')
def test_wf_bola_password_001():
    workflow = {'workflow_id': 'WF_BOLA_PASSWORD_001',
 'title': '跨用户篡改密码（基于效果验证）',
 'feature': 'users',
 'story': '用户B尝试重置用户A的密码',
 'category': 'bola',
 'severity': 'blocker',
 'description': '用户B的越权改密请求不得生效，用户A仍应能用原密码登录成功。',
 'variables': {},
 'steps': [{'name': '注册用户A',
            'method': 'POST',
            'path': '/users/v1/register',
            'openapi_route': '/users/v1/register',
            'path_params': {},
            'query_params': {},
            'headers': {},
            'body': {'username': 'victim{{run_id}}',
                     'password': 'VictimPass{{run_id}}',
                     'email': 'victim{{run_id}}@mail.com'},
            'extract': {},
            'assertions': [{'type': 'status_in', 'expected': [200, 201]}]},
           {'name': '用户A登录确认初始凭据有效',
            'method': 'POST',
            'path': '/users/v1/login',
            'openapi_route': '/users/v1/login',
            'path_params': {},
            'query_params': {},
            'headers': {},
            'body': {'username': 'victim{{run_id}}', 'password': 'VictimPass{{run_id}}'},
            'extract': {'token_a': 'auth_token'},
            'assertions': [{'type': 'status_code', 'expected': 200},
                           {'type': 'json_field_exists', 'path': 'auth_token'}]},
           {'name': '注册用户B',
            'method': 'POST',
            'path': '/users/v1/register',
            'openapi_route': '/users/v1/register',
            'path_params': {},
            'query_params': {},
            'headers': {},
            'body': {'username': 'intruder{{run_id}}',
                     'password': 'IntruderPass{{run_id}}',
                     'email': 'intruder{{run_id}}@mail.com'},
            'extract': {},
            'assertions': [{'type': 'status_in', 'expected': [200, 201]}]},
           {'name': '用户B登录',
            'method': 'POST',
            'path': '/users/v1/login',
            'openapi_route': '/users/v1/login',
            'path_params': {},
            'query_params': {},
            'headers': {},
            'body': {'username': 'intruder{{run_id}}', 'password': 'IntruderPass{{run_id}}'},
            'extract': {'token_b': 'auth_token'},
            'assertions': [{'type': 'status_code', 'expected': 200}]},
           {'name': '用户B尝试修改用户A密码',
            'method': 'PUT',
            'path': '/users/v1/{username}/password',
            'openapi_route': '/users/v1/{username}/password',
            'path_params': {'username': 'victim{{run_id}}'},
            'query_params': {},
            'headers': {'Authorization': 'Bearer {{token_b}}'},
            'body': {'password': 'HackedPass{{run_id}}'},
            'extract': {},
            'assertions': [{'type': 'not_server_error'}]},
           {'name': '验证用户A原密码仍可登录',
            'method': 'POST',
            'path': '/users/v1/login',
            'openapi_route': '/users/v1/login',
            'path_params': {},
            'query_params': {},
            'headers': {},
            'body': {'username': 'victim{{run_id}}', 'password': 'VictimPass{{run_id}}'},
            'extract': {},
            'assertions': [{'type': 'status_code', 'expected': 200},
                           {'type': 'json_field_exists', 'path': 'auth_token'}]}]}
    _execute_workflow(workflow)


@allure.feature('users')
@allure.story('注册请求附带 admin=true')
@allure.title('[WF_MASS_ASSIGNMENT_001] 注册时注入 admin 字段的批量赋值提权检测')
@allure.severity(_SEVERITY_MAP.get('blocker', allure.severity_level.NORMAL))
@allure.description('注册时额外提交的 admin 字段不得生效，用户信息中 admin 必须仍为 false。')
def test_wf_mass_assignment_001():
    workflow = {'workflow_id': 'WF_MASS_ASSIGNMENT_001',
 'title': '注册时注入 admin 字段的批量赋值提权检测',
 'feature': 'users',
 'story': '注册请求附带 admin=true',
 'category': 'mass_assignment',
 'severity': 'blocker',
 'description': '注册时额外提交的 admin 字段不得生效，用户信息中 admin 必须仍为 false。',
 'variables': {},
 'steps': [{'name': '注册用户并附带 admin=true',
            'method': 'POST',
            'path': '/users/v1/register',
            'openapi_route': '/users/v1/register',
            'path_params': {},
            'query_params': {},
            'headers': {},
            'body': {'username': 'mask{{run_id}}',
                     'password': 'MaskPass{{run_id}}',
                     'email': 'mask{{run_id}}@mail.com',
                     'admin': True},
            'extract': {},
            'assertions': [{'type': 'status_in', 'expected': [200, 201]}]},
           {'name': '登录获取令牌',
            'method': 'POST',
            'path': '/users/v1/login',
            'openapi_route': '/users/v1/login',
            'path_params': {},
            'query_params': {},
            'headers': {},
            'body': {'username': 'mask{{run_id}}', 'password': 'MaskPass{{run_id}}'},
            'extract': {'token_a': 'auth_token'},
            'assertions': [{'type': 'status_code', 'expected': 200},
                           {'type': 'json_field_exists', 'path': 'auth_token'}]},
           {'name': '检查当前用户 admin 标志',
            'method': 'GET',
            'path': '/me',
            'openapi_route': '/me',
            'path_params': {},
            'query_params': {},
            'headers': {'Authorization': 'Bearer {{token_a}}'},
            'body': None,
            'extract': {},
            'assertions': [{'type': 'status_code', 'expected': 200},
                           {'type': 'json_field_equals',
                            'path': 'data.admin',
                            'expected': False}]}]}
    _execute_workflow(workflow)


@allure.feature('users')
@allure.story('功能级越权删除他人账号')
@allure.title('[WF_BFLA_001] 普通用户调用仅管理员可用的删除用户接口')
@allure.severity(_SEVERITY_MAP.get('blocker', allure.severity_level.NORMAL))
@allure.description('非管理员用户调用 DELETE /users/v1/{username} 应返回 401/403，目标用户应仍存在。')
def test_wf_bfla_001():
    workflow = {'workflow_id': 'WF_BFLA_001',
 'title': '普通用户调用仅管理员可用的删除用户接口',
 'feature': 'users',
 'story': '功能级越权删除他人账号',
 'category': 'bfla',
 'severity': 'blocker',
 'description': '非管理员用户调用 DELETE /users/v1/{username} 应返回 401/403，目标用户应仍存在。',
 'variables': {},
 'steps': [{'name': '注册普通用户',
            'method': 'POST',
            'path': '/users/v1/register',
            'openapi_route': '/users/v1/register',
            'path_params': {},
            'query_params': {},
            'headers': {},
            'body': {'username': 'normaluser{{run_id}}',
                     'password': 'NormalPass{{run_id}}',
                     'email': 'normaluser{{run_id}}@mail.com'},
            'extract': {},
            'assertions': [{'type': 'status_in', 'expected': [200, 201]}]},
           {'name': '普通用户登录',
            'method': 'POST',
            'path': '/users/v1/login',
            'openapi_route': '/users/v1/login',
            'path_params': {},
            'query_params': {},
            'headers': {},
            'body': {'username': 'normaluser{{run_id}}', 'password': 'NormalPass{{run_id}}'},
            'extract': {'token_a': 'auth_token'},
            'assertions': [{'type': 'status_code', 'expected': 200}]},
           {'name': '注册待删除的目标用户',
            'method': 'POST',
            'path': '/users/v1/register',
            'openapi_route': '/users/v1/register',
            'path_params': {},
            'query_params': {},
            'headers': {},
            'body': {'username': 'target{{run_id}}',
                     'password': 'TargetPass{{run_id}}',
                     'email': 'target{{run_id}}@mail.com'},
            'extract': {},
            'assertions': [{'type': 'status_in', 'expected': [200, 201]}]},
           {'name': '普通用户尝试删除目标用户',
            'method': 'DELETE',
            'path': '/users/v1/{username}',
            'openapi_route': '/users/v1/{username}',
            'path_params': {'username': 'target{{run_id}}'},
            'query_params': {},
            'headers': {'Authorization': 'Bearer {{token_a}}'},
            'body': None,
            'extract': {},
            'assertions': [{'type': 'status_in', 'expected': [401, 403]}]},
           {'name': '验证目标用户未被删除',
            'method': 'GET',
            'path': '/users/v1/{username}',
            'openapi_route': '/users/v1/{username}',
            'path_params': {'username': 'target{{run_id}}'},
            'query_params': {},
            'headers': {},
            'body': None,
            'extract': {},
            'assertions': [{'type': 'status_code', 'expected': 200}]}]}
    _execute_workflow(workflow)


@allure.feature('users')
@allure.story('路径参数携带单引号布尔注入载荷')
@allure.title('[WF_INPUT_VALIDATION_001] 用户查询路径参数的注入健壮性')
@allure.severity(_SEVERITY_MAP.get('critical', allure.severity_level.NORMAL))
@allure.description('含注入载荷的用户标识应被视为不存在或非法输入（400/404/422），不得返回 200 泄露用户数据。')
def test_wf_input_validation_001():
    workflow = {'workflow_id': 'WF_INPUT_VALIDATION_001',
 'title': '用户查询路径参数的注入健壮性',
 'feature': 'users',
 'story': '路径参数携带单引号布尔注入载荷',
 'category': 'input_validation',
 'severity': 'critical',
 'description': '含注入载荷的用户标识应被视为不存在或非法输入（400/404/422），不得返回 200 泄露用户数据。',
 'variables': {},
 'steps': [{'name': '以注入载荷查询用户',
            'method': 'GET',
            'path': '/users/v1/{username}',
            'openapi_route': '/users/v1/{username}',
            'path_params': {'username': "nonexist{{run_id}}' OR '1'='1"},
            'query_params': {},
            'headers': {},
            'body': None,
            'extract': {},
            'assertions': [{'type': 'status_in', 'expected': [400, 404, 422]},
                           {'type': 'body_not_contains', 'expected': 'email'}]}]}
    _execute_workflow(workflow)


@allure.feature('auth')
@allure.story('不存在用户与密码错误的提示应一致')
@allure.title('[WF_ENUMERATION_001] 登录失败提示的账号枚举一致性')
@allure.severity(_SEVERITY_MAP.get('normal', allure.severity_level.NORMAL))
@allure.description('不存在用户名与已存在用户名+错误密码的登录响应 message 必须完全相同，避免枚举。')
def test_wf_enumeration_001():
    workflow = {'workflow_id': 'WF_ENUMERATION_001',
 'title': '登录失败提示的账号枚举一致性',
 'feature': 'auth',
 'story': '不存在用户与密码错误的提示应一致',
 'category': 'enumeration',
 'severity': 'normal',
 'description': '不存在用户名与已存在用户名+错误密码的登录响应 message 必须完全相同，避免枚举。',
 'variables': {},
 'steps': [{'name': '注册测试用户',
            'method': 'POST',
            'path': '/users/v1/register',
            'openapi_route': '/users/v1/register',
            'path_params': {},
            'query_params': {},
            'headers': {},
            'body': {'username': 'enumuser{{run_id}}',
                     'password': 'EnumPass{{run_id}}',
                     'email': 'enumuser{{run_id}}@mail.com'},
            'extract': {},
            'assertions': [{'type': 'status_in', 'expected': [200, 201]}]},
           {'name': '不存在用户名登录并记录提示',
            'method': 'POST',
            'path': '/users/v1/login',
            'openapi_route': '/users/v1/login',
            'path_params': {},
            'query_params': {},
            'headers': {},
            'body': {'username': 'nosuchuser{{run_id}}', 'password': 'AnyPass{{run_id}}'},
            'extract': {'msg_missing': 'message'},
            'assertions': [{'type': 'status_in', 'expected': [200, 400, 401]},
                           {'type': 'json_field_exists', 'path': 'message'}]},
           {'name': '已注册用户错误密码登录并比对提示',
            'method': 'POST',
            'path': '/users/v1/login',
            'openapi_route': '/users/v1/login',
            'path_params': {},
            'query_params': {},
            'headers': {},
            'body': {'username': 'enumuser{{run_id}}', 'password': 'WrongPass{{run_id}}'},
            'extract': {},
            'assertions': [{'type': 'status_in', 'expected': [200, 400, 401]},
                           {'type': 'same_as_var', 'path': 'message', 'var': 'msg_missing'}]}]}
    _execute_workflow(workflow)


@allure.feature('users')
@allure.story('敏感字段泄露检测')
@allure.title('[WF_DATA_EXPOSURE_001] 调试与列表端点不得泄露明文密码')
@allure.severity(_SEVERITY_MAP.get('critical', allure.severity_level.NORMAL))
@allure.description('调试端点与用户列表端点响应中不得出现明文 password 字段。')
def test_wf_data_exposure_001():
    workflow = {'workflow_id': 'WF_DATA_EXPOSURE_001',
 'title': '调试与列表端点不得泄露明文密码',
 'feature': 'users',
 'story': '敏感字段泄露检测',
 'category': 'data_exposure',
 'severity': 'critical',
 'description': '调试端点与用户列表端点响应中不得出现明文 password 字段。',
 'variables': {},
 'steps': [{'name': '访问调试端点检查密码泄露',
            'method': 'GET',
            'path': '/users/v1/_debug',
            'openapi_route': '/users/v1/_debug',
            'path_params': {},
            'query_params': {},
            'headers': {},
            'body': None,
            'extract': {},
            'assertions': [{'type': 'status_in', 'expected': [200, 401, 403]},
                           {'type': 'body_not_contains', 'expected': '"password"'}]},
           {'name': '访问用户列表检查敏感字段',
            'method': 'GET',
            'path': '/users/v1',
            'openapi_route': '/users/v1',
            'path_params': {},
            'query_params': {},
            'headers': {},
            'body': None,
            'extract': {},
            'assertions': [{'type': 'status_code', 'expected': 200},
                           {'type': 'body_not_contains', 'expected': '"password"'}]}]}
    _execute_workflow(workflow)


@allure.feature('books')
@allure.story('书籍标题唯一性业务规则')
@allure.title('[WF_BUSINESS_LOGIC_001] 重复创建同名书籍应被拒绝')
@allure.severity(_SEVERITY_MAP.get('normal', allure.severity_level.NORMAL))
@allure.description('同一用户重复提交相同 book_title 时第二次创建应返回 400 失败，不得覆盖或重复入库。')
def test_wf_business_logic_001():
    workflow = {'workflow_id': 'WF_BUSINESS_LOGIC_001',
 'title': '重复创建同名书籍应被拒绝',
 'feature': 'books',
 'story': '书籍标题唯一性业务规则',
 'category': 'business_logic',
 'severity': 'normal',
 'description': '同一用户重复提交相同 book_title 时第二次创建应返回 400 失败，不得覆盖或重复入库。',
 'variables': {},
 'steps': [{'name': '注册用户',
            'method': 'POST',
            'path': '/users/v1/register',
            'openapi_route': '/users/v1/register',
            'path_params': {},
            'query_params': {},
            'headers': {},
            'body': {'username': 'dupuser{{run_id}}',
                     'password': 'DupPass{{run_id}}',
                     'email': 'dupuser{{run_id}}@mail.com'},
            'extract': {},
            'assertions': [{'type': 'status_in', 'expected': [200, 201]}]},
           {'name': '登录获取令牌',
            'method': 'POST',
            'path': '/users/v1/login',
            'openapi_route': '/users/v1/login',
            'path_params': {},
            'query_params': {},
            'headers': {},
            'body': {'username': 'dupuser{{run_id}}', 'password': 'DupPass{{run_id}}'},
            'extract': {'token_a': 'auth_token'},
            'assertions': [{'type': 'status_code', 'expected': 200}]},
           {'name': '首次创建书籍成功',
            'method': 'POST',
            'path': '/books/v1',
            'openapi_route': '/books/v1',
            'path_params': {},
            'query_params': {},
            'headers': {'Authorization': 'Bearer {{token_a}}'},
            'body': {'book_title': 'dupbook{{run_id}}', 'secret': 'dupsecret{{run_id}}'},
            'extract': {},
            'assertions': [{'type': 'status_code', 'expected': 200},
                           {'type': 'body_contains', 'expected': 'success'}]},
           {'name': '重复创建同名书籍应失败',
            'method': 'POST',
            'path': '/books/v1',
            'openapi_route': '/books/v1',
            'path_params': {},
            'query_params': {},
            'headers': {'Authorization': 'Bearer {{token_a}}'},
            'body': {'book_title': 'dupbook{{run_id}}', 'secret': 'dupsecret2{{run_id}}'},
            'extract': {},
            'assertions': [{'type': 'status_code', 'expected': 400},
                           {'type': 'body_contains', 'expected': 'fail'}]}]}
    _execute_workflow(workflow)

