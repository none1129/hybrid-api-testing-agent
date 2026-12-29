# -*- coding: utf-8 -*-
"""
Engine A（Stage 2 升级版）：多接口状态依赖 / JWT 鉴权 / 安全语义工作流用例生成器

功能说明：
1. 基于 OpenAPI Schema + 接口依赖图（api_schema_parser.build_api_dependency_graph）
   构造紧凑上下文，引导 DeepSeek 生成多步有状态业务与安全验证工作流（Workflow Suite JSON）。
2. 支持跨步骤变量提取（extract -> {{var}}）、双角色上下文（User A / User B）以及结构化断言
   （status_code / status_in / json_field_equals / json_field_absent / body_not_contains /
   same_as_var 等）。
3. 严格执行确定性契约守门（validate_workflow_suite）：
   - 校验每一步的 (method, path) 在 OpenAPI 中真实存在（拒绝幻觉接口）
   - 校验所有 {{var}} 引用均来自内置 {{run_id}} 或前置步骤 extract（拒绝悬空变量）
   - 校验断言类型与参数合法性
4. 全程记录真实 LLM Token 消耗与耗时（供模块 4 Eval 量化评测使用）。
"""

import re
import json
import time
from typing import Any

from openai import OpenAI

from . import config
from .api_schema_parser import parse_openapi, build_api_dependency_graph


VALID_WORKFLOW_CATEGORIES = {
    "stateful_crud",
    "auth",
    "bola",
    "bfla",
    "mass_assignment",
    "input_validation",
    "data_exposure",
    "enumeration",
    "business_logic",
}

SEVERITY_ALIAS = {
    "blocker": "blocker",
    "critical": "critical",
    "high": "critical",
    "medium": "normal",
    "normal": "normal",
    "low": "minor",
    "minor": "minor",
    "trivial": "trivial",
}

VALID_ASSERTION_TYPES = {
    "status_code",
    "status_in",
    "status_not_in",
    "json_field_equals",
    "json_field_not_equals",
    "json_field_exists",
    "json_field_absent",
    "body_contains",
    "body_not_contains",
    "same_as_var",
    "not_server_error",
}

_TEMPLATE_VAR_RE = re.compile(r"\{\{\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*\}\}")
_OPENAPI_PARAM_RE = re.compile(r"\{[^/]+\}")


# ---------- LLM 调用（带 Token 统计） ----------

def call_llm_with_usage(
    system_prompt: str,
    user_prompt: str,
    temperature: float = config.LLM_TEMPERATURE_CASES,
    max_tokens: int = config.LLM_MAX_TOKENS_WORKFLOWS,
    response_format: dict | None = None,
) -> tuple[str, dict]:
    """
    调用 DeepSeek / OpenAI-compatible API，返回 (response_text, usage_dict)。
    不打印任何 API Key。
    """
    llm_cfg = config.get_llm_config()
    api_key = llm_cfg["api_key"]
    base_url = llm_cfg["base_url"]
    model_name = llm_cfg["model"]

    if not api_key:
        raise ValueError("未设置 OPENAI_API_KEY 环境变量")

    client = OpenAI(api_key=api_key, base_url=base_url)
    kwargs: dict[str, Any] = {
        "model": model_name,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
        "temperature": temperature,
        "max_tokens": max_tokens,
    }
    if response_format:
        kwargs["response_format"] = response_format

    t0 = time.perf_counter()
    resp = client.chat.completions.create(**kwargs)
    latency_ms = round((time.perf_counter() - t0) * 1000, 1)

    text = resp.choices[0].message.content or ""
    finish_reason = getattr(resp.choices[0], "finish_reason", "") or ""
    raw_usage = getattr(resp, "usage", None)
    prompt_tokens = int(getattr(raw_usage, "prompt_tokens", 0) or 0)
    completion_tokens = int(getattr(raw_usage, "completion_tokens", 0) or 0)
    total_tokens = int(getattr(raw_usage, "total_tokens", 0) or (prompt_tokens + completion_tokens))
    details = getattr(raw_usage, "completion_tokens_details", None)
    reasoning_tokens = int(getattr(details, "reasoning_tokens", 0) or 0) if details else 0

    usage = {
        "model": model_name,
        "prompt_tokens": prompt_tokens,
        "completion_tokens": completion_tokens,
        "reasoning_tokens": reasoning_tokens,
        "total_tokens": total_tokens,
        "finish_reason": finish_reason,
        "latency_ms": latency_ms,
    }
    return text, usage


# ---------- 紧凑 OpenAPI 摘要构造 ----------

def _flatten_schema_fields(schema: Any, prefix: str = "", depth: int = 0) -> dict[str, Any]:
    """将嵌套 JSON Schema 压扁为 {field_path: example_or_type}，大幅减少 Prompt Token"""
    if depth > 4 or not isinstance(schema, dict):
        return {}
    out: dict[str, Any] = {}
    props = schema.get("properties")
    if isinstance(props, dict):
        for name, sub in props.items():
            key = f"{prefix}.{name}" if prefix else str(name)
            if isinstance(sub, dict):
                if sub.get("type") == "object" and isinstance(sub.get("properties"), dict):
                    out.update(_flatten_schema_fields(sub, key, depth + 1))
                elif sub.get("type") == "array" and isinstance(sub.get("items"), dict):
                    nested = _flatten_schema_fields(sub["items"], f"{key}[]", depth + 1)
                    if nested:
                        out.update(nested)
                    else:
                        out[key] = "array"
                else:
                    if "example" in sub:
                        out[key] = sub["example"]
                    elif "enum" in sub:
                        out[key] = f"enum{sub['enum']}"
                    else:
                        out[key] = sub.get("type", "any")
    elif schema.get("type") == "array" and isinstance(schema.get("items"), dict):
        out.update(_flatten_schema_fields(schema["items"], f"{prefix}[]" if prefix else "[]", depth + 1))
    return out


def build_compact_openapi_summary(
    openapi_schema: dict,
    dependency_graph: dict | None = None,
    include_paths: list[str] | None = None,
) -> dict:
    """将 OpenAPI Schema 压缩为高信噪比结构摘要，大幅节省 Token 同时保留全部关键契约；
    若指定 include_paths，仅聚焦受影响接口及其前置认证/生产端点。"""
    interfaces = parse_openapi(openapi_schema)
    dep = dependency_graph or build_api_dependency_graph(openapi_schema)

    allowed_paths: set[str] | None = None
    if include_paths:
        allowed_paths = set(include_paths)
        # 自动保留认证前置端点（register/login）和资源生产者端点，保证多步工作流可执行
        for ep in dep.get("auth_endpoints") or []:
            allowed_paths.add(ep["path"])
        for ch in dep.get("resource_chains") or []:
            cons = ch.get("consumer", "")
            prod = ch.get("producer", "")
            cons_path = cons.split(" ", 1)[1] if " " in cons else cons
            prod_path = prod.split(" ", 1)[1] if " " in prod else prod
            if cons_path in allowed_paths and prod_path:
                allowed_paths.add(prod_path)

    ops = []
    for it in interfaces:
        if allowed_paths is not None and it["path"] not in allowed_paths:
            continue
        body_schema = (
            (it.get("request_body") or {})
            .get("content", {})
            .get("application/json", {})
            .get("schema")
        )
        responses_compact = {}
        for st, rdata in (it.get("responses") or {}).items():
            rschema = (
                (rdata.get("content") or {})
                .get("application/json", {})
                .get("schema")
            )
            flat = _flatten_schema_fields(rschema) if rschema else {}
            responses_compact[st] = flat if flat else rdata.get("description", "")

        op_entry: dict[str, Any] = {
            "method": it["method"],
            "path": it["path"],
            "summary": it.get("summary", ""),
        }
        if it.get("security"):
            op_entry["auth"] = True
        params = [f"{p['in']}:{p['name']}" for p in (it.get("parameters") or [])]
        if params:
            op_entry["params"] = params
        if body_schema:
            op_entry["body"] = _flatten_schema_fields(body_schema)
        if responses_compact:
            op_entry["responses"] = responses_compact
        ops.append(op_entry)

    return {
        "api_info": {
            "title": dep.get("title", ""),
            "version": dep.get("version", ""),
            "security_schemes": list((dep.get("security_schemes") or {}).keys()),
        },
        "dependency_graph": {
            "auth_endpoints": [f"{e['role']}: {e['method']} {e['path']}" for e in (dep.get("auth_endpoints") or [])],
            "protected_endpoints": [f"{e['method']} {e['path']}" for e in (dep.get("protected_endpoints") or [])],
            "reset_endpoints": [f"{e['method']} {e['path']}" for e in (dep.get("reset_endpoints") or [])],
            "debug_endpoints": [f"{e['method']} {e['path']}" for e in (dep.get("debug_endpoints") or [])],
            "resource_chains": [
                f"{c['producer']} -> {c['consumer']} ({','.join(c['shared_params'])})"
                for c in (dep.get("resource_chains") or [])
            ],
        },
        "operations": ops,
    }


# ---------- Prompt 构造 ----------

def build_workflow_prompts(compact_summary: dict,
                           rag_context: str = "",
                           include_security: bool = True) -> tuple[str, str]:
    """构造多接口有状态 & 安全测试工作流的 System / User Prompt"""
    rag_trimmed = rag_context.strip()[:600] if rag_context else ""
    rag_section = rag_trimmed if rag_trimmed else "（严格依据 OpenAPI 与 OWASP API 测试准则设计）"

    security_guidance = """
## 必须覆盖的测试类别（仅在 OpenAPI 中存在对应接口时生成）
1. **stateful_crud（有状态正向业务闭环）**：注册新用户（用户名含 `{{run_id}}`，邮箱使用简洁字母数字格式如 `alice{{run_id}}@mail.com` / `newalice{{run_id}}@mail.com`，避免多余下划线以兼容严格邮箱正则）→ 登录提取 JWT → 访问受保护用户信息端点 → 创建资源并查询自己的资源 → 更新自身属性（如 email）并验证生效。
2. **auth（鉴权访问控制）**：不携带 Authorization Header 或携带非法 Bearer Token 访问声明了 `requires_auth=true` 的受保护端点，断言返回 `status_in: [401, 403]`。
3. **bola（跨用户对象级越权，Broken Object Level Authorization）**：
   - **跨用户读取**：若存在用户创建私有资源并按资源标识读取的链路（User A 创建带 secret 的资源，User B 携带自己的 Token 请求 User A 的资源），断言 User B 应被拒绝（`status_in: [401, 403, 404]`）且响应体不含 User A 的私密内容（`body_not_contains`）。
   - **跨用户篡改（基于效果验证，避免误报）**：若存在按 `{username}` 修改密码/邮箱等属性的受保护端点：User A 注册后，User B 携带自己的 Token 尝试修改 User A 的密码；**篡改请求步骤本身只断言 `not_server_error`（因为部分安全实现会忽略路径参数仅修改调用者自身并返回 204）**，核心安全断言放在后续验证步骤——验证 User A 仍能用**原密码**正常登录并拿到非空 `auth_token`（`json_field_exists`），证明受害者数据未被越权篡改。
4. **mass_assignment（批量赋值提权检测）**：若存在注册接口且响应/用户信息包含 `admin` 或角色字段，在注册请求体中额外传入 `"admin": true`，登录后调用个人信息端点，断言 `admin` 字段仍为 `false`（`json_field_equals`）。
5. **bfla（功能级越权）**：普通非管理员用户携带自己的 Token 调用明确标注“仅管理员可用（Only Admins）”的接口（如删除用户），断言返回 `status_in: [401, 403]`。
6. **input_validation（路径/查询参数注入健壮性）**：对按标识查询用户的 GET 端点，在 `path_params` 中传入含单引号布尔逻辑的非法标识（如 `nonexistent_{{run_id}}' OR '1'='1`），断言接口应将其视作不存在或非法输入（`status_in: [400, 404, 422]`），不得返回 200 泄露其他用户记录。
7. **enumeration（登录错误提示枚举一致性）**：先注册一个测试用户；再用不存在的用户名登录并提取响应 `message` 到变量（如 `msg_missing`），**该步骤状态码断言放宽为 `status_in: [200, 400, 401]`（兼容部分 API 以 HTTP 200 返回 `status=fail` 的设计）**；再用已注册用户名 + 错误密码登录，同样允许 `status_in: [200, 400, 401]`，并用 `same_as_var` 断言响应 `message` 与 `msg_missing` 完全一致（防止通过差异化提示枚举账号与密码）。
8. **data_exposure（调试/敏感数据泄露）**：若存在 debug 或列表端点且 schema/描述涉及敏感字段（如 `password`），请求该端点并断言响应中不得暴露明文密码（`body_not_contains: "\"password\""`）。
""" if include_security else """
## 覆盖类别
- 仅设计有状态正向业务闭环（stateful_crud）与基础鉴权校验（auth）。
"""

    system_prompt = f"""你是一名资深 API 测试架构师与安全 QA 专家，擅长根据 OpenAPI 规范与接口依赖图设计**多接口状态依赖工作流**与**安全回归测试用例**。

## 核心测试判定原则（Oracle 纪律，极重要）
- 所有断言必须表达**“安全、合规 API 应满足的预期契约”**。
- 当被测服务存在真实漏洞（如 BOLA 越权成功、Mass Assignment 变成 admin、SQL 注入返回 200、错误消息泄露账号是否存在、明文密码泄露）时，对应断言应当 **FAIL** 以检出真实缺陷；当服务已修复（安全模式）时，对应断言应当 **PASS**，避免误报！
- 禁止为“重置数据库”类端点（如 `/createdb`）设计单独的破坏性工作流（测试框架会在 suite 开始前统一初始化数据）。
- 每一个工作流必须**自给自足、数据隔离**：凡是新建的用户名、邮箱、书籍标题等唯一标识，必须嵌入内置模板变量 `{{{{run_id}}}}`（例如 `alice_{{{{run_id}}}}`、`book_{{{{run_id}}}}`），绝不硬编码会与历史数据冲突的静态用户名或标题。
- 严格只使用 OpenAPI 中真实存在的 `method` 与 `path` 模板，路径参数统一放在 `path_params` 中（例如 `path: "/books/v1/{{book_title}}"`, `path_params: {{"book_title": "book_{{{{run_id}}}}"}}`），以便确定性生成器正确做 URL 编码！
- `extract` 仅从当前步骤的 JSON 响应中按点分路径提取字段（例如 `"token_a": "auth_token"` 或 `"msg_missing": "message"`），后续步骤通过 `{{{{token_a}}}}` 引用；严禁引用未在前面步骤提取的变量。
{security_guidance}
## 参考测试规范（RAG 检索）
{rag_section}

## 严格输出格式（只输出合法、精简 JSON，禁止 Markdown 代码块或任何解释文字）
- 省略为空的 `path_params` / `query_params` / `headers` / `extract` / `body` 字段，保持 JSON 紧凑；
- `title` / `description` / `step.name` 保持 1 句简明描述（避免冗长输出）。
{{
  "suite_name": "api_stateful_security_suite",
  "workflows": [
    {{
      "workflow_id": "WF_BOLA_BOOK_001",
      "title": "简明标题",
      "feature": "模块名",
      "story": "场景名",
      "category": "stateful_crud|auth|bola|bfla|mass_assignment|input_validation|data_exposure|enumeration|business_logic",
      "severity": "blocker|critical|normal|minor|trivial",
      "description": "一句话说明预期安全/业务契约",
      "steps": [
        {{
          "name": "步骤名",
          "method": "GET|POST|PUT|PATCH|DELETE",
          "path": "/exact/openapi/path/{{param}}",
          "path_params": {{}},
          "headers": {{}},
          "body": {{}},
          "extract": {{}},
          "assertions": [
            {{"type": "status_code", "expected": 200}}
          ]
        }}
      ]
    }}
  ]
}}

## 支持的断言类型（assertions[*].type 只能取以下枚举）
- `status_code`: `{{"type": "status_code", "expected": 200}}`
- `status_in`: `{{"type": "status_in", "expected": [401, 403, 404]}}`
- `status_not_in`: `{{"type": "status_not_in", "expected": [200, 500]}}`
- `json_field_equals`: `{{"type": "json_field_equals", "path": "data.admin", "expected": false}}`
- `json_field_not_equals`: `{{"type": "json_field_not_equals", "path": "status", "expected": "fail"}}`
- `json_field_exists`: `{{"type": "json_field_exists", "path": "auth_token"}}`
- `json_field_absent`: `{{"type": "json_field_absent", "path": "password"}}`
- `body_contains`: `{{"type": "body_contains", "expected": "success"}}`
- `body_not_contains`: `{{"type": "body_not_contains", "expected": "secret_{{{{run_id}}}}"}}`
- `same_as_var`: `{{"type": "same_as_var", "path": "message", "var": "msg_missing"}}`
- `not_server_error`: `{{"type": "not_server_error"}}`
"""

    user_prompt = (
        "请基于以下 OpenAPI 摘要与接口依赖图，设计完整的多接口有状态与安全验证工作流套件（建议 8~10 条高质量独立工作流，覆盖正向业务闭环与所有适用的安全类别）：\n\n"
        + json.dumps(compact_summary, ensure_ascii=False, indent=2)
        + "\n\n只输出合法 JSON。"
    )
    return system_prompt, user_prompt


# ---------- 确定性契约守门校验 ----------

def _compile_openapi_route_patterns(openapi_schema: dict) -> list[tuple[str, str, re.Pattern]]:
    """将 OpenAPI 中所有 (METHOD, path_template) 编译为路径匹配正则"""
    interfaces = parse_openapi(openapi_schema)
    routes = []
    for it in interfaces:
        method = it["method"].upper()
        tpl = it["path"]
        # 把 {param} 转成单段通配 [^/]+
        parts = _OPENAPI_PARAM_RE.split(tpl)
        regex_str = "^" + "[^/]+".join(re.escape(p) for p in parts) + "$"
        routes.append((method, tpl, re.compile(regex_str)))
    return routes


def _match_openapi_route(method: str, path: str,
                         routes: list[tuple[str, str, re.Pattern]]) -> str | None:
    """校验 (method, path) 是否匹配 OpenAPI 中声明的某条路由（支持模板路径或含 {{var}} 的路径）"""
    m = str(method or "").upper()
    p = str(path or "").strip()
    if not p.startswith("/"):
        p = "/" + p
    # 1. 先精确匹配 OpenAPI 路径模板
    for rm, rtpl, _ in routes:
        if rm == m and rtpl == p:
            return rtpl
    # 2. 把 {{var}} 替换为占位段再做正则匹配
    probe = _TEMPLATE_VAR_RE.sub("__var__", p)
    for rm, rtpl, pat in routes:
        if rm == m and pat.match(probe):
            return rtpl
    return None


def _collect_template_vars(obj: Any) -> set[str]:
    """递归收集 JSON 对象中所有 {{var}} 变量引用"""
    found: set[str] = set()
    if isinstance(obj, str):
        found.update(_TEMPLATE_VAR_RE.findall(obj))
    elif isinstance(obj, dict):
        for k, v in obj.items():
            found.update(_collect_template_vars(k))
            found.update(_collect_template_vars(v))
    elif isinstance(obj, list):
        for item in obj:
            found.update(_collect_template_vars(item))
    return found


def _validate_assertion(assertion: Any, defined_vars: set[str]) -> str | None:
    if not isinstance(assertion, dict):
        return "assertion 必须是 dict"
    atype = assertion.get("type")
    if atype not in VALID_ASSERTION_TYPES:
        return f"不支持的 assertion.type: {atype!r}"
    if atype == "status_code" and not isinstance(assertion.get("expected"), int):
        return "status_code 的 expected 必须是 int"
    if atype in ("status_in", "status_not_in"):
        exp = assertion.get("expected")
        if not isinstance(exp, list) or not exp or not all(isinstance(x, int) for x in exp):
            return f"{atype} 的 expected 必须是非空 int 列表"
    if atype in ("json_field_equals", "json_field_not_equals", "json_field_exists", "json_field_absent"):
        if not isinstance(assertion.get("path"), str) or not assertion["path"].strip():
            return f"{atype} 缺少有效 path"
    if atype in ("body_contains", "body_not_contains"):
        if "expected" not in assertion or assertion["expected"] is None:
            return f"{atype} 缺少 expected"
    if atype == "same_as_var":
        if not isinstance(assertion.get("path"), str) or not assertion["path"].strip():
            return "same_as_var 缺少 path"
        var_name = assertion.get("var")
        if not isinstance(var_name, str) or var_name not in defined_vars:
            return f"same_as_var 引用了未定义变量: {var_name!r}"
    # 检查断言字段中的 {{var}} 引用
    used_vars = _collect_template_vars(assertion)
    missing = used_vars - defined_vars
    if missing:
        return f"assertion 引用了未定义变量: {sorted(missing)}"
    return None


def validate_workflow_suite(suite: dict, openapi_schema: dict) -> tuple[dict, list[dict]]:
    """
    确定性工作流契约守门：
    - 过滤不合法/幻觉接口/悬空变量/非法断言的 workflow
    - 规范化 severity、category、steps 缺省字段
    - 返回 (cleaned_suite, rejected_workflows)
    """
    if not isinstance(suite, dict):
        return {"suite_name": "invalid", "workflows": []}, [
            {"workflow_id": "<root>", "reasons": ["顶层结果不是 dict"]}
        ]

    raw_workflows = suite.get("workflows")
    if not isinstance(raw_workflows, list):
        return {"suite_name": suite.get("suite_name", "suite"), "workflows": []}, [
            {"workflow_id": "<root>", "reasons": ["缺少 workflows 列表"]}
        ]

    routes = _compile_openapi_route_patterns(openapi_schema)
    valid_workflows = []
    rejected = []
    seen_ids: set[str] = set()

    for idx, wf in enumerate(raw_workflows, 1):
        if not isinstance(wf, dict):
            rejected.append({"workflow_id": f"#{idx}", "reasons": ["workflow 不是 dict"]})
            continue

        wf_id = str(wf.get("workflow_id") or f"WF_{idx:03d}").strip()
        if wf_id in seen_ids:
            wf_id = f"{wf_id}_{idx}"
        seen_ids.add(wf_id)

        reasons: list[str] = []
        steps = wf.get("steps")
        if not isinstance(steps, list) or not steps:
            reasons.append("steps 必须是非空列表")
            rejected.append({"workflow_id": wf_id, "reasons": reasons})
            continue

        defined_vars: set[str] = {"run_id"}
        initial_vars = wf.get("variables")
        if isinstance(initial_vars, dict):
            defined_vars.update(str(k) for k in initial_vars.keys())

        normalized_steps = []
        for s_idx, step in enumerate(steps, 1):
            if not isinstance(step, dict):
                reasons.append(f"step #{s_idx} 不是 dict")
                continue

            method = str(step.get("method") or "").upper()
            path = str(step.get("path") or "").strip()
            matched_route = _match_openapi_route(method, path, routes)
            if matched_route is None:
                reasons.append(f"step #{s_idx} 引用了 OpenAPI 中不存在的接口: {method} {path}")
                continue

            path_params = step.get("path_params") if isinstance(step.get("path_params"), dict) else {}
            query_params = step.get("query_params") if isinstance(step.get("query_params"), dict) else {}
            headers = step.get("headers") if isinstance(step.get("headers"), dict) else {}
            body = step.get("body")
            extract = step.get("extract") if isinstance(step.get("extract"), dict) else {}
            assertions = step.get("assertions") if isinstance(step.get("assertions"), list) else []

            # 校验路径模板里每个 {param} 都在 path_params 中提供（当 step.path 为模板时）
            needed_path_params = re.findall(r"(?<!\{)\{([a-zA-Z_][a-zA-Z0-9_]*)\}(?!\})", path)
            missing_pp = [p for p in needed_path_params if p not in path_params]
            if missing_pp:
                reasons.append(f"step #{s_idx} 缺少路径参数 path_params: {missing_pp}")

            # 校验请求中的 {{var}} 引用是否已定义
            used_in_req = (
                _collect_template_vars(path)
                | _collect_template_vars(path_params)
                | _collect_template_vars(query_params)
                | _collect_template_vars(headers)
                | _collect_template_vars(body)
            )
            missing_vars = used_in_req - defined_vars
            if missing_vars:
                reasons.append(f"step #{s_idx} 引用了未提前提取的变量: {sorted(missing_vars)}")

            # 校验断言（可使用本步及之前定义的变量）
            for a_idx, assertion in enumerate(assertions, 1):
                err = _validate_assertion(assertion, defined_vars)
                if err:
                    reasons.append(f"step #{s_idx} assertion #{a_idx}: {err}")

            # 注册本步骤提取的变量供后续步骤使用
            clean_extract = {}
            for var_name, expr in extract.items():
                if isinstance(var_name, str) and var_name.isidentifier() and isinstance(expr, str) and expr.strip():
                    clean_extract[var_name] = expr.strip()
                    defined_vars.add(var_name)
                else:
                    reasons.append(f"step #{s_idx} 非法 extract 映射: {var_name!r} -> {expr!r}")

            normalized_step = {
                "name": str(step.get("name") or f"Step {s_idx}: {method} {path}"),
                "method": method,
                "path": path,
                "openapi_route": matched_route,
                "path_params": path_params,
                "query_params": query_params,
                "headers": headers,
                "body": body,
                "extract": clean_extract,
                "assertions": assertions,
            }
            if isinstance(step.get("db_checks"), list) and step["db_checks"]:
                normalized_step["db_checks"] = step["db_checks"]
            normalized_steps.append(normalized_step)

        if reasons:
            rejected.append({"workflow_id": wf_id, "reasons": reasons})
            continue

        cat = str(wf.get("category") or "business_logic").lower()
        if cat not in VALID_WORKFLOW_CATEGORIES:
            cat = "business_logic"

        sev_raw = str(wf.get("severity") or "normal").lower()
        severity = SEVERITY_ALIAS.get(sev_raw, "normal")

        valid_workflows.append({
            "workflow_id": wf_id,
            "title": str(wf.get("title") or wf_id),
            "feature": str(wf.get("feature") or "API Workflows"),
            "story": str(wf.get("story") or cat),
            "category": cat,
            "severity": severity,
            "description": str(wf.get("description") or ""),
            "variables": initial_vars if isinstance(initial_vars, dict) else {},
            "steps": normalized_steps,
        })

    cleaned = {
        "suite_name": str(suite.get("suite_name") or "api_workflow_suite"),
        "workflows": valid_workflows,
    }
    return cleaned, rejected


# ---------- 主生成入口 ----------

def generate_workflow_suite(
    openapi_schema: dict,
    dependency_graph: dict | None = None,
    rag_context: str = "",
    include_security: bool = True,
    llm_call=None,
    max_retries: int = 1,
    include_paths: list[str] | None = None,
) -> dict:
    """
    从 OpenAPI 规范生成并校验多接口有状态 & 安全测试工作流套件。
    支持传入 include_paths（如来自 Git Diff 精准触发）将生成范围限定在变更接口及其依赖链。
    """
    dep = dependency_graph or build_api_dependency_graph(openapi_schema)
    compact = build_compact_openapi_summary(openapi_schema, dep, include_paths=include_paths)
    sys_prompt, usr_prompt = build_workflow_prompts(
        compact, rag_context=rag_context, include_security=include_security
    )
    if include_paths:
        usr_prompt += (
            f"\n\n【增量回归聚焦】本次变更仅涉及以下核心路径：{include_paths}，"
            "请围绕这些路径（可调用摘要中的认证/生产前置接口）设计精简高价值工作流（2~5 条即可）。"
        )

    caller = llm_call or call_llm_with_usage
    total_usage = {
        "model": config.get_llm_config()["model"],
        "prompt_tokens": 0,
        "completion_tokens": 0,
        "reasoning_tokens": 0,
        "total_tokens": 0,
        "latency_ms": 0.0,
        "calls": 0,
        "finish_reasons": [],
    }

    parsed = None
    last_error = ""
    for attempt in range(max_retries + 1):
        raw = caller(
            sys_prompt,
            usr_prompt,
            temperature=config.LLM_TEMPERATURE_CASES,
            response_format={"type": "json_object"},
        )
        total_usage["calls"] += 1
        if isinstance(raw, tuple) and len(raw) == 2:
            resp_text, u = raw
            if isinstance(u, dict):
                total_usage["model"] = u.get("model", total_usage["model"])
                total_usage["prompt_tokens"] += int(u.get("prompt_tokens", 0) or 0)
                total_usage["completion_tokens"] += int(u.get("completion_tokens", 0) or 0)
                total_usage["reasoning_tokens"] += int(u.get("reasoning_tokens", 0) or 0)
                total_usage["total_tokens"] += int(u.get("total_tokens", 0) or 0)
                if u.get("finish_reason"):
                    total_usage["finish_reasons"].append(u["finish_reason"])
                total_usage["latency_ms"] = round(
                    total_usage["latency_ms"] + float(u.get("latency_ms", 0.0) or 0.0), 1
                )
        else:
            resp_text = str(raw or "")

        candidate = config.parse_lenient_json(resp_text)
        if isinstance(candidate, dict) and isinstance(candidate.get("workflows"), list) and candidate["workflows"]:
            parsed = candidate
            break
        fr = total_usage["finish_reasons"][-1] if total_usage["finish_reasons"] else ""
        last_error = f"attempt {attempt + 1}: LLM 输出不是有效的 workflows JSON (finish_reason={fr}, len={len(resp_text)})"

    if parsed is None:
        return {
            "suite": {"suite_name": "failed_generation", "workflows": []},
            "rejected_workflows": [{"workflow_id": "<llm>", "reasons": [last_error]}],
            "dependency_graph": dep,
            "usage": total_usage,
            "generated_count": 0,
            "valid_count": 0,
            "rejected_count": 1,
        }

    generated_count = len(parsed.get("workflows", []))
    cleaned_suite, rejected = validate_workflow_suite(parsed, openapi_schema)

    return {
        "suite": cleaned_suite,
        "rejected_workflows": rejected,
        "dependency_graph": dep,
        "usage": total_usage,
        "generated_count": generated_count,
        "valid_count": len(cleaned_suite["workflows"]),
        "rejected_count": len(rejected),
    }
