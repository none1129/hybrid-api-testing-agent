# -*- coding: utf-8 -*-
"""
API Schema 解析器 - AI 测试流水线第一阶段

功能：FastAPI app -> OpenAPI Schema -> 结构化接口描述 JSON

说明：
1. 通过 app.openapi() 获取 OpenAPI Schema
2. 解析 paths 下的每个 path + HTTP method
3. 提取 summary / description / parameters / requestBody / responses
4. 自动展开 $ref 引用（#/components/schemas/...），输出结构化 JSON

本阶段不涉及 LLM / RAG / 测试用例生成 / Agent 调度。
"""

import os
import re
import json
from typing import Any, List

import httpx
import yaml


# 合法的 HTTP 方法（小写）。用白名单过滤，避免把 summary/description
# /servers/parameters 等 path item 字段误解析为接口。
HTTP_METHODS = {"get", "post", "put", "delete", "patch", "head", "options"}


def _resolve_ref(ref: str, root: dict) -> dict:
    """解析 $ref 引用，例如 '#/components/schemas/LoginRequest'"""
    if not isinstance(ref, str) or not ref.startswith("#/"):
        return {"$ref": ref} if isinstance(ref, str) else {}
    parts = ref.lstrip("#/").split("/")
    node: Any = root
    for part in parts:
        if isinstance(node, dict) and part in node:
            node = node[part]
        else:
            return {"$ref": ref}
    return node if isinstance(node, dict) else {"$ref": ref}


def _resolve_node(node: Any, root: dict, depth: int = 0) -> Any:
    """递归展开节点中的 $ref。限制深度避免自引用 schema 无限递归。"""
    if depth > 6:
        return node
    if isinstance(node, dict):
        # 仅当 $ref 独占一个 dict 时才展开（OpenAPI 规范约定）
        if "$ref" in node and len(node) == 1:
            return _resolve_node(_resolve_ref(node["$ref"], root), root, depth + 1)
        return {k: _resolve_node(v, root, depth + 1) for k, v in node.items()}
    if isinstance(node, list):
        return [_resolve_node(item, root, depth + 1) for item in node]
    return node


def _parse_parameters(parameters: Any, root: dict) -> list:
    """解析 parameters 列表（展开 $ref）"""
    if not isinstance(parameters, list) or not parameters:
        return []
    result = []
    for param in parameters:
        if not isinstance(param, dict):
            continue
        resolved = _resolve_node(param, root)
        result.append({
            "name": resolved.get("name", ""),
            "in": resolved.get("in", ""),
            "required": resolved.get("required", False),
            "description": resolved.get("description", ""),
            "schema": resolved.get("schema", {}),
        })
    return result


def _parse_request_body(body: Any, root: dict) -> dict:
    """解析 requestBody（展开 $ref）"""
    if not isinstance(body, dict) or not body:
        return {}
    resolved = _resolve_node(body, root)
    return {
        "required": resolved.get("required", False),
        "description": resolved.get("description", ""),
        "content": resolved.get("content", {}),
    }


def _parse_responses(responses: Any, root: dict) -> dict:
    """解析 responses（展开 $ref）"""
    if not isinstance(responses, dict) or not responses:
        return {}
    result = {}
    for status, resp in responses.items():
        if not isinstance(resp, dict):
            continue
        resolved = _resolve_node(resp, root)
        result[status] = {
            "description": resolved.get("description", ""),
            "content": resolved.get("content", {}),
        }
    return result


def parse_openapi(openapi_schema: dict) -> list[dict]:
    """
    解析 OpenAPI Schema，提取接口信息列表

    参数:
        openapi_schema: OpenAPI 字典（app.openapi() 的返回值）

    返回:
        接口描述列表，每项包含:
        - path: 接口路径
        - method: HTTP 方法（大写）
        - summary: 摘要
        - description: 描述
        - parameters: 参数列表（含 path/query/header/cookie 参数）
        - request_body: 请求体（无则为 {}）
        - responses: 响应字典，key 为状态码字符串
    """
    if not isinstance(openapi_schema, dict):
        raise TypeError("openapi_schema 必须是 dict")

    paths = openapi_schema.get("paths")
    if not isinstance(paths, dict) or not paths:
        return []

    # 整个 schema 作为 root，用于解析 #/components/... 引用
    root = openapi_schema

    interfaces: list[dict] = []
    for path, path_item in paths.items():
        if not isinstance(path_item, dict):
            continue

        # path 级别共享的 parameters（会被该 path 下所有 method 继承）
        path_level_params = path_item.get("parameters", [])

        for key, operation in path_item.items():
            # 仅处理合法 HTTP 方法，排除 summary/description/servers/parameters 等
            if key.lower() not in HTTP_METHODS:
                continue
            if not isinstance(operation, dict):
                continue

            # 合并 path 级别 + operation 级别的 parameters
            all_params = (path_level_params or []) + (operation.get("parameters", []) or [])

            item = {
                "path": path,
                "method": key.lower().upper(),
                "summary": operation.get("summary", ""),
                "description": operation.get("description", ""),
                "parameters": _parse_parameters(all_params, root),
                "request_body": _parse_request_body(operation.get("requestBody"), root),
                "responses": _parse_responses(operation.get("responses", {}), root),
            }
            if "security" in operation:
                item["security"] = operation.get("security", [])
            if "tags" in operation:
                item["tags"] = operation.get("tags", [])
            if "operationId" in operation:
                item["operation_id"] = operation.get("operationId", "")

            interfaces.append(item)

    return interfaces


def extract_openapi_from_app(app) -> list[dict]:
    """
    从 FastAPI app 中获取 OpenAPI Schema 并解析为接口列表

    参数:
        app: FastAPI 实例（需具备 openapi() 方法）

    返回:
        接口描述列表
    """
    if app is None:
        raise ValueError("app 不能为 None")
    if not hasattr(app, "openapi") or not callable(getattr(app, "openapi")):
        raise TypeError("app 不是 FastAPI 应用（缺少 openapi 方法）")

    schema = app.openapi()
    return parse_openapi(schema)


def load_openapi_spec(source: str, timeout: float = 15.0) -> dict:
    """
    从本地 JSON/YAML 文件或 HTTP(S) URL 加载原始 OpenAPI Schema 字典。

    参数:
        source: 本地文件路径（.yml/.yaml/.json）或 OpenAPI URL
        timeout: HTTP 请求超时秒数

    返回:
        原始 OpenAPI dict
    """
    if not isinstance(source, str) or not source.strip():
        raise ValueError("source 必须是非空文件路径或 URL")

    src = source.strip()
    if src.startswith(("http://", "https://")):
        resp = httpx.get(src, timeout=timeout, follow_redirects=True)
        resp.raise_for_status()
        content_type = resp.headers.get("content-type", "").lower()
        text = resp.text
        if "json" in content_type or text.lstrip().startswith("{"):
            data = resp.json()
        else:
            data = yaml.safe_load(text)
    else:
        if not os.path.exists(src):
            raise FileNotFoundError(f"OpenAPI 规范文件不存在: {src}")
        with open(src, "r", encoding="utf-8") as f:
            raw = f.read()
        if src.lower().endswith(".json"):
            data = json.loads(raw)
        else:
            data = yaml.safe_load(raw)

    if not isinstance(data, dict):
        raise ValueError("加载到的 OpenAPI 规范必须是 dict")
    return data


def extract_security_schemes(openapi_schema: dict) -> dict:
    """提取 OpenAPI components.securitySchemes 与全局 security 定义"""
    if not isinstance(openapi_schema, dict):
        return {"schemes": {}, "global_security": []}
    components = openapi_schema.get("components") or {}
    schemes = components.get("securitySchemes") or {}
    global_security = openapi_schema.get("security") or []
    return {
        "schemes": schemes if isinstance(schemes, dict) else {},
        "global_security": global_security if isinstance(global_security, list) else [],
    }


def _collect_schema_fields(schema: Any, depth: int = 0) -> set[str]:
    """递归提取 JSON Schema 中所有 properties 字段名"""
    if depth > 6 or not isinstance(schema, dict):
        return set()
    fields: set[str] = set()
    props = schema.get("properties")
    if isinstance(props, dict):
        for name, sub in props.items():
            fields.add(str(name))
            fields.update(_collect_schema_fields(sub, depth + 1))
    items = schema.get("items")
    if isinstance(items, dict):
        fields.update(_collect_schema_fields(items, depth + 1))
    return fields


def _extract_response_fields(iface: dict) -> set[str]:
    fields: set[str] = set()
    for status, resp in (iface.get("responses") or {}).items():
        if not str(status).startswith("2"):
            continue
        content = resp.get("content") or {}
        for media in content.values():
            if isinstance(media, dict):
                fields.update(_collect_schema_fields(media.get("schema")))
    return fields


def _extract_request_fields(iface: dict) -> set[str]:
    content = (iface.get("request_body") or {}).get("content") or {}
    fields: set[str] = set()
    for media in content.values():
        if isinstance(media, dict):
            fields.update(_collect_schema_fields(media.get("schema")))
    return fields


def build_api_dependency_graph(openapi_schema: dict) -> dict:
    """
    基于 OpenAPI 规范自动构建接口鉴权拓扑与资源依赖图：
    - auth_endpoints: 注册 / 登录 / 签发 Token 的接口
    - protected_endpoints: 声明了 security 的受保护接口
    - reset_endpoints: 数据库初始化/重置类接口（如 /createdb）
    - debug_endpoints: 疑似调试/内部信息暴露接口（如 /_debug）
    - resource_chains: 生产者 -> 消费者链路（例如 POST /books/v1 -> GET /books/v1/{book_title}）
    """
    interfaces = parse_openapi(openapi_schema)
    sec_info = extract_security_schemes(openapi_schema)
    has_global_sec = bool(sec_info["global_security"])

    auth_endpoints: list[dict] = []
    protected_endpoints: list[dict] = []
    reset_endpoints: list[dict] = []
    debug_endpoints: list[dict] = []
    producers: list[dict] = []
    consumers: list[dict] = []

    token_keywords = ("token", "auth_token", "access_token", "jwt")
    reset_keywords = ("createdb", "reset", "seed", "initdb")

    for iface in interfaces:
        method = iface["method"]
        path = iface["path"]
        lower_path = path.lower()
        summary = (iface.get("summary") or "").lower()
        req_fields = _extract_request_fields(iface)
        resp_fields = _extract_response_fields(iface)
        path_params = [
            p["name"] for p in (iface.get("parameters") or []) if p.get("in") == "path"
        ]

        # 鉴权要求判定
        op_sec = iface.get("security")
        requires_auth = bool(op_sec) if op_sec is not None else has_global_sec
        if requires_auth:
            protected_endpoints.append({
                "method": method,
                "path": path,
                "security": op_sec if op_sec is not None else sec_info["global_security"],
                "path_params": path_params,
            })

        # 注册 / 登录 / Token 签发接口识别
        is_token_issuer = any(k in f.lower() for f in resp_fields for k in token_keywords)
        is_register = ("register" in lower_path or "signup" in lower_path) and method == "POST"
        is_login = ("login" in lower_path or "signin" in lower_path or is_token_issuer) and method == "POST"
        if is_register or is_login:
            token_fields = [f for f in sorted(resp_fields) if any(k in f.lower() for k in token_keywords)]
            auth_endpoints.append({
                "role": "register" if is_register and not is_login else "login",
                "method": method,
                "path": path,
                "request_fields": sorted(req_fields),
                "token_fields": token_fields,
            })

        # 重置 / 初始化接口识别
        if any(k in lower_path for k in reset_keywords):
            reset_endpoints.append({"method": method, "path": path, "summary": iface.get("summary", "")})

        # 调试 / 内部接口识别
        if "debug" in lower_path or "debug" in summary:
            debug_endpoints.append({
                "method": method,
                "path": path,
                "response_fields": sorted(resp_fields),
            })

        # 资源生产者 vs 消费者识别
        if method == "POST" and (req_fields or resp_fields):
            producers.append({
                "method": method,
                "path": path,
                "fields": req_fields | resp_fields,
                "requires_auth": requires_auth,
            })
        if path_params:
            consumers.append({
                "method": method,
                "path": path,
                "path_params": path_params,
                "requires_auth": requires_auth,
            })

    # 构建生产者 -> 消费者边
    resource_chains: list[dict] = []
    for prod in producers:
        prod_prefix = prod["path"].rstrip("/")
        for cons in consumers:
            shared = sorted(set(cons["path_params"]) & prod["fields"])
            same_prefix = cons["path"].startswith(prod_prefix + "/")
            # 例如 /users/v1/register 产出 username -> /users/v1/{username}/* 消费 username
            if shared or same_prefix:
                resource_chains.append({
                    "producer": f"{prod['method']} {prod['path']}",
                    "consumer": f"{cons['method']} {cons['path']}",
                    "shared_params": shared or cons["path_params"],
                    "consumer_requires_auth": cons["requires_auth"],
                })

    return {
        "title": (openapi_schema.get("info") or {}).get("title", ""),
        "version": (openapi_schema.get("info") or {}).get("version", ""),
        "total_operations": len(interfaces),
        "security_schemes": sec_info["schemes"],
        "auth_endpoints": auth_endpoints,
        "protected_endpoints": protected_endpoints,
        "reset_endpoints": reset_endpoints,
        "debug_endpoints": debug_endpoints,
        "resource_chains": resource_chains,
    }


if __name__ == "__main__":
    # 自演示：用最小 FastAPI 验证
    from fastapi import FastAPI
    from pydantic import BaseModel
    import json

    class Login(BaseModel):
        username: str
        password: str

    demo = FastAPI()

    @demo.get("/users/{id}", summary="获取用户")
    def get_user(id: int):
        return {"id": id}

    @demo.post("/login", summary="用户登录")
    def login(body: Login):
        return {"token": "x"}

    result = parse_openapi(demo.openapi())
    print(f"解析到 {len(result)} 个接口")
    print(json.dumps(result, ensure_ascii=False, indent=2))
