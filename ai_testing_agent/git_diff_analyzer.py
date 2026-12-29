# -*- coding: utf-8 -*-
"""
Git Diff 变更接口精准触发分析器（模块 3）

核心能力：
1. OpenAPI 规范 Diff（diff_openapi_specs）：直接对比新旧 OpenAPI Schema，识别新增/修改/删除的接口。
2. 后端源码 Git Diff 映射（analyze_git_diff_impact）：
   - 解析 `git diff`（或外部传入的 unified diff 文本），提取变更文件、变更函数与变更行
   - 支持 **Connexion `operationId` 精准映射**（如 `api_views/books.py` 中修改 `def get_by_title`
     → 自动命中 VAmPI 的 `operationId: api_views.books.get_by_title` → `GET /books/v1/{book_title}`）
   - 支持 **FastAPI / Flask 路由装饰器扫描**（`@app.get(...)`、`@router.post(...)`、`@bp.route(...)`）
   - 支持 **模块/模型关联回退**（如修改 `models/books_model.py` → 自动关联 books 标签/路径下的接口）
3. 依赖图前置链扩展（expand_impacted_endpoints）：
   - 联动 `api_schema_parser.build_api_dependency_graph()`，对受保护接口或消费者接口自动补齐
     前置认证/生产端点（例如变更 `GET /books/v1/{book_title}` 自动补齐 `register`/`login`/`POST /books/v1`）
   - 输出 `direct_changed_endpoints`、`prerequisite_endpoints`、`include_paths` 以及 `scope_reduction_pct`，
     直接驱动 Engine A 与 Engine B 精准增量回归。
"""

import os
import re
import json
import subprocess
from typing import Any

import yaml

from .api_schema_parser import (
    HTTP_METHODS,
    load_openapi_spec,
    parse_openapi,
    build_api_dependency_graph,
)


_DIFF_FILE_RE = re.compile(r"^diff --git a/(.+?) b/(.+?)$")
_HUNK_HEADER_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@(?:\s*(.*))?$")
_PY_FUNC_RE = re.compile(r"^\s*(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(")
_FASTAPI_ROUTE_RE = re.compile(
    r"@\w+\.(get|post|put|delete|patch|head|options)\(\s*['\"]([^'\"]+)['\"]",
    re.IGNORECASE,
)
_FLASK_ROUTE_RE = re.compile(
    r"@\w+\.route\(\s*['\"]([^'\"]+)['\"](?:[^)]*methods\s*=\s*\[([^\]]+)\])?",
    re.IGNORECASE,
)


# ---------- 1. OpenAPI Spec Diff ----------

def _normalize_ops_map(openapi_schema: dict) -> dict[tuple[str, str], dict]:
    ops: dict[tuple[str, str], dict] = {}
    for it in parse_openapi(openapi_schema):
        ops[(it["method"].upper(), it["path"])] = it
    return ops


def diff_openapi_specs(old_spec: dict, new_spec: dict) -> dict[str, Any]:
    """对比新旧两份 OpenAPI Schema，识别新增/变更/删除的接口清单"""
    old_map = _normalize_ops_map(old_spec or {})
    new_map = _normalize_ops_map(new_spec or {})

    added = []
    removed = []
    modified = []

    for key, new_op in new_map.items():
        if key not in old_map:
            added.append({"method": key[0], "path": key[1], "reason": "openapi_added"})
        elif json.dumps(old_map[key], sort_keys=True) != json.dumps(new_op, sort_keys=True):
            changed_fields = [
                f for f in ("parameters", "request_body", "responses", "security", "summary", "description")
                if old_map[key].get(f) != new_op.get(f)
            ]
            modified.append({
                "method": key[0],
                "path": key[1],
                "changed_fields": changed_fields,
                "reason": f"openapi_modified({','.join(changed_fields)})",
            })

    for key in old_map:
        if key not in new_map:
            removed.append({"method": key[0], "path": key[1], "reason": "openapi_removed"})

    return {
        "added": added,
        "modified": modified,
        "removed": removed,
        "changed_endpoints": [f"{x['method']} {x['path']}" for x in (added + modified)],
    }


# ---------- 2. Unified Diff 解析 ----------

def parse_unified_diff(diff_text: str) -> list[dict[str, Any]]:
    """
    解析 git unified diff 文本，提取每个变更文件的路径、变更行内容与命中函数名。
    """
    files: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    enclosing_func: str | None = None

    for raw_line in (diff_text or "").splitlines():
        m_file = _DIFF_FILE_RE.match(raw_line)
        if m_file:
            if current is not None:
                files.append(current)
            current = {
                "old_path": m_file.group(1),
                "new_path": m_file.group(2),
                "hunk_contexts": [],
                "changed_functions": set(),
                "changed_lines": [],
                "route_hits": [],
            }
            enclosing_func = None
            continue

        if current is None:
            continue

        m_hunk = _HUNK_HEADER_RE.match(raw_line)
        if m_hunk:
            enclosing_func = None
            ctx = (m_hunk.group(3) or "").strip()
            if ctx:
                current["hunk_contexts"].append(ctx)
                m_fn = _PY_FUNC_RE.match(ctx)
                if m_fn:
                    enclosing_func = m_fn.group(1)
            continue

        if raw_line.startswith(("+++ ", "--- ")):
            continue

        if raw_line.startswith(" "):
            m_fn = _PY_FUNC_RE.match(raw_line[1:])
            if m_fn:
                enclosing_func = m_fn.group(1)
            continue

        if raw_line.startswith(("+", "-")):
            content = raw_line[1:]
            current["changed_lines"].append(content)
            m_fn = _PY_FUNC_RE.match(content)
            if m_fn:
                enclosing_func = m_fn.group(1)
                current["changed_functions"].add(m_fn.group(1))
            elif enclosing_func:
                current["changed_functions"].add(enclosing_func)
            for m_fa in _FASTAPI_ROUTE_RE.finditer(content):
                current["route_hits"].append((m_fa.group(1).upper(), m_fa.group(2)))
            for m_fl in _FLASK_ROUTE_RE.finditer(content):
                path = m_fl.group(1)
                methods_raw = m_fl.group(2)
                if methods_raw:
                    ms = re.findall(r"['\"]([A-Za-z]+)['\"]", methods_raw)
                    for verb in ms:
                        if verb.lower() in HTTP_METHODS:
                            current["route_hits"].append((verb.upper(), path))
                else:
                    current["route_hits"].append(("GET", path))

    if current is not None:
        files.append(current)

    for entry in files:
        entry["changed_functions"] = sorted(entry["changed_functions"])
    return files


def _file_path_to_module(path: str) -> str:
    norm = path.replace("\\", "/").lstrip("./")
    if norm.endswith(".py"):
        norm = norm[:-3]
    return norm.replace("/", ".")


def _read_git_diff(repo_path: str, base_ref: str, head_ref: str) -> str:
    cmd = ["git", "-C", repo_path, "diff", "--unified=3", base_ref, head_ref]
    proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    if proc.returncode != 0:
        raise RuntimeError(f"git diff 执行失败: {proc.stderr.strip() or proc.stdout.strip()}")
    return proc.stdout or ""


def _read_git_file_at_ref(repo_path: str, ref: str, rel_path: str) -> str | None:
    proc = subprocess.run(
        ["git", "-C", repo_path, "show", f"{ref}:{rel_path}"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if proc.returncode != 0:
        return None
    return proc.stdout


def _extract_openapi_from_text(text: str, filename: str) -> dict | None:
    try:
        data = json.loads(text) if filename.lower().endswith(".json") else yaml.safe_load(text)
        if isinstance(data, dict) and isinstance(data.get("paths"), dict):
            return data
    except Exception:
        return None
    return None


# ---------- 3. 依赖图扩展 ----------

def expand_impacted_endpoints(
    direct_endpoints: list[tuple[str, str]],
    openapi_schema: dict,
    dependency_graph: dict | None = None,
) -> dict[str, Any]:
    """
    基于 OpenAPI 依赖图，将直接受影响的接口扩展为完整可执行闭环（补齐前置认证与资源生产端点）。
    """
    dep = dependency_graph or build_api_dependency_graph(openapi_schema)
    interfaces = parse_openapi(openapi_schema)
    all_ops = {(it["method"].upper(), it["path"]) for it in interfaces}

    direct_set = {(m.upper(), p) for m, p in direct_endpoints if (m.upper(), p) in all_ops}
    prereq_set: set[tuple[str, str]] = set()

    protected_set = {
        (e["method"].upper(), e["path"]) for e in (dep.get("protected_endpoints") or [])
    }
    auth_eps = [
        (e["method"].upper(), e["path"]) for e in (dep.get("auth_endpoints") or [])
    ]
    chains = dep.get("resource_chains") or []

    # 若直接受影响接口中包含受保护端点，补齐注册/登录认证前置端点
    if direct_set & protected_set:
        for ep in auth_eps:
            if ep not in direct_set:
                prereq_set.add(ep)

    # 若直接受影响接口是某资源链的消费者，补齐生产者端点
    direct_labels = {f"{m} {p}" for m, p in direct_set}
    for ch in chains:
        if ch.get("consumer") in direct_labels:
            prod = ch.get("producer", "")
            parts = prod.split(" ", 1)
            if len(parts) == 2:
                ep = (parts[0].upper(), parts[1])
                if ep in all_ops and ep not in direct_set:
                    prereq_set.add(ep)
                    # 若生产者本身受保护，也补齐认证端点
                    if ep in protected_set:
                        for aep in auth_eps:
                            if aep not in direct_set:
                                prereq_set.add(aep)

    total_ops = len(all_ops)
    direct_sorted = sorted(direct_set, key=lambda x: (x[1], x[0]))
    prereq_sorted = sorted(prereq_set, key=lambda x: (x[1], x[0]))
    exec_sorted = sorted(direct_set | prereq_set, key=lambda x: (x[1], x[0]))

    include_paths = sorted({p for _, p in direct_sorted})
    reduction_pct = (
        round((1.0 - len(direct_sorted) / total_ops) * 100.0, 1)
        if total_ops > 0
        else 0.0
    )

    return {
        "total_operations": total_ops,
        "direct_changed_endpoints": [f"{m} {p}" for m, p in direct_sorted],
        "prerequisite_endpoints": [f"{m} {p}" for m, p in prereq_sorted],
        "execution_scope": [f"{m} {p}" for m, p in exec_sorted],
        "include_paths": include_paths,
        "scope_reduction_pct": reduction_pct,
    }


# ---------- 4. 主入口：Git Diff 影响面分析 ----------

def analyze_git_diff_impact(
    openapi_source: str | dict,
    repo_path: str | None = None,
    base_ref: str = "HEAD~1",
    head_ref: str = "HEAD",
    diff_text: str | None = None,
) -> dict[str, Any]:
    """
    解析 Git Diff 并映射至 OpenAPI 受影响接口与前置依赖链。

    参数:
        openapi_source: OpenAPI 字典、本地文件路径或 URL
        repo_path: Git 仓库目录（当 diff_text 未显式传入时执行 git diff）
        base_ref / head_ref: Git 对比引用（如 origin/main..HEAD 或 HEAD~1..HEAD）
        diff_text: 可选直接传入 unified diff 文本（便于单测与 CI Webhook 复用）
    """
    openapi_schema = (
        openapi_source
        if isinstance(openapi_source, dict)
        else load_openapi_spec(openapi_source)
    )
    interfaces = parse_openapi(openapi_schema)
    dep_graph = build_api_dependency_graph(openapi_schema)

    raw_diff = diff_text if diff_text is not None else _read_git_diff(repo_path or ".", base_ref, head_ref)
    parsed_files = parse_unified_diff(raw_diff)

    direct_hits: list[tuple[str, str]] = []
    match_reasons: dict[str, list[str]] = {}

    def _add_hit(method: str, path: str, reason: str):
        key = (method.upper(), path)
        if key not in direct_hits:
            direct_hits.append(key)
        label = f"{key[0]} {key[1]}"
        match_reasons.setdefault(label, [])
        if reason not in match_reasons[label]:
            match_reasons[label].append(reason)

    for fentry in parsed_files:
        rel_path = fentry["new_path"]
        mod_path = _file_path_to_module(rel_path)
        lower_path = rel_path.lower()

        # 策略 A：OpenAPI YAML/JSON 规范文件本身变更
        if lower_path.endswith((".yml", ".yaml", ".json")) and repo_path:
            old_txt = _read_git_file_at_ref(repo_path, base_ref, rel_path)
            new_txt = _read_git_file_at_ref(repo_path, head_ref, rel_path)
            if old_txt and new_txt:
                old_sp = _extract_openapi_from_text(old_txt, rel_path)
                new_sp = _extract_openapi_from_text(new_txt, rel_path)
                if old_sp and new_sp:
                    sp_diff = diff_openapi_specs(old_sp, new_sp)
                    for item in sp_diff["added"] + sp_diff["modified"]:
                        _add_hit(item["method"], item["path"], item["reason"])
                    continue

        # 策略 B：FastAPI / Flask 路由装饰器直接命中
        for verb, rpath in fentry["route_hits"]:
            for it in interfaces:
                if it["method"].upper() == verb and it["path"] == rpath:
                    _add_hit(verb, rpath, f"route_decorator:{rel_path}")

        # 策略 C：Connexion operationId 精准函数级映射（先全表函数级精确匹配，未命中再回退模块前缀）
        if rel_path.endswith(".py"):
            func_hits = set(fentry["changed_functions"])
            matched_by_opid = False

            # Pass 1：精确匹配变更函数对应的 operationId
            if func_hits:
                for it in interfaces:
                    op_id = str(it.get("operation_id") or "")
                    if not op_id:
                        continue
                    for fn in func_hits:
                        if op_id == f"{mod_path}.{fn}" or op_id.endswith(f".{fn}"):
                            _add_hit(it["method"], it["path"], f"operation_id:{op_id}")
                            matched_by_opid = True

            # Pass 2：若修改的是模块公共辅助代码（非特定 handler），回退至该模块全部端点
            if not matched_by_opid and mod_path:
                for it in interfaces:
                    op_id = str(it.get("operation_id") or "")
                    if op_id and op_id.startswith(mod_path + "."):
                        _add_hit(it["method"], it["path"], f"module_prefix:{mod_path}")
                        matched_by_opid = True

            # 策略 D：Model / 领域文件名启发式回退（如 models/books_model.py -> tags/path 含 book）
            if not matched_by_opid:
                stem = os.path.splitext(os.path.basename(rel_path))[0].lower()
                tokens = [
                    t for t in re.split(r"[^a-z0-9]+", stem)
                    if len(t) >= 3 and t not in ("model", "models", "view", "views", "api", "service", "router", "test", "init")
                ]
                for it in interfaces:
                    tags_str = " ".join(str(t).lower() for t in (it.get("tags") or []))
                    path_str = it["path"].lower()
                    for tok in tokens:
                        root_tok = tok.rstrip("s")
                        if root_tok and (root_tok in path_str or root_tok in tags_str):
                            _add_hit(it["method"], it["path"], f"domain_file:{rel_path}->{tok}")

    expanded = expand_impacted_endpoints(direct_hits, openapi_schema, dependency_graph=dep_graph)
    return {
        "changed_files": [f["new_path"] for f in parsed_files],
        "changed_functions": {
            f["new_path"]: f["changed_functions"]
            for f in parsed_files
            if f["changed_functions"]
        },
        "match_reasons": match_reasons,
        **expanded,
    }
