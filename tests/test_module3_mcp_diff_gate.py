# -*- coding: utf-8 -*-
"""
模块 3 单元测试：
1. Git Diff 变更接口精准触发（OpenAPI Spec Diff + Connexion operationId 映射 + FastAPI 路由装饰器映射 + 依赖图前置补齐）
2. CI 质量门禁评估（PASS 态 / Critical Bug 阻断态 / P95 SLA 超标阻断态 / Markdown Step Summary / CLI 退出码）
3. FastMCP Server 工具注册清单与端到端 MCP Tool 调用验证（无需真实 LLM Key）
"""

import os
import sys
import json
import asyncio
import subprocess

import pytest

from ai_testing_agent.git_diff_analyzer import (
    diff_openapi_specs,
    parse_unified_diff,
    analyze_git_diff_impact,
)
from ai_testing_agent.ci_quality_gate import (
    evaluate_quality_gate,
    evaluate_from_files,
)
from ai_testing_agent.mcp_server import mcp
from ai_testing_agent.trace_logger import AgentTracer


VAMPI_LIKE_OPENAPI = {
    "openapi": "3.0.1",
    "info": {"title": "VAmPI", "version": "0.1"},
    "components": {
        "securitySchemes": {
            "bearerAuth": {"type": "http", "scheme": "bearer", "bearerFormat": "JWT"}
        }
    },
    "paths": {
        "/users/v1/register": {
            "post": {
                "tags": ["users"],
                "operationId": "api_views.users.register_user",
                "requestBody": {
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "username": {"type": "string"},
                                    "password": {"type": "string"},
                                    "email": {"type": "string"},
                                },
                            }
                        }
                    }
                },
                "responses": {"200": {"description": "ok"}},
            }
        },
        "/users/v1/login": {
            "post": {
                "tags": ["users"],
                "operationId": "api_views.users.login_user",
                "responses": {
                    "200": {
                        "description": "ok",
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {"auth_token": {"type": "string"}},
                                }
                            }
                        },
                    }
                },
            }
        },
        "/books/v1": {
            "get": {
                "tags": ["books"],
                "operationId": "api_views.books.get_all_books",
                "responses": {"200": {"description": "ok"}},
            },
            "post": {
                "tags": ["books"],
                "security": [{"bearerAuth": []}],
                "operationId": "api_views.books.add_new_book",
                "requestBody": {
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "book_title": {"type": "string"},
                                    "secret": {"type": "string"},
                                },
                            }
                        }
                    }
                },
                "responses": {"200": {"description": "ok"}},
            },
        },
        "/books/v1/{book_title}": {
            "get": {
                "tags": ["books"],
                "security": [{"bearerAuth": []}],
                "operationId": "api_views.books.get_by_title",
                "parameters": [
                    {"name": "book_title", "in": "path", "required": True, "schema": {"type": "string"}}
                ],
                "responses": {"200": {"description": "ok"}},
            }
        },
        "/users/v1/{username}": {
            "get": {
                "tags": ["users"],
                "operationId": "api_views.users.get_by_username",
                "parameters": [
                    {"name": "username", "in": "path", "required": True, "schema": {"type": "string"}}
                ],
                "responses": {"200": {"description": "ok"}},
            }
        },
    },
}


# ---------- 1. Git Diff 变更接口精准触发 ----------

def test_diff_openapi_specs_detects_added_and_modified():
    new_spec = json.loads(json.dumps(VAMPI_LIKE_OPENAPI))
    new_spec["paths"]["/books/v1/{book_title}"]["get"]["responses"]["403"] = {"description": "forbidden"}
    new_spec["paths"]["/health"] = {"get": {"summary": "health", "responses": {"200": {"description": "ok"}}}}

    diff = diff_openapi_specs(VAMPI_LIKE_OPENAPI, new_spec)
    assert any(x["path"] == "/health" for x in diff["added"])
    assert any(x["path"] == "/books/v1/{book_title}" and "responses" in x["changed_fields"] for x in diff["modified"])


def test_git_diff_connexion_operation_id_and_prerequisite_expansion():
    # 模拟仅修改 api_views/books.py 中的 get_by_title()（修复 BOLA）
    diff_txt = """diff --git a/api_views/books.py b/api_views/books.py
index 1111111..2222222 100644
--- a/api_views/books.py
+++ b/api_views/books.py
@@ -42,7 +42,7 @@ def get_by_title(book_title):
     if "error" in resp:
         return Response(error_message_helper(resp), 401, mimetype="application/json")
     else:
-        book = Book.query.filter_by(book_title=str(book_title)).first()
+        user = User.query.filter_by(username=resp['sub']).first()
+        book = Book.query.filter_by(user=user, book_title=str(book_title)).first()
"""
    res = analyze_git_diff_impact(openapi_source=VAMPI_LIKE_OPENAPI, diff_text=diff_txt)
    assert res["direct_changed_endpoints"] == ["GET /books/v1/{book_title}"]
    assert res["include_paths"] == ["/books/v1/{book_title}"]
    # 自动补齐前置依赖：注册 + 登录 + 生产端点 POST /books/v1
    assert "POST /users/v1/register" in res["prerequisite_endpoints"]
    assert "POST /users/v1/login" in res["prerequisite_endpoints"]
    assert "POST /books/v1" in res["prerequisite_endpoints"]
    # 仅 1/6 接口直接受影响，范围缩减 > 80%
    assert res["scope_reduction_pct"] > 80.0


def test_git_diff_fastapi_route_decorator_detection():
    fastapi_spec = {
        "openapi": "3.0.1",
        "info": {"title": "FastDemo"},
        "paths": {
            "/login": {"post": {"responses": {"200": {"description": "ok"}}}},
            "/health": {"get": {"responses": {"200": {"description": "ok"}}}},
        },
    }
    diff_txt = """diff --git a/app.py b/app.py
--- a/app.py
+++ b/app.py
@@ -10,3 +10,4 @@
+@app.post("/login")
 def login():
     return {"ok": True}
"""
    res = analyze_git_diff_impact(openapi_source=fastapi_spec, diff_text=diff_txt)
    assert res["direct_changed_endpoints"] == ["POST /login"]
    assert res["include_paths"] == ["/login"]


def test_git_diff_real_temp_git_repo(tmp_path):
    """在真实临时 Git 仓库提交一次修改，端到端验证 git diff 调用与精准识别"""
    repo = tmp_path / "sut_repo"
    (repo / "api_views").mkdir(parents=True)
    books_py = repo / "api_views" / "books.py"
    books_py.write_text(
        "def get_all_books():\n    return []\n\n"
        "def get_by_title(book_title):\n    return {'title': book_title}\n",
        encoding="utf-8",
    )

    def _git(*args):
        subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True)

    _git("init")
    _git("config", "user.name", "tester")
    _git("config", "user.email", "tester@example.com")
    _git("add", ".")
    _git("commit", "-m", "init")

    # 第二次提交仅修改 get_by_title
    books_py.write_text(
        "def get_all_books():\n    return []\n\n"
        "def get_by_title(book_title):\n    # fix BOLA\n    return {'title': book_title, 'owner_checked': True}\n",
        encoding="utf-8",
    )
    _git("add", ".")
    _git("commit", "-m", "fix bola in get_by_title")

    res = analyze_git_diff_impact(
        openapi_source=VAMPI_LIKE_OPENAPI,
        repo_path=str(repo),
        base_ref="HEAD~1",
        head_ref="HEAD",
    )
    assert res["direct_changed_endpoints"] == ["GET /books/v1/{book_title}"]
    assert "api_views/books.py" in res["changed_files"]


# ---------- 2. CI 质量门禁评估 ----------

def test_ci_quality_gate_pass_and_block_scenarios(tmp_path):
    clean_hybrid = {
        "engine_a_workflow": {"pytest": {"latency_stats": {"overall": {"avg_ms": 18.0, "p95_ms": 32.5}}}},
        "idempotency": {"failed_checks": 0},
        "trace": {"summary": {"llm": {"total_tokens": 5000}, "ast_guard": {"blocked": 0}, "contract_guard": {"rejected": 0}}},
    }
    clean_triage = {"items": []}

    ok_res = evaluate_quality_gate(
        hybrid_report=clean_hybrid,
        triage_report=clean_triage,
        max_critical_bugs=0,
        max_high_bugs=0,
        max_p95_ms=100.0,
        max_idempotency_failures=0,
    )
    assert ok_res["passed"] is True
    assert ok_res["status"] == "PASS"
    assert "✅ PASS" in ok_res["markdown_summary"]

    # 存在 Critical 真漏洞 + P95 超标 + 并发幂等失败 -> 严格阻断
    bad_hybrid = {
        "engine_a_workflow": {"pytest": {"latency_stats": {"overall": {"avg_ms": 90.0, "p95_ms": 250.0}}}},
        "idempotency": {"failed_checks": 2},
    }
    bad_triage = {
        "items": [
            {
                "id": "WF_BOLA_BOOK_001",
                "engine": "workflow_pytest",
                "analysis": {
                    "attribution": "true_api_bug",
                    "severity": "critical",
                    "bug_type": "bola",
                    "root_cause": "跨用户越权读取私密书籍",
                    "curl_command": "curl -X GET http://127.0.0.1:5008/books/v1/b1",
                },
            },
            {
                "id": "ST-ST202-POST-/login",
                "engine": "schemathesis",
                "analysis": {"attribution": "spec_drift", "severity": "medium", "bug_type": "openapi_spec_drift"},
            },
        ]
    }
    bad_res = evaluate_quality_gate(
        hybrid_report=bad_hybrid,
        triage_report=bad_triage,
        max_critical_bugs=0,
        max_high_bugs=0,
        max_spec_drifts=0,
        max_p95_ms=100.0,
        max_idempotency_failures=0,
    )
    assert bad_res["passed"] is False
    assert bad_res["status"] == "BLOCKED"
    rules = {v["rule"] for v in bad_res["violations"]}
    assert rules == {"max_critical_bugs", "max_spec_drifts", "max_p95_ms", "max_idempotency_failures"}
    assert "❌ BLOCKED" in bad_res["markdown_summary"]

    # 验证 CLI 入口退出码：阻断时返回 1，并写出 Markdown summary
    h_file = tmp_path / "hybrid.json"
    t_file = tmp_path / "triage.json"
    s_file = tmp_path / "summary.md"
    bad_hybrid["triage"] = {"triage_report_path": str(t_file)}
    h_file.write_text(json.dumps(bad_hybrid), encoding="utf-8")
    t_file.write_text(json.dumps(bad_triage), encoding="utf-8")

    proc = subprocess.run(
        [
            sys.executable, "-m", "ai_testing_agent.ci_quality_gate",
            "--hybrid-report", str(h_file),
            "--max-critical-bugs", "0",
            "--summary-file", str(s_file),
        ],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 1
    assert s_file.exists() and "BLOCKED" in s_file.read_text(encoding="utf-8")


# ---------- 3. FastMCP Server 工具注册与直接调用验证 ----------

def test_fastmcp_server_tools_and_execution(tmp_path):
    async def _exercise():
        tools = await mcp.list_tools()
        names = {t.name for t in tools}
        expected = {
            "analyze_openapi_dependencies",
            "detect_changed_endpoints",
            "run_hybrid_api_tests",
            "run_idempotency_audit",
            "triage_and_repair_test",
            "evaluate_quality_gate",
            "get_agent_trace_summary",
        }
        assert expected.issubset(names)

        # 调用工具 1：analyze_openapi_dependencies
        spec_path = tmp_path / "vampi.json"
        spec_path.write_text(json.dumps(VAMPI_LIKE_OPENAPI), encoding="utf-8")
        res1 = await mcp.call_tool("analyze_openapi_dependencies", {"openapi_source": str(spec_path)})
        assert res1.is_error is False
        assert res1.structured_content["total_operations"] == 6

        # 调用工具 2：detect_changed_endpoints（传入 diff_text）
        diff_txt = (
            "diff --git a/api_views/books.py b/api_views/books.py\n"
            "--- a/api_views/books.py\n"
            "+++ b/api_views/books.py\n"
            "@@ -1,2 +1,2 @@ def get_by_title(book_title):\n"
            "-    old()\n+    new()\n"
        )
        res2 = await mcp.call_tool(
            "detect_changed_endpoints",
            {"repo_path": str(tmp_path), "openapi_source": str(spec_path), "diff_text": diff_txt},
        )
        assert res2.is_error is False
        assert res2.structured_content["direct_changed_endpoints"] == ["GET /books/v1/{book_title}"]

        # 调用工具 7：get_agent_trace_summary
        trace_file = str(tmp_path / "trace.jsonl")
        tr = AgentTracer(trace_path=trace_file, run_id="mcp_demo")
        tr.record("ast_guard", "blocked", payload={"failed_rule": "no_assertion_weakening"})
        res7 = await mcp.call_tool("get_agent_trace_summary", {"trace_path": trace_file, "run_id": "mcp_demo"})
        assert res7.is_error is False
        assert res7.structured_content["ast_guard"]["blocked"] == 1

    asyncio.run(_exercise())
