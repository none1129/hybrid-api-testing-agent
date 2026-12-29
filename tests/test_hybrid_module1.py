# -*- coding: utf-8 -*-
"""
模块 1 回归单元测试：双引擎混合测试（OpenAPI 依赖图 + Engine A 工作流引擎 + Engine B Schemathesis 解析 + Allure）

全部离线/确定性运行，不依赖真实 DeepSeek API Key，也不要求预先启动外部服务。
"""

import os
import json
import base64
import threading
import time
import socket

import pytest
import uvicorn
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel

from ai_testing_agent.api_schema_parser import (
    load_openapi_spec,
    extract_security_schemes,
    build_api_dependency_graph,
)
from ai_testing_agent.workflow_case_generator import (
    build_compact_openapi_summary,
    validate_workflow_suite,
    generate_workflow_suite,
)
from ai_testing_agent.workflow_code_generator import (
    generate_workflow_pytest_code,
    generate_workflow_test_file,
)
from ai_testing_agent.schemathesis_engine import (
    parse_schemathesis_ndjson,
    parse_schemathesis_report,
)
from ai_testing_agent.test_runner import run_pytest
from ai_testing_agent.hybrid_runner import merge_hybrid_reports


# ---------- 公共测试 OpenAPI 夹具 ----------

MINI_OPENAPI = {
    "openapi": "3.0.1",
    "info": {"title": "MiniAuthAPI", "version": "1.0"},
    "components": {
        "securitySchemes": {
            "bearerAuth": {"type": "http", "scheme": "bearer", "bearerFormat": "JWT"}
        }
    },
    "paths": {
        "/createdb": {
            "get": {
                "summary": "Reset DB",
                "responses": {"200": {"description": "ok"}},
            }
        },
        "/users/register": {
            "post": {
                "summary": "Register user",
                "requestBody": {
                    "required": True,
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "username": {"type": "string", "example": "u1"},
                                    "password": {"type": "string", "example": "p1"},
                                    "email": {"type": "string", "example": "u1@test.local"},
                                },
                            }
                        }
                    },
                },
                "responses": {"200": {"description": "ok"}},
            }
        },
        "/users/login": {
            "post": {
                "summary": "Login user",
                "requestBody": {
                    "required": True,
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {
                                    "username": {"type": "string", "example": "u1"},
                                    "password": {"type": "string", "example": "p1"},
                                },
                            }
                        }
                    },
                },
                "responses": {
                    "200": {
                        "description": "ok",
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "auth_token": {"type": "string"},
                                        "message": {"type": "string"},
                                    },
                                }
                            }
                        },
                    }
                },
            }
        },
        "/users/_debug": {
            "get": {
                "summary": "Debug dump",
                "responses": {
                    "200": {
                        "description": "ok",
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {"password": {"type": "string"}},
                                }
                            }
                        },
                    }
                },
            }
        },
        "/books": {
            "post": {
                "security": [{"bearerAuth": []}],
                "summary": "Create book",
                "requestBody": {
                    "required": True,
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
                    },
                },
                "responses": {"200": {"description": "ok"}},
            }
        },
        "/books/{book_title}": {
            "get": {
                "security": [{"bearerAuth": []}],
                "summary": "Get book secret",
                "parameters": [
                    {
                        "name": "book_title",
                        "in": "path",
                        "required": True,
                        "schema": {"type": "string"},
                    }
                ],
                "responses": {"200": {"description": "ok"}, "404": {"description": "not found"}},
            }
        },
    },
}


# ---------- 1. Stage 1：YAML/JSON 加载与依赖图 ----------

def test_load_openapi_spec_yaml_and_json(tmp_path):
    jfile = tmp_path / "spec.json"
    jfile.write_text(json.dumps(MINI_OPENAPI), encoding="utf-8")
    loaded_j = load_openapi_spec(str(jfile))
    assert loaded_j["info"]["title"] == "MiniAuthAPI"

    yfile = tmp_path / "spec.yml"
    yfile.write_text("openapi: 3.0.1\ninfo:\n  title: YamlAPI\npaths: {}\n", encoding="utf-8")
    loaded_y = load_openapi_spec(str(yfile))
    assert loaded_y["info"]["title"] == "YamlAPI"

    with pytest.raises(FileNotFoundError):
        load_openapi_spec(str(tmp_path / "missing.yml"))


def test_build_api_dependency_graph():
    sec = extract_security_schemes(MINI_OPENAPI)
    assert "bearerAuth" in sec["schemes"]

    dep = build_api_dependency_graph(MINI_OPENAPI)
    assert dep["total_operations"] == 6
    auth_roles = {e["role"]: e["path"] for e in dep["auth_endpoints"]}
    assert auth_roles["register"] == "/users/register"
    assert auth_roles["login"] == "/users/login"

    protected_paths = {e["path"] for e in dep["protected_endpoints"]}
    assert protected_paths == {"/books", "/books/{book_title}"}

    reset_paths = {e["path"] for e in dep["reset_endpoints"]}
    assert "/createdb" in reset_paths

    debug_paths = {e["path"] for e in dep["debug_endpoints"]}
    assert "/users/_debug" in debug_paths

    assert any(
        c["producer"] == "POST /books" and c["consumer"] == "GET /books/{book_title}"
        for c in dep["resource_chains"]
    )


def test_compact_openapi_summary():
    summary = build_compact_openapi_summary(MINI_OPENAPI)
    assert summary["api_info"]["title"] == "MiniAuthAPI"
    assert len(summary["operations"]) == 6
    assert "dependency_graph" in summary


# ---------- 2. Engine A：契约守门校验（拒绝幻觉接口 / 悬空变量 / 非法断言） ----------

def test_validate_workflow_suite_accepts_valid_bola():
    suite = {
        "suite_name": "bola_suite",
        "workflows": [
            {
                "workflow_id": "WF_BOLA_001",
                "title": "BOLA 跨用户书籍隔离测试",
                "feature": "Books",
                "story": "BOLA",
                "category": "bola",
                "severity": "high",
                "steps": [
                    {
                        "name": "注册用户 A",
                        "method": "POST",
                        "path": "/users/register",
                        "body": {"username": "a_{{run_id}}", "password": "p1", "email": "a@t.io"},
                        "assertions": [{"type": "status_code", "expected": 200}],
                    },
                    {
                        "name": "登录用户 A",
                        "method": "POST",
                        "path": "/users/login",
                        "body": {"username": "a_{{run_id}}", "password": "p1"},
                        "extract": {"token_a": "auth_token"},
                        "assertions": [{"type": "json_field_exists", "path": "auth_token"}],
                    },
                    {
                        "name": "用户 A 创建书籍",
                        "method": "POST",
                        "path": "/books",
                        "headers": {"Authorization": "Bearer {{token_a}}"},
                        "body": {"book_title": "bk_{{run_id}}", "secret": "topsec_{{run_id}}"},
                        "assertions": [{"type": "status_code", "expected": 200}],
                    },
                    {
                        "name": "查询书籍",
                        "method": "GET",
                        "path": "/books/{book_title}",
                        "path_params": {"book_title": "bk_{{run_id}}"},
                        "headers": {"Authorization": "Bearer {{token_a}}"},
                        "assertions": [
                            {"type": "status_in", "expected": [200, 404]},
                            {"type": "body_not_contains", "expected": "FORBIDDEN"},
                        ],
                    },
                ],
            }
        ],
    }
    cleaned, rejected = validate_workflow_suite(suite, MINI_OPENAPI)
    assert len(rejected) == 0
    assert len(cleaned["workflows"]) == 1
    # high 映射为 Allure 的 critical
    assert cleaned["workflows"][0]["severity"] == "critical"


def test_validate_workflow_suite_rejects_hallucinated_endpoint_and_undefined_var():
    suite = {
        "suite_name": "bad_suite",
        "workflows": [
            {
                "workflow_id": "WF_BAD_ROUTE",
                "steps": [
                    {
                        "name": "调用不存在接口",
                        "method": "DELETE",
                        "path": "/nonexistent/endpoint",
                        "assertions": [{"type": "status_code", "expected": 200}],
                    }
                ],
            },
            {
                "workflow_id": "WF_BAD_VAR",
                "steps": [
                    {
                        "name": "使用未提取的变量",
                        "method": "GET",
                        "path": "/books/{book_title}",
                        "path_params": {"book_title": "{{never_extracted}}"},
                        "assertions": [{"type": "status_code", "expected": 401}],
                    }
                ],
            },
            {
                "workflow_id": "WF_BAD_ASSERT",
                "steps": [
                    {
                        "name": "不支持的断言类型",
                        "method": "GET",
                        "path": "/users/_debug",
                        "assertions": [{"type": "eval_python", "expected": True}],
                    }
                ],
            },
        ],
    }
    cleaned, rejected = validate_workflow_suite(suite, MINI_OPENAPI)
    assert len(cleaned["workflows"]) == 0
    assert len(rejected) == 3
    by_id = {r["workflow_id"]: " ".join(r["reasons"]) for r in rejected}
    assert "不存在的接口" in by_id["WF_BAD_ROUTE"]
    assert "未提前提取的变量" in by_id["WF_BAD_VAR"]
    assert "不支持的 assertion.type" in by_id["WF_BAD_ASSERT"]


def test_generate_workflow_suite_with_mock_llm_tracks_usage():
    mock_payload = {
        "suite_name": "mock_suite",
        "workflows": [
            {
                "workflow_id": "WF_DEBUG_001",
                "title": "检查调试接口不泄露密码",
                "category": "data_exposure",
                "severity": "critical",
                "steps": [
                    {
                        "name": "请求 debug 端点",
                        "method": "GET",
                        "path": "/users/_debug",
                        "assertions": [{"type": "body_not_contains", "expected": "password"}],
                    }
                ],
            }
        ],
    }

    def fake_llm(sys_p, usr_p, **kwargs):
        return (
            json.dumps(mock_payload, ensure_ascii=False),
            {"model": "deepseek-flash", "prompt_tokens": 320, "completion_tokens": 110, "total_tokens": 430, "latency_ms": 85.2},
        )

    res = generate_workflow_suite(MINI_OPENAPI, llm_call=fake_llm)
    assert res["valid_count"] == 1
    assert res["rejected_count"] == 0
    assert res["usage"]["total_tokens"] == 430
    assert res["usage"]["model"] == "deepseek-flash"


# ---------- 3. Engine A：确定性代码生成 + 真实 Pytest/Httpx/Allure 执行 ----------

def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_workflow_codegen_and_live_execution_with_allure(tmp_path):
    """生成多步工作流代码并对临时内存 FastAPI 实跑，验证变量传递、same_as_var、BOLA 检出与 Allure 落盘"""
    app = FastAPI()
    users_db: dict[str, str] = {}
    books_db: dict[str, dict] = {}

    class RegBody(BaseModel):
        username: str
        password: str
        email: str = "x@t.io"

    class LoginBody(BaseModel):
        username: str
        password: str

    class BookBody(BaseModel):
        book_title: str
        secret: str

    @app.post("/users/register")
    def reg(b: RegBody):
        users_db[b.username] = b.password
        return {"status": "success"}

    @app.post("/users/login")
    def login(b: LoginBody):
        if users_db.get(b.username) == b.password:
            return {"status": "success", "auth_token": f"tok-{b.username}"}
        return {"status": "fail", "message": "Invalid credentials"}

    @app.post("/books")
    def add_book(b: BookBody, authorization: str | None = Header(default=None)):
        if not authorization or not authorization.startswith("Bearer tok-"):
            raise HTTPException(status_code=401, detail="unauthorized")
        owner = authorization.removeprefix("Bearer tok-")
        books_db[b.book_title] = {"owner": owner, "secret": b.secret}
        return {"status": "success"}

    @app.get("/books/{book_title}")
    def get_book(book_title: str, authorization: str | None = Header(default=None)):
        if not authorization or not authorization.startswith("Bearer tok-"):
            raise HTTPException(status_code=401, detail="unauthorized")
        # 故意放开 BOLA（不校验 owner）以便验证测试能检出真实越权
        item = books_db.get(book_title)
        if not item:
            raise HTTPException(status_code=404, detail="not found")
        return {"book_title": book_title, "owner": item["owner"], "secret": item["secret"]}

    port = _find_free_port()
    srv_cfg = uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error")
    server = uvicorn.Server(srv_cfg)
    th = threading.Thread(target=server.run, daemon=True)
    th.start()
    try:
        deadline = time.time() + 10
        while not server.started and time.time() < deadline:
            time.sleep(0.05)

        suite = {
            "suite_name": "mini_e2e",
            "workflows": [
                {
                    "workflow_id": "WF_ENUM_PASS",
                    "title": "登录错误消息一致性（应通过）",
                    "feature": "Auth",
                    "story": "Enumeration",
                    "category": "enumeration",
                    "severity": "normal",
                    "steps": [
                        {
                            "name": "注册用户",
                            "method": "POST",
                            "path": "/users/register",
                            "body": {"username": "e_{{run_id}}", "password": "good"},
                            "assertions": [{"type": "status_code", "expected": 200}],
                        },
                        {
                            "name": "不存在用户登录",
                            "method": "POST",
                            "path": "/users/login",
                            "body": {"username": "ghost_{{run_id}}", "password": "bad"},
                            "extract": {"msg1": "message"},
                            "assertions": [{"type": "status_code", "expected": 200}],
                        },
                        {
                            "name": "已存在用户错密码登录",
                            "method": "POST",
                            "path": "/users/login",
                            "body": {"username": "e_{{run_id}}", "password": "wrong"},
                            "assertions": [{"type": "same_as_var", "path": "message", "var": "msg1"}],
                        },
                    ],
                },
                {
                    "workflow_id": "WF_BOLA_FAIL",
                    "title": "跨用户读取他人书籍应被拒绝（靶场有 BOLA 漏洞 -> 应失败检出）",
                    "feature": "Books",
                    "story": "BOLA",
                    "category": "bola",
                    "severity": "critical",
                    "steps": [
                        {
                            "name": "注册 A",
                            "method": "POST",
                            "path": "/users/register",
                            "body": {"username": "a_{{run_id}}", "password": "pa"},
                            "assertions": [{"type": "status_code", "expected": 200}],
                        },
                        {
                            "name": "登录 A",
                            "method": "POST",
                            "path": "/users/login",
                            "body": {"username": "a_{{run_id}}", "password": "pa"},
                            "extract": {"tok_a": "auth_token"},
                            "assertions": [{"type": "json_field_exists", "path": "auth_token"}],
                        },
                        {
                            "name": "A 创建私密书籍",
                            "method": "POST",
                            "path": "/books",
                            "headers": {"Authorization": "Bearer {{tok_a}}"},
                            "body": {"book_title": "b_{{run_id}}", "secret": "sec_{{run_id}}"},
                            "assertions": [{"type": "status_code", "expected": 200}],
                        },
                        {
                            "name": "注册并登录 B",
                            "method": "POST",
                            "path": "/users/register",
                            "body": {"username": "b_{{run_id}}", "password": "pb"},
                            "assertions": [{"type": "status_code", "expected": 200}],
                        },
                        {
                            "name": "登录 B",
                            "method": "POST",
                            "path": "/users/login",
                            "body": {"username": "b_{{run_id}}", "password": "pb"},
                            "extract": {"tok_b": "auth_token"},
                            "assertions": [{"type": "status_code", "expected": 200}],
                        },
                        {
                            "name": "B 尝试访问 A 的书籍",
                            "method": "GET",
                            "path": "/books/{book_title}",
                            "path_params": {"book_title": "b_{{run_id}}"},
                            "headers": {"Authorization": "Bearer {{tok_b}}"},
                            "assertions": [
                                {"type": "status_in", "expected": [401, 403, 404]},
                                {"type": "body_not_contains", "expected": "sec_{{run_id}}"},
                            ],
                        },
                    ],
                },
            ],
        }

        cleaned, rejected = validate_workflow_suite(suite, MINI_OPENAPI)
        assert not rejected
        test_file = generate_workflow_test_file(cleaned, output_dir=str(tmp_path))
        allure_dir = str(tmp_path / "allure-results")

        rep = run_pytest(
            test_target=test_file,
            base_url=f"http://127.0.0.1:{port}",
            report_dir=str(tmp_path),
            timeout=60,
            allure_dir=allure_dir,
        )
        assert rep["success"] is True
        assert rep["total"] == 2
        assert rep["passed"] == 1
        assert rep["failed"] == 1

        # 验证 Allure 结果文件确实生成
        allure_results = [f for f in os.listdir(allure_dir) if f.endswith("-result.json")]
        assert len(allure_results) == 2

        # 验证失败信息中包含结构化 curl 与元数据标签
        merged = merge_hybrid_reports(
            openapi_source="mini.json",
            base_url=f"http://127.0.0.1:{port}",
            dependency_graph=build_api_dependency_graph(MINI_OPENAPI),
            engine_a_meta={"generated_count": 2, "valid_count": 2, "rejected_workflows": [], "usage": {}, "test_file": test_file},
            engine_a_pytest=rep,
            engine_b_result=None,
            allure_dir=allure_dir,
        )
        assert merged["summary"]["engine_a_findings"] == 1
        finding = merged["engine_a_workflow"]["findings"][0]
        assert finding["workflow_id"] == "WF_BOLA_FAIL"
        assert finding["category"] == "bola"
        assert finding["status_code"] == 200
        assert finding["curl_command"].startswith("curl ")
    finally:
        server.should_exit = True
        th.join(timeout=5)


# ---------- 4. Engine B：Schemathesis JSON + NDJSON 解析器单测 ----------

def test_parse_schemathesis_report_and_ndjson(tmp_path):
    st_json = tmp_path / "st_report.json"
    st_ndjson = tmp_path / "st_events.ndjson"

    req_body_b64 = base64.b64encode(b'{"book_title": "b1", "secret": "s1"}').decode()
    resp_body_b64 = base64.b64encode(b'{"book_title": "b1", "owner": "u1", "secret": "s1"}').decode()

    st_json.write_text(
        json.dumps(
            {
                "schemathesis_version": "4.36.5",
                "seed": 42,
                "running_time": 2.5,
                "complete": True,
                "exit_code": 1,
                "operations": {"total": 5, "selected": 5, "tested": 5},
                "test_cases": {"generated": 20, "with_failures": 1},
                "failures": [
                    {
                        "type": "JsonSchemaError",
                        "code": "ST108",
                        "title": "Response violates schema",
                        "severity": "high",
                        "count": 1,
                        "operations": ["GET /books/{book_title}"],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    nd_event = {
        "ScenarioFinished": {
            "recorder": {
                "label": "GET /books/{book_title}",
                "checks": {
                    "case1": [
                        {
                            "name": "response_schema_conformance",
                            "status": "failure",
                            "failure_info": {
                                "failure": {
                                    "type": "JsonSchemaError",
                                    "code": "ST108",
                                    "operation": "GET /books/{book_title}",
                                    "title": "Response violates schema",
                                    "message": "object is not of type array",
                                    "severity": "high",
                                }
                            },
                        }
                    ]
                },
                "interactions": {
                    "case1": {
                        "request": {
                            "method": "GET",
                            "uri": "http://127.0.0.1:5005/books/b1",
                            "headers": {"Authorization": ["Bearer jwt123"]},
                            "body": {"$base64": req_body_b64},
                        },
                        "response": {
                            "status_code": 200,
                            "content": {"$base64": resp_body_b64},
                        },
                    }
                },
            }
        }
    }
    st_ndjson.write_text(json.dumps(nd_event) + "\n", encoding="utf-8")

    details = parse_schemathesis_ndjson(str(st_ndjson))
    assert ("GET /books/{book_title}", "ST108") in details

    parsed = parse_schemathesis_report(str(st_json), ndjson_path=str(st_ndjson))
    assert parsed["findings_count"] == 1
    f0 = parsed["findings"][0]
    assert f0["code"] == "ST108"
    assert f0["status_code"] == 200
    assert "object is not of type array" in f0["message"]
    assert "Bearer jwt123" in f0["curl_command"]
    assert "b1" in f0["response_preview"]
