# -*- coding: utf-8 -*-
"""
补丁 1 + 补丁 2 单元测试：
1. SQLiteDBVerifier 落库断言、布尔兼容比对、标识白名单防注入、按 run_id 外键顺序自动清理
2. 延迟分位统计（Avg / P50 / P95 / Max）与 latency_events.jsonl 解析
3. pytest-xdist（-n 2）多进程并发隔离 + db_checks 真实落库校验 + 自动脏数据清理 + Avg/P95 采集
4. httpx.AsyncClient 异步并发重复提交幂等性校验（通过态 & 缺陷检出态）
"""

import os
import json
import time
import socket
import sqlite3
import threading

import pytest
import uvicorn
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from ai_testing_agent.db_verifier import SQLiteDBVerifier
from ai_testing_agent.idempotency_tester import (
    compute_latency_percentiles,
    run_concurrent_idempotency_check,
)
from ai_testing_agent.test_runner import run_pytest, parse_latency_log
from ai_testing_agent.workflow_code_generator import generate_workflow_test_file


def _init_sample_sqlite(db_path: str):
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            "CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE, email TEXT, admin INTEGER DEFAULT 0)"
        )
        conn.execute(
            "CREATE TABLE books (id INTEGER PRIMARY KEY AUTOINCREMENT, book_title TEXT UNIQUE, secret_content TEXT, user_id INTEGER)"
        )
        conn.execute("INSERT INTO users (username, email, admin) VALUES ('admin', 'admin@mail.com', 1)")
        conn.execute("INSERT INTO books (book_title, secret_content, user_id) VALUES ('seedBook', 'seedSec', 1)")
        conn.commit()


# ---------- 1. SQLiteDBVerifier 落库校验与清理 ----------

def test_sqlite_db_verifier_asserts_and_cleans_by_run_id(tmp_path):
    db_file = str(tmp_path / "test.db")
    _init_sample_sqlite(db_file)

    verifier = SQLiteDBVerifier(db_file)
    # 校验预置 admin 记录（兼容 bool <-> 0/1）
    row = verifier.assert_row_exists("users", {"username": "admin"}, {"admin": True, "email": "admin@mail.com"})
    assert row["username"] == "admin"

    # 插入带 run_id 的脏测试数据
    run_id = "gw0_deadbeef"
    with sqlite3.connect(db_file) as conn:
        conn.execute("INSERT INTO users (username, email, admin) VALUES (?, ?, 0)", (f"alice_{run_id}", f"alice_{run_id}@mail.com"))
        conn.execute("INSERT INTO books (book_title, secret_content, user_id) VALUES (?, ?, 2)", (f"bk_{run_id}", f"sec_{run_id}"))
        conn.commit()

    verifier.assert_row_exists("books", {"book_title": f"bk_{run_id}"}, {"secret_content": f"sec_{run_id}"})

    # 字段不匹配时应抛出 AssertionError
    with pytest.raises(AssertionError):
        verifier.assert_row_exists("users", {"username": f"alice_{run_id}"}, {"admin": True})

    # 按 run_id 自动清理脏数据，且不影响预置 seed 数据
    deleted = verifier.cleanup_by_run_id(run_id)
    assert deleted["books"] == 1
    assert deleted["users"] == 1
    verifier.assert_row_absent("users", {"username": f"alice_{run_id}"})
    verifier.assert_row_absent("books", {"book_title": f"bk_{run_id}"})
    assert verifier.count_rows("users") == 1
    assert verifier.count_rows("books") == 1


def test_sqlite_db_verifier_rejects_unsafe_sql_identifiers(tmp_path):
    db_file = str(tmp_path / "test.db")
    _init_sample_sqlite(db_file)
    verifier = SQLiteDBVerifier(db_file)
    with pytest.raises(ValueError):
        verifier.fetch_rows("users; DROP TABLE users")
    with pytest.raises(ValueError):
        verifier.fetch_rows("users", {"username OR 1=1": "x"})


# ---------- 2. 延迟分位统计（Avg / P50 / P95 / Max） ----------

def test_latency_percentiles_and_log_parser(tmp_path):
    stats = compute_latency_percentiles([10.0, 20.0, 30.0, 40.0, 100.0])
    assert stats["count"] == 5
    assert stats["min_ms"] == 10.0
    assert stats["avg_ms"] == 40.0
    assert stats["p50_ms"] == 30.0
    assert stats["p95_ms"] == 88.0
    assert stats["max_ms"] == 100.0

    log_file = tmp_path / "latency.jsonl"
    entries = [
        {"endpoint": "POST /register", "elapsed_ms": 15.0},
        {"endpoint": "POST /register", "elapsed_ms": 25.0},
        {"endpoint": "GET /me", "elapsed_ms": 5.0},
    ]
    log_file.write_text("\n".join(json.dumps(e) for e in entries) + "\n", encoding="utf-8")
    parsed = parse_latency_log(str(log_file))
    assert parsed["overall"]["count"] == 3
    assert parsed["by_endpoint"]["POST /register"]["avg_ms"] == 20.0
    assert parsed["by_endpoint"]["GET /me"]["p95_ms"] == 5.0


# ---------- 3. pytest-xdist 并发隔离 + DB 落库校验 + 自动清理 + Avg/P95 端到端 ----------

def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_xdist_concurrency_db_verify_cleanup_and_latency_stats(tmp_path):
    db_file = str(tmp_path / "app.db")
    _init_sample_sqlite(db_file)
    lock = threading.Lock()

    app = FastAPI()

    class Reg(BaseModel):
        username: str
        email: str

    @app.post("/users/register")
    def register(b: Reg):
        with lock, sqlite3.connect(db_file, timeout=10.0) as conn:
            exists = conn.execute("SELECT 1 FROM users WHERE username=?", (b.username,)).fetchone()
            if exists:
                return {"status": "fail", "message": "User already exists."}
            conn.execute("INSERT INTO users (username, email, admin) VALUES (?, ?, 0)", (b.username, b.email))
            conn.commit()
        return {"status": "success", "username": b.username}

    @app.post("/users/register_buggy_race")
    def register_buggy_race(b: Reg):
        # 故意允许重复写入且返回 200 success，模拟缺少幂等校验的缺陷接口
        return {"status": "success", "username": b.username}

    port = _find_free_port()
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    th = threading.Thread(target=server.run, daemon=True)
    th.start()
    try:
        deadline = time.time() + 10
        while not server.started and time.time() < deadline:
            time.sleep(0.05)

        base_url = f"http://127.0.0.1:{port}"

        # 3A: 生成 4 条并发工作流，全部执行真实 SQLite 落库断言，以 pytest-xdist -n 2 并发跑
        workflows = []
        for i in range(1, 5):
            workflows.append({
                "workflow_id": f"WF_DB_XDIST_{i:03d}",
                "title": f"并发注册与落库校验 #{i}",
                "feature": "Users",
                "story": "DB Persistence & Xdist",
                "category": "stateful_crud",
                "severity": "normal",
                "steps": [
                    {
                        "name": "注册用户并校验 SQLite 落库",
                        "method": "POST",
                        "path": "/users/register",
                        "openapi_route": "/users/register",
                        "body": {"username": f"u{i}_{{{{run_id}}}}", "email": f"u{i}_{{{{run_id}}}}@mail.com"},
                        "assertions": [{"type": "status_code", "expected": 200}],
                        "db_checks": [
                            {
                                "table": "users",
                                "where": {"username": f"u{i}_{{{{run_id}}}}"},
                                "expected": {"email": f"u{i}_{{{{run_id}}}}@mail.com", "admin": False},
                            }
                        ],
                    }
                ],
            })

        test_file = generate_workflow_test_file({"suite_name": "xdist_db_suite", "workflows": workflows}, output_dir=str(tmp_path))
        rep = run_pytest(
            test_target=test_file,
            base_url=base_url,
            report_dir=str(tmp_path / "reports"),
            timeout=60,
            workers=2,
            sut_db_path=db_file,
        )
        assert rep["success"] is True
        assert rep["total"] == 4
        assert rep["passed"] == 4
        assert rep["failed"] == 0
        assert rep["workers"] == "2"

        # 校验接口级 Avg / P95 延迟统计已成功采集
        lat = rep["latency_stats"]
        assert lat["overall"]["count"] == 4
        assert lat["overall"]["avg_ms"] >= 0.0
        assert "POST /users/register" in lat["by_endpoint"]
        assert lat["by_endpoint"]["POST /users/register"]["count"] == 4

        # 校验 teardown 自动清理后数据库零脏数据残留（仅剩预置 admin）
        verifier = SQLiteDBVerifier(db_file)
        assert verifier.count_rows("users") == 1

        # 3B: 异步并发幂等性检查 —— 正常幂等接口应 PASS
        ok_idemp = run_concurrent_idempotency_check(
            base_url=base_url,
            method="POST",
            path="/users/register",
            payload={"username": "idemp_safe_01", "email": "idemp_safe_01@mail.com"},
            concurrency=5,
            db_path=db_file,
            db_table="users",
            db_where={"username": "idemp_safe_01"},
            max_expected_rows=1,
            cleanup_run_id="idemp_safe_01",
        )
        assert ok_idemp["passed"] is True
        assert ok_idemp["business_success_count"] == 1
        assert ok_idemp["db_verification"]["row_count"] == 1
        assert ok_idemp["latency"]["count"] == 5
        assert verifier.count_rows("users") == 1  # 已自动清理

        # 3C: 异步并发幂等性检查 —— 无幂等防护接口应 FAIL 检出重复写入
        bad_idemp = run_concurrent_idempotency_check(
            base_url=base_url,
            method="POST",
            path="/users/register_buggy_race",
            payload={"username": "dup_bug", "email": "dup@mail.com"},
            concurrency=4,
        )
        assert bad_idemp["passed"] is False
        assert bad_idemp["business_success_count"] == 4
        assert any("幂等性缺失" in msg for msg in bad_idemp["issues"])
    finally:
        server.should_exit = True
        th.join(timeout=5)
