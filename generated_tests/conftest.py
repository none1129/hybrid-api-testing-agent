# -*- coding: utf-8 -*-
"""
generated_tests 共享 Pytest Fixtures（补丁 1 + 补丁 2）

提供：
1. run_id：融合 pytest-xdist worker ID（如 gw0_a1b2c3d4）的并发隔离随机标识，
   防止多进程并发执行时账号/书籍/数据互相污染。
2. db_verifier：当环境变量 SUT_DB_PATH 指向有效 SQLite 数据库时提供落库校验器，
   并在 yield teardown 阶段自动按 run_id 清理测试脏数据。
3. api_client：复用连接池的 httpx.Client（yield 自动关闭）。
"""

import os
import uuid

import httpx
import pytest

from ai_testing_agent.db_verifier import SQLiteDBVerifier


@pytest.fixture
def run_id():
    worker = os.getenv("PYTEST_XDIST_WORKER", "main")
    return f"{worker}_{uuid.uuid4().hex[:8]}"


@pytest.fixture
def db_verifier(run_id):
    """
    提供数据库落库校验器，并在测试结束（yield teardown）时自动清理本次 run_id 的脏数据。
    """
    db_path = os.getenv("SUT_DB_PATH", "").strip()
    verifier = SQLiteDBVerifier(db_path) if (db_path and os.path.isfile(db_path)) else None
    try:
        yield verifier
    finally:
        if verifier is not None:
            try:
                verifier.cleanup_by_run_id(run_id)
            except Exception:
                pass


@pytest.fixture
def api_client():
    base_url = os.getenv("TEST_BASE_URL", "http://127.0.0.1:8000")
    with httpx.Client(base_url=base_url, timeout=15.0, follow_redirects=True) as client:
        yield client
