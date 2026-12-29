# -*- coding: utf-8 -*-
"""
数据库落库校验与测试脏数据自动清理模块（补丁 1）

设计目标：
1. 针对 SQLite 靶场（如 VAmPI 的 database/database.db），在写接口返回 2xx 后，
   同步直连数据库校验真实落库字段与接口响应一致（防止“假成功 / 丢字段 / 越权写脏数据”）。
2. 提供按 run_id 自动清理/回滚脏数据的 teardown 能力，配合 pytest yield fixture
   与 pytest-xdist 多进程并发隔离使用，确保测试零脏数据残留。
3. 严格参数化查询 + 表名/列名正则白名单校验，杜绝拼 SQL 风险。
"""

import os
import re
import sqlite3
from typing import Any

from . import config


_SAFE_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

# VAmPI 默认外键安全清理顺序：先删子表 books，再删父表 users
DEFAULT_VAMPI_CLEANUP_RULES: list[tuple[str, str]] = [
    ("books", "book_title"),
    ("books", "secret_content"),
    ("users", "username"),
    ("users", "email"),
]


def _validate_ident(name: str) -> str:
    if not isinstance(name, str) or not _SAFE_IDENT_RE.match(name):
        raise ValueError(f"非法 SQL 标识符: {name!r}")
    return name


def resolve_vampi_db_path(vampi_dir: str | None = None) -> str:
    """解析 VAmPI SQLite 数据库路径（优先环境变量 SUT_DB_PATH）"""
    env_path = os.getenv("SUT_DB_PATH", "").strip()
    if env_path:
        return os.path.abspath(env_path)
    base = os.path.abspath(vampi_dir or os.getenv("VAMPI_DIR", config.DEFAULT_VAMPI_DIR))
    return os.path.join(base, "database", "database.db")


class SQLiteDBVerifier:
    """轻量级 SQLite 落库校验与脏数据清理器（并发安全，带 busy timeout）"""

    def __init__(self, db_path: str, timeout: float = 10.0):
        self.db_path = os.path.abspath(db_path)
        self.timeout = float(timeout)

    def exists(self) -> bool:
        return os.path.isfile(self.db_path)

    def _connect(self) -> sqlite3.Connection:
        if not self.exists():
            raise FileNotFoundError(f"SQLite 数据库文件不存在: {self.db_path}")
        conn = sqlite3.connect(self.db_path, timeout=self.timeout)
        conn.row_factory = sqlite3.Row
        return conn

    def table_exists(self, table: str) -> bool:
        t = _validate_ident(table)
        with self._connect() as conn:
            row = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name=?",
                (t,),
            ).fetchone()
            return row is not None

    def fetch_rows(self, table: str, where: dict[str, Any] | None = None) -> list[dict]:
        t = _validate_ident(table)
        params: list[Any] = []
        sql = f"SELECT * FROM {t}"
        if where:
            clauses = []
            for col, val in where.items():
                c = _validate_ident(col)
                clauses.append(f"{c} = ?")
                params.append(val)
            sql += " WHERE " + " AND ".join(clauses)
        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
            return [dict(r) for r in rows]

    def fetch_row(self, table: str, where: dict[str, Any]) -> dict | None:
        rows = self.fetch_rows(table, where)
        return rows[0] if rows else None

    def count_rows(self, table: str, where: dict[str, Any] | None = None) -> int:
        t = _validate_ident(table)
        params: list[Any] = []
        sql = f"SELECT COUNT(*) AS cnt FROM {t}"
        if where:
            clauses = []
            for col, val in where.items():
                c = _validate_ident(col)
                clauses.append(f"{c} = ?")
                params.append(val)
            sql += " WHERE " + " AND ".join(clauses)
        with self._connect() as conn:
            row = conn.execute(sql, params).fetchone()
            return int(row["cnt"]) if row else 0

    def assert_row_exists(
        self,
        table: str,
        where: dict[str, Any],
        expected_fields: dict[str, Any] | None = None,
    ) -> dict:
        """
        断言指定条件记录已在数据库中落库，且 expected_fields 中每个字段与落库值一致。
        """
        row = self.fetch_row(table, where)
        assert row is not None, (
            f"[DB_VERIFY_FAIL] 表 {table} 中未找到匹配 {where} 的落库记录 (db={self.db_path})"
        )
        for field, exp_val in (expected_fields or {}).items():
            assert field in row, (
                f"[DB_VERIFY_FAIL] 表 {table} 记录缺少字段 {field!r}，实际列: {list(row.keys())}"
            )
            actual = row[field]
            # SQLite 布尔值常存为 0/1，做兼容比对
            if isinstance(exp_val, bool):
                assert bool(actual) is exp_val, (
                    f"[DB_VERIFY_FAIL] 表 {table}.{field} 期望 {exp_val!r}，实际落库值 {actual!r}"
                )
            else:
                assert actual == exp_val, (
                    f"[DB_VERIFY_FAIL] 表 {table}.{field} 期望 {exp_val!r}，实际落库值 {actual!r}"
                )
        return row

    def assert_row_absent(self, table: str, where: dict[str, Any]) -> None:
        row = self.fetch_row(table, where)
        assert row is None, (
            f"[DB_VERIFY_FAIL] 表 {table} 不应存在匹配 {where} 的记录，但查到: {row}"
        )

    def cleanup_by_run_id(
        self,
        run_id: str,
        rules: list[tuple[str, str]] | None = None,
    ) -> dict[str, int]:
        """
        按本次测试的 run_id 清理所有衍生脏数据（子表先删、父表后删），返回各表删除行数。
        """
        if not run_id or not str(run_id).strip() or not self.exists():
            return {}
        pattern = f"%{run_id}%"
        target_rules = rules if rules is not None else DEFAULT_VAMPI_CLEANUP_RULES
        deleted: dict[str, int] = {}

        with self._connect() as conn:
            for table, column in target_rules:
                t = _validate_ident(table)
                c = _validate_ident(column)
                exists = conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name=?",
                    (t,),
                ).fetchone()
                if not exists:
                    continue
                cur = conn.execute(f"DELETE FROM {t} WHERE {c} LIKE ?", (pattern,))
                deleted[t] = deleted.get(t, 0) + max(0, cur.rowcount)
            conn.commit()
        return deleted
