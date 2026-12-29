# -*- coding: utf-8 -*-
"""
异步并发幂等性与竞态条件校验引擎（补丁 2）

核心能力：
1. 使用 httpx.AsyncClient + asyncio.gather 对写操作接口发起并发重复提交，
   验证服务端在高并发重复请求下的幂等性、并发安全与抗竞态能力。
2. 同步统计并发请求的 Avg / P50 / P95 / Max 响应延迟（毫秒）。
3. 可选联动 SQLiteDBVerifier 校验并发写入后数据库真实落库行数 <= max_expected_rows，
   同时精准识别：
   - 并发竞态导致的 HTTP 5xx（如 SQLite IntegrityError / UNIQUE constraint 崩溃）
   - 重复提交被多次成功写入（success_count > 1 或 DB 重复脏行）
"""

import os
import uuid
import time
import asyncio
from typing import Any

import httpx

from .db_verifier import SQLiteDBVerifier


def compute_latency_percentiles(latencies_ms: list[float]) -> dict[str, float | int]:
    """计算延迟样本的 count / min / avg / p50 / p95 / max（毫秒）"""
    if not latencies_ms:
        return {
            "count": 0,
            "min_ms": 0.0,
            "avg_ms": 0.0,
            "p50_ms": 0.0,
            "p95_ms": 0.0,
            "max_ms": 0.0,
        }
    xs = sorted(float(v) for v in latencies_ms)
    n = len(xs)

    def _pct(p: float) -> float:
        if n == 1:
            return xs[0]
        k = (n - 1) * p
        f = int(k)
        c = min(f + 1, n - 1)
        return xs[f] + (xs[c] - xs[f]) * (k - f)

    return {
        "count": n,
        "min_ms": round(xs[0], 2),
        "avg_ms": round(sum(xs) / n, 2),
        "p50_ms": round(_pct(0.50), 2),
        "p95_ms": round(_pct(0.95), 2),
        "max_ms": round(xs[-1], 2),
    }


def _is_business_success(status_code: int, body_text: str, body_json: Any) -> bool:
    """
    判定单次写请求是否“业务成功”：
    - 兼容标准 REST（2xx）与类似 VAmPI 的 HTTP 200 + {"status": "fail"} 语义。
    """
    if not (200 <= status_code < 300):
        return False
    if isinstance(body_json, dict):
        st = str(body_json.get("status") or "").lower()
        if st in ("fail", "error", "failed"):
            return False
    return True


async def run_concurrent_idempotency_check_async(
    base_url: str,
    method: str,
    path: str,
    payload: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    concurrency: int = 5,
    timeout: float = 15.0,
    db_path: str | None = None,
    db_table: str | None = None,
    db_where: dict[str, Any] | None = None,
    max_expected_rows: int = 1,
    cleanup_run_id: str | None = None,
) -> dict[str, Any]:
    """
    异步并发向同一写接口发送 concurrency 份完全相同的请求，评估幂等性与竞态健壮性。
    """
    url = base_url.rstrip("/") + "/" + path.lstrip("/")
    verb = str(method).upper()
    n = max(2, int(concurrency))

    async def _one_req(client: httpx.AsyncClient, idx: int) -> dict:
        t0 = time.perf_counter()
        try:
            resp = await client.request(
                method=verb,
                url=url,
                headers=headers or None,
                json=payload,
            )
            elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
            try:
                bjson = resp.json()
            except Exception:
                bjson = None
            return {
                "seq": idx,
                "status_code": resp.status_code,
                "business_success": _is_business_success(resp.status_code, resp.text or "", bjson),
                "elapsed_ms": elapsed_ms,
                "body_preview": (resp.text or "")[:240],
                "error": None,
            }
        except Exception as e:
            elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
            return {
                "seq": idx,
                "status_code": 0,
                "business_success": False,
                "elapsed_ms": elapsed_ms,
                "body_preview": "",
                "error": str(e),
            }

    async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as client:
        outcomes = await asyncio.gather(*[_one_req(client, i + 1) for i in range(n)])

    status_dist: dict[str, int] = {}
    latencies: list[float] = []
    success_count = 0
    server_errors_5xx = 0
    network_errors = 0

    for item in outcomes:
        sc = item["status_code"]
        status_dist[str(sc)] = status_dist.get(str(sc), 0) + 1
        latencies.append(item["elapsed_ms"])
        if item["business_success"]:
            success_count += 1
        if sc >= 500:
            server_errors_5xx += 1
        if item["error"]:
            network_errors += 1

    db_row_count = None
    db_checked = False
    cleaned_rows = {}
    if db_path and db_table and db_where and os.path.isfile(db_path):
        verifier = SQLiteDBVerifier(db_path)
        if verifier.table_exists(db_table):
            db_row_count = verifier.count_rows(db_table, db_where)
            db_checked = True
        if cleanup_run_id:
            cleaned_rows = verifier.cleanup_by_run_id(cleanup_run_id)

    issues: list[str] = []
    if server_errors_5xx > 0:
        issues.append(
            f"并发重复提交触发 {server_errors_5xx} 次 HTTP 5xx 竞态崩溃（缺少并发锁或唯一约束异常未捕获）"
        )
    if network_errors > 0:
        issues.append(f"并发请求出现 {network_errors} 次网络/超时异常")
    if success_count == 0:
        issues.append("并发提交全部未业务成功（可能接口不可用或前置鉴权失败）")
    elif success_count > 1:
        issues.append(f"并发重复提交被业务成功接受 {success_count} 次（期望 <= 1，存在幂等性缺失）")
    if db_checked and db_row_count is not None and db_row_count > max_expected_rows:
        issues.append(f"数据库表 {db_table} 落库 {db_row_count} 行（期望 <= {max_expected_rows}，存在重复脏写）")

    return {
        "endpoint": f"{verb} {path}",
        "url": url,
        "concurrency": n,
        "passed": len(issues) == 0,
        "issues": issues,
        "business_success_count": success_count,
        "server_errors_5xx": server_errors_5xx,
        "network_errors": network_errors,
        "status_distribution": status_dist,
        "latency": compute_latency_percentiles(latencies),
        "db_verification": {
            "checked": db_checked,
            "table": db_table or "",
            "row_count": db_row_count,
            "max_expected_rows": max_expected_rows,
            "cleaned_rows": cleaned_rows,
        },
        "samples": outcomes,
    }


def run_concurrent_idempotency_check(**kwargs) -> dict[str, Any]:
    """同步封装入口，便于从普通 Python / Pytest / Hybrid Runner 调用"""
    return asyncio.run(run_concurrent_idempotency_check_async(**kwargs))


def run_vampi_idempotency_suite(
    base_url: str,
    db_path: str | None = None,
    concurrency: int = 5,
) -> dict[str, Any]:
    """
    针对 VAmPI 典型写操作（重复注册用户 + 重复创建同名书籍）执行并发幂等性检查，
    并自动清理本次测试写入的脏数据。
    """
    run_tag = f"idemp_{uuid.uuid4().hex[:8]}"
    results: list[dict] = []

    # 场景 1：并发重复注册同一用户
    reg_user = f"user_{run_tag}"
    res_reg = run_concurrent_idempotency_check(
        base_url=base_url,
        method="POST",
        path="/users/v1/register",
        payload={"username": reg_user, "password": "IdempPass1!", "email": f"{reg_user}@mail.com"},
        concurrency=concurrency,
        db_path=db_path,
        db_table="users",
        db_where={"username": reg_user},
        max_expected_rows=1,
        cleanup_run_id=None,  # 留待场景 2 登录后一起清理
    )
    results.append(res_reg)

    # 场景 2：用刚注册用户登录，并发重复创建同一本私有书籍
    token = ""
    try:
        login_resp = httpx.post(
            f"{base_url.rstrip('/')}/users/v1/login",
            json={"username": reg_user, "password": "IdempPass1!"},
            timeout=10.0,
        )
        token = (login_resp.json() or {}).get("auth_token", "")
    except Exception:
        token = ""

    if token:
        book_title = f"book_{run_tag}"
        res_book = run_concurrent_idempotency_check(
            base_url=base_url,
            method="POST",
            path="/books/v1",
            payload={"book_title": book_title, "secret": f"sec_{run_tag}"},
            headers={"Authorization": f"Bearer {token}"},
            concurrency=concurrency,
            db_path=db_path,
            db_table="books",
            db_where={"book_title": book_title},
            max_expected_rows=1,
            cleanup_run_id=run_tag,
        )
        results.append(res_book)
    elif db_path and os.path.isfile(db_path):
        SQLiteDBVerifier(db_path).cleanup_by_run_id(run_tag)

    failed_checks = [r for r in results if not r["passed"]]
    return {
        "run_tag": run_tag,
        "total_checks": len(results),
        "passed_checks": len(results) - len(failed_checks),
        "failed_checks": len(failed_checks),
        "checks": results,
    }
