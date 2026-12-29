# -*- coding: utf-8 -*-
"""
被测靶场（SUT）生命周期管理器

用于安全、可控地启停本地 VAmPI（Flask + Connexion + SQLite）靶场：
1. 使用 VAmPI 独立虚拟环境启动，关闭 Werkzeug debug reloader（debug=False），
   避免 Windows/Linux 下残留子进程。
2. 支持显式切换 vulnerable=1 / vulnerable=0 与 tokentimetolive。
3. 启动后自动轮询健康端点，并可选调用 GET /createdb 重置测试数据库，确保幂等性。
"""

import os
import sys
import time
import subprocess
from contextlib import contextmanager

import httpx

from . import config


def _resolve_vampi_python(vampi_dir: str) -> str:
    """优先使用 VAmPI 独立 .venv 的 Python 解释器"""
    candidates = [
        os.path.join(vampi_dir, ".venv", "Scripts", "python.exe"),
        os.path.join(vampi_dir, ".venv", "bin", "python"),
    ]
    for path in candidates:
        if os.path.exists(path):
            return path
    return sys.executable


def wait_for_service(url: str, timeout: float = 25.0) -> bool:
    """轮询目标 URL 直到返回 2xx/3xx/4xx（服务已响应）"""
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            resp = httpx.get(url, timeout=1.5)
            if resp.status_code < 500:
                return True
        except Exception:
            pass
        time.sleep(0.3)
    return False


def reset_sut_db(base_url: str, reset_path: str = "/createdb",
                 method: str = "GET", timeout: float = 10.0) -> bool:
    """调用靶场重置端点（如 VAmPI 的 GET /createdb）恢复干净初始数据"""
    url = base_url.rstrip("/") + "/" + reset_path.lstrip("/")
    try:
        resp = httpx.request(method.upper(), url, timeout=timeout)
        return 200 <= resp.status_code < 300
    except Exception:
        return False


@contextmanager
def vampi_server(
    vampi_dir: str | None = None,
    host: str = "127.0.0.1",
    port: int = config.DEFAULT_VAMPI_PORT,
    vulnerable: int = 1,
    token_ttl: int = 300,
    reset_db: bool = True,
    timeout: float = 25.0,
):
    """
    上下文管理器：启动 VAmPI 服务 -> 健康检查 -> 可选 /createdb -> yield base_url -> 退出清理。
    """
    target_dir = os.path.abspath(vampi_dir or os.getenv("VAMPI_DIR", config.DEFAULT_VAMPI_DIR))
    if not os.path.isdir(target_dir):
        raise FileNotFoundError(f"VAmPI 目录不存在: {target_dir}")

    py_exe = _resolve_vampi_python(target_dir)
    env = os.environ.copy()
    env["vulnerable"] = str(int(bool(vulnerable)))
    env["tokentimetolive"] = str(int(token_ttl))
    env["port"] = str(int(port))

    # 以 debug=False 启动，避免 Werkzeug reloader 派生不可控子进程
    bootstrap = (
        "import os; from config import vuln_app; "
        f"vuln_app.run(host='{host}', port=int(os.getenv('port', {int(port)})), debug=False)"
    )

    proc = subprocess.Popen(
        [py_exe, "-c", bootstrap],
        cwd=target_dir,
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.STDOUT,
        shell=False,
    )
    base_url = f"http://{host}:{int(port)}"
    try:
        if not wait_for_service(f"{base_url}/", timeout=timeout):
            raise RuntimeError(f"VAmPI 服务 {base_url} 在 {timeout}s 内未就绪")
        if reset_db:
            if not reset_sut_db(base_url, "/createdb", "GET"):
                raise RuntimeError(f"VAmPI 数据库初始化 /createdb 失败: {base_url}")
        yield base_url
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
