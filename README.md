# Hybrid API Testing Agent & MCP Server

[![CI & Quality Gate](https://github.com/none1129/hybrid-api-testing-agent/actions/workflows/tests.yml/badge.svg)](https://github.com/none1129/hybrid-api-testing-agent/actions/workflows/tests.yml)

> 面向现代 REST API 的 **双引擎混合自动化测试 Agent 与 AI 原生 MCP Server**：融合 **LLM 状态依赖工作流引擎（Engine A）** 与 **Schemathesis 契约模糊测试引擎（Engine B）**，配备 **11 重 Python `ast` 防作弊自愈护栏**、**SQLite 落库校验与自动清库**、**`pytest-xdist` 并发与异步幂等压测**、**Git Diff 精准增量触发**、**结构化 Agent Trace 可观测日志** 及 **CI 质量门禁**。

**核心设计原则**：让大模型专注于**多接口状态编排与安全/业务语义推理**，让确定性引擎掌控**契约守门、Pytest 模板渲染、模糊测试、AST 防作弊校验与质量门禁**——绝不允许 Agent 通过删用例、写 `assert True`、弱化状态码断言或 `try/except` 吞异常来“假装修绿”。

---

## 系统架构

```mermaid
flowchart TD
    A["OpenAPI 3.0 (YAML/JSON/URL) + Git Diff"] --> B["Stage 1: OpenAPI 解析与依赖图<br/>api_schema_parser + git_diff_analyzer"]
    B --> C1["Engine A: 状态依赖 & 安全工作流<br/>RAG + DeepSeek + 契约守门"]
    B --> C2["Engine B: Schemathesis 模糊测试<br/>自动引导 JWT + 契约/500 探测"]
    C1 --> D1["确定性 Pytest + Httpx + Allure 代码生成<br/>xdist 并发隔离 + SQLite 落库校验/清库 + Avg/P95"]
    C2 --> D2["NDJSON cURL 解码 + 原生 Allure 结果"]
    B --> C3["异步并发幂等压测<br/>httpx.AsyncClient + DB 行数校验"]
    D1 --> E["统一混合报告 + Allure + JSONL Agent Trace"]
    D2 --> E
    C3 --> E
    E --> F["真假接口 Bug 归因与一键复现 cURL<br/>true_api_bug / spec_drift / test_code_bug"]
    F -- "test_code_error (conf >= 0.80)" --> G["11 重 Python AST 防作弊守卫 + 备份/Diff 审计自愈"]
    G --> D1
    F -- "api_defect" --> H["Markdown + JSON 缺陷报告 (含复现 cURL)<br/>严禁改写测试断言"]
    E --> I["CI 质量门禁 (ci_quality_gate) & FastMCP Server (7 Tools)"]
```

---

## 核心特性

1. **双引擎混合测试 + Allure 统一报告**
   - **OpenAPI 依赖图自动构建**（`api_schema_parser.py`）：支持本地 YAML/JSON 与在线 URL，自动识别认证接口（`register/login`）、受保护端点、重置端点（`/createdb`）、调试端点（`/_debug`）与资源生产者→消费者依赖链。
   - **Engine A（状态依赖与安全语义引擎）**（`workflow_case_generator.py` / `workflow_code_generator.py`）：基于紧凑 OpenAPI 摘要 + 本地 Chroma RAG 引导 DeepSeek 生成多步跨用户工作流（支持 `{{run_id}}` 隔离、`extract` 动态变量传递、`same_as_var` 枚举比对），经确定性契约守门拦截幻觉接口与悬空变量后，100% 确定性渲染为 `Pytest + Httpx + Allure` 脚本并强制 `compile()`。
   - **Engine B（Schemathesis 模糊与契约引擎）**（`schemathesis_engine.py`）：集成 `Schemathesis 4.36.5`，自动引导获取有效 Bearer JWT 穿透受保护接口、自动排除破坏性重置端点，同步产出原生 Allure 结果与解码后的复现 `curl`。
2. **11 重 Python `ast` 防作弊自愈闭环 + 真假 Bug 归因**
   - **深度 AST 防作弊护栏**（`safe_test_repair.py`）：在“语法编译、函数数/断言数不减少、禁危险调用（含 `from-import` 与 `getattr` 逃逸）、禁 `skip/xfail`”基础上，进一步拦截**恒真/空壳断言**（`assert True` / `1==1` / `is not None`）、**断言弱化与预期状态码篡改**（`== 200` 改为 `== 500`、`in [200,500]`、`< 600`、`or`、扩大 `in [...]` 集合）、**`try/except` 吞断言异常**、**原始函数改名偷换**以及 **工作流字典 `assertions` 改写**，并在 `audit.jsonl` 记录备份路径与 Unified Diff。
   - **真假接口 Bug 归因与复现 cURL**（`failure_analyzer.py` / `agent_orchestrator.py`）：确定性优先 + LLM 兜底，精准区分 `true_api_bug` / `spec_drift` / `test_code_bug` / `test_data_bug` / `environment_issue`，对所有 `api_defect` 自动产出含一键复现 `bash curl` 的 Markdown + JSON 缺陷报告。
3. **测开工程实战增强（DB 落库 + xdist 并发 + 幂等压测 + Agent Trace）**
   - **SQLite 落库校验与自动清库**（`db_verifier.py` / `generated_tests/conftest.py`）：参数化 + 标识符白名单防注入直连校验数据库真实落库字段，并在 `yield`/`finally` 按 `run_id` 外键安全顺序自动清理测试脏数据。
   - **`pytest-xdist` 并发隔离 + Avg/P95 延迟 + 异步幂等检查**（`test_runner.py` / `idempotency_tester.py`）：`run_id` 融合 `PYTEST_XDIST_WORKER` 支持 `-n auto` 并发执行；自动采集并聚合单接口 Avg/P50/P95/Max 响应耗时；基于 `httpx.AsyncClient + asyncio.gather` 对写接口执行并发重复提交压测（在 VAmPI 上实测捕获注册/建书接口真实 HTTP 500 竞态崩溃）。
   - **结构化 JSONL Agent Trace**（`trace_logger.py`）：全链路记录 OpenAPI 解析、RAG 命中、DeepSeek 推理/输出 Token、契约守门拦截、AST 守卫判定、自愈 Diff 与 Bug Report 生成，直接支撑评测脚本自动聚合。
4. **AI 原生双入口（FastMCP Server + Git Diff 精准触发 + CI 质量门禁）**
   - **Git Diff 变更接口精准触发**（`git_diff_analyzer.py`）：支持 OpenAPI Spec Diff、Connexion `operationId` 两阶段函数/模块级映射（含 hunk 上下文追踪）、FastAPI/Flask 路由装饰器扫描与依赖图前置链自动补齐（VAmPI 单函数改动实测**测试范围缩减 92.9%**）。
   - **FastMCP Server**（`mcp_server.py` / `mcp_config.example.json`）：基于 `fastmcp==4.2.12` 暴露 **7 个标准 MCP Tools**（OpenAPI 依赖分析、Git Diff 影响识别、双引擎混合测试、并发幂等审计、AST 自愈归因、质量门禁评估、Trace 指标查询），可直接接入 Cursor / Claude Desktop。
   - **GitHub Actions CI 质量门禁**（`ci_quality_gate.py` / `.github/workflows/tests.yml`）：支持按 Critical/High 真漏洞数、OpenAPI 规范漂移、P95 延迟 SLA 与幂等失败阈值自动阻断合并，并输出 Markdown Step Summary。

---

## 量化评测结果（VAmPI Benchmark，真实 `deepseek-flash` + `Schemathesis`）

所有数据均来自本地 VAmPI（`vulnerable=1` vs `vulnerable=0`）真实运行，完整评测报告见 [docs/EVAL_REPORT.md](docs/EVAL_REPORT.md)：

| 评测方案 | 综合 Recall (9类) | 安全语义 Recall (6类) | 契约/500 Recall (3类) | 修复态 FPR (`vuln=0`) | 可执行率 | Total Tokens | 预估成本 (CNY) | 耗时 (s) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **pure_llm_stateless**（纯 LLM 无状态基线） | **11.1%** (1/9) | 16.7% | 0.0% | 10.3% (3) | 100.0% | 6,826 | ¥0.0185 | 40.0s |
| **pure_schemathesis**（纯 Schemathesis 基线） | **33.3%** (3/9) | 0.0% | 100.0% | 0.0% (0) | 100.0% | 0 | ¥0.0000 | 7.8s |
| **llm_stateful_engine**（仅 Engine A 状态工作流） | **66.7%** (6/9) | 100.0% | 0.0% | 10.0% (1) | 100.0% | 14,955 | ¥0.0408 | 41.1s |
| **hybrid_agent**（完整双引擎 + 并发幂等） | **100.0%** (9/9) | 100.0% | 100.0% | 4.0% (1) | 100.0% | 14,955 | ¥0.0408 | 51.5s |

- **Python AST 防作弊红蓝对抗基准（10 组样本）**：恶意作弊拦截率 **100.0% (8/8)**，合法修复放行率 **100.0% (2/2)**。
- **离线全量回归测试（无 API Key，CI 同口径）**：**153 / 153 passed**（0 failed / 0 skipped）。

---

## 快速上手

### 1. 环境安装

```bash
git clone https://github.com/none1129/hybrid-api-testing-agent.git
cd hybrid-api-testing-agent

# 推荐使用 uv（或 python -m venv .venv）
uv venv .venv --python 3.12
.venv\Scripts\activate   # Linux/macOS: source .venv/bin/activate

uv pip install -r requirements.txt
uv pip install -e . --no-deps
```

### 2. 运行离线全量回归（无需 API Key）

```bash
pytest tests/ --basetemp=.pytest_tmp -v
```

### 3. 配置 DeepSeek API Key（可选，仅真实 LLM 生成/评测需要）

```bash
copy .env.example .env   # Linux/macOS: cp .env.example .env
```

编辑 `.env`（已被 `.gitignore` 忽略，严禁提交）：
```env
OPENAI_API_KEY=your_deepseek_api_key
OPENAI_BASE_URL=https://api.deepseek.com/v1
MODEL_NAME=deepseek-flash
TEST_BASE_URL=http://127.0.0.1:8000
```

### 4. 运行双引擎混合测试（对接本地 VAmPI 靶场）

```bash
# 全量双引擎 + xdist 并发 + SQLite 落库校验清理 + 异步幂等 + Allure + Bug 归因
python -m ai_testing_agent.hybrid_runner --vampi --vulnerable 1 --workers 2 --idempotency

# 基于 Git Diff 仅精准回归变更接口
python -m ai_testing_agent.hybrid_runner --vampi --git-diff-repo ../VAmPI --base-ref HEAD~1 --head-ref HEAD

# 运行 CI 质量门禁
python -m ai_testing_agent.ci_quality_gate --hybrid-report reports/hybrid_report.json --max-critical-bugs 0 --max-high-bugs 0
```

### 5. 启动 FastMCP Server（接入 Cursor / Claude Desktop）

```bash
# stdio 模式（默认，配置模板见 mcp_config.example.json）
python -m ai_testing_agent.mcp_server

# HTTP 模式
python -m ai_testing_agent.mcp_server --transport streamable-http --port 8766
```

### 6. 复现 4 方案量化评测（VAmPI Benchmark）

```bash
python -m ai_testing_agent.eval_benchmark --report-dir reports/eval --max-examples 5 --seed 42
```

---

## 核心目录结构

```text
hybrid-api-testing-agent/
├── ai_testing_agent/
│   ├── api_schema_parser.py       # Stage 1: 多源 OpenAPI 解析 + 鉴权拓扑与资源依赖图
│   ├── workflow_case_generator.py # Engine A: 紧凑摘要 + RAG + DeepSeek + 契约守门
│   ├── workflow_code_generator.py # Engine A: 确定性 Pytest/Httpx/Allure/DB 模板渲染
│   ├── schemathesis_engine.py     # Engine B: Schemathesis 4.x + JWT 引导 + NDJSON cURL 解码
│   ├── db_verifier.py             # SQLite 落库断言与按 run_id 外键顺序自动清库
│   ├── idempotency_tester.py      # httpx.AsyncClient 异步并发幂等压测与 P95 延迟统计
│   ├── test_runner.py             # Pytest 执行器（xdist 并发 + Allure + 接口级 Avg/P95）
│   ├── failure_analyzer.py        # 真假接口 Bug 归因 + 一键复现 cURL 提取/合成
│   ├── safe_test_repair.py        # 11 重 Python AST 防作弊校验 + 备份 + Unified Diff 审计
│   ├── agent_orchestrator.py      # 受控自愈闭环 + 双引擎统一 Triage 与缺陷报告生成
│   ├── trace_logger.py            # 结构化 JSONL Agent Trace 日志与指标聚合
│   ├── git_diff_analyzer.py       # Git Diff / OpenAPI Diff 变更接口精准映射与依赖扩展
│   ├── ci_quality_gate.py         # CI 质量门禁判定与 GitHub Step Summary 渲染
│   ├── mcp_server.py              # FastMCP Server（7 个标准 MCP Tools + 状态 Resource）
│   ├── hybrid_runner.py           # 双引擎流水线总编排 CLI
│   ├── eval_benchmark.py          # VAmPI 四方案量化对比评测与 AST 红蓝微基准
│   └── sut_manager.py             # 本地 VAmPI 靶场隔离启停与数据库重置管理
├── generated_tests/               # 确定性生成的 Pytest 用例与共享 conftest.py
├── tests/                         # 153 项离线回归与红蓝对抗单测
├── docs/
│   ├── EVAL_REPORT.md             # VAmPI 实跑四方案量化评测报告
│   └── 软件测试规范.md             # 本地 Chroma RAG 知识源
├── .github/workflows/tests.yml    # GitHub Actions 离线全量回归 + MCP 校验 + 质量门禁
├── mcp_config.example.json        # Cursor / Claude Desktop MCP 接入配置模板
└── requirements.txt
```

---

## 致谢与基线声明

- 初始五阶段骨架参考开源项目 [Augensternsy/ai-testing-agent](https://github.com/Augensternsy/ai-testing-agent)（MIT License），在此基础上完成了双引擎混合测试、11 重 AST 防作弊、SQLite 落库校验、xdist 并发与异步幂等、Agent Trace、Git Diff 精准触发、FastMCP Server、CI 质量门禁与 VAmPI 量化评测体系的全面重构升级。
- 第一阶段被测靶场使用 [erev0s/VAmPI](https://github.com/erev0s/VAmPI)。

## License

MIT
