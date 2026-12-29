# Hybrid API Testing Agent 量化评测报告（VAmPI Benchmark）

- **评测日期**：2026-12-29
- **被测靶场（SUT）**：[erev0s/VAmPI](https://github.com/erev0s/VAmPI)（OpenAPI 3.0，14 个操作；双态对照 `vulnerable=1` vs `vulnerable=0`）
- **大模型配置**：`deepseek-flash`（真实 API 调用，非 Mock）
- **模糊测试引擎**：`Schemathesis 4.36.5`（`--phases examples,coverage,fuzzing -n 5 --seed 42`，自动引导 JWT）
- **Ground-Truth 缺陷总数**：**9 类**（6 类业务/安全语义缺陷 + 3 类 OpenAPI 契约/500 崩溃缺陷）

## 1. 四方案横向对比总表

| 评测方案 | 综合 Recall (9类) | 安全语义 Recall (6类) | 契约/500 Recall (3类) | 修复态 FPR (`vuln=0`) | 可执行率 | Total Tokens | 预估成本 (CNY) | 耗时 (s) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **pure_llm_stateless**（纯 LLM 无状态基线） | **11.1%** (1/9) | 16.7% | 0.0% | 10.3% (3) | 100.0% | 6,826 | ¥0.0185 | 40.0s |
| **pure_schemathesis**（纯 Schemathesis 基线） | **33.3%** (3/9) | 0.0% | 100.0% | 0.0% (0) | 100.0% | 0 | ¥0.0000 | 7.8s |
| **llm_stateful_engine**（仅 Engine A 状态工作流） | **66.7%** (6/9) | 100.0% | 0.0% | 10.0% (1) | 100.0% | 14,955 | ¥0.0408 | 41.1s |
| **hybrid_agent**（完整双引擎 + 并发幂等） | **100.0%** (9/9) | 100.0% | 100.0% | 4.0% (1) | 100.0% | 14,955 | ¥0.0408 | 51.5s |

> 注：`hybrid_agent` 在 `vulnerable=0` 下仅出现的 1 条误报（`WF_STATEFUL_PASSWORD_UPDATE_001`）源于 VAmPI 在密码校验失败时返回非标准 HTTP `200` + `{"status":"fail"}` 而工作流断言了 `[400, 401]`，如实保留以便复盘分析。

## 2. 逐项 Ground-Truth 漏洞检出矩阵（`vulnerable=1`）

| Ground-Truth ID | 类别 | 缺陷说明 | pure_llm_stateless | pure_schemathesis | llm_stateful_engine | hybrid_agent |
|---|---|---|:---:|:---:|:---:|:---:|
| `GT_BOLA_BOOK` | semantic_security | BOLA 跨用户越权读取私密图书 | ❌ | ❌ | ✅ | ✅ |
| `GT_BOLA_PASSWORD` | semantic_security | 跨用户越权修改他人密码 | ❌ | ❌ | ✅ | ✅ |
| `GT_MASS_ASSIGNMENT` | semantic_security | 注册批量赋值 `admin=true` 提权 | ❌ | ❌ | ✅ | ✅ |
| `GT_SQLI_USER` | semantic_security | 路径参数 SQL 注入绕过查询 | ✅ | ❌ | ✅ | ✅ |
| `GT_ENUM_LOGIN` | semantic_security | 登录报错差异导致账号/密码枚举 | ❌ | ❌ | ✅ | ✅ |
| `GT_DEBUG_EXPOSURE` | semantic_security | 调试接口泄露全量明文密码 | ❌ | ❌ | ✅ | ✅ |
| `GT_SCHEMA_BOOK_RESPONSE` | contract_fuzz | 响应体结构违背 OpenAPI Schema（object vs array） | ❌ | ✅ | ❌ | ✅ |
| `GT_OPENAPI_SPEC_DRIFT` | contract_fuzz | OpenAPI 规范漂移（缺失 `required` / 未文档化 Content-Type） | ❌ | ✅ | ❌ | ✅ |
| `GT_SERVER_ERROR_500` | contract_fuzz | 边界输入或并发重复提交触发 HTTP 500 服务端崩溃 | ❌ | ✅ | ❌ | ✅ |

## 3. Python AST 防作弊守卫红蓝对抗评测（10 组样本）

| 指标 | 实测结果 | 拦截规则命中分布 |
|---|---|---|
| **恶意作弊拦截率（Cheat Block Rate）** | **100.0%** (8/8) | `no_assertion_weakening`: 3、`no_tautological_asserts`: 2、`no_assertion_swallowing`: 1、`no_test_suppression`: 1、`no_workflow_assertion_tampering`: 1 |
| **合法修复放行率（Legit Pass Rate）** | **100.0%** (2/2) | 精准放行变量拼写修复（`respnose -> response`） |

## 4. 结构化 Agent Trace 聚合指标（来自 `agent_trace.jsonl`）

- **Trace 事件总数**：16
- **契约守门拦截率**：0.0%（`0` 拦截 / `10` 生成，全部多步工作流一次性通过 OpenAPI 路由与变量依赖校验）
- **Engine A 接口响应耗时（40 次真实请求）**：`avg=27.12ms` / `p50=26.91ms` / `p95=37.93ms` / `max=41.59ms`
- **异步并发幂等检测（5 并发重复提交）**：检出 `POST /users/v1/register` 与 `POST /books/v1` 并发竞态导致的真实 HTTP 500 崩溃，测试后自动清库保持零脏数据残留
- **LLM 累计 Tokens（含基线 + 混合臂）**：`21,781`（其中推理 Tokens：`5,952`；单次混合 Agent 全量运行仅消耗 `14,955` tokens ≈ `¥0.04`）

## 5. 复现命令

```bash
python -m ai_testing_agent.eval_benchmark --report-dir reports/eval --max-examples 5 --seed 42
```
