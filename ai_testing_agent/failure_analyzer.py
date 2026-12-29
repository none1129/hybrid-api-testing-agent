# -*- coding: utf-8 -*-
"""
失败分析与真假接口 Bug 归因器 - AI 测试流水线第五阶段（模块 2 升级版）

功能：
1. 确定性预检优先（命中即直接输出，避免不必要的 LLM 幻觉与 Token 消耗）：
   - 环境类错误（ConnectionError / Timeout / DNS） -> environment_error
   - 测试代码错误（SyntaxError / IndentationError / NameError / ImportError） -> test_code_error
   - Engine A 工作流高置信真接口缺陷（5xx 服务端崩溃、BOLA/BFLA/Mass Assignment/SQLi/
     Enumeration/Data Exposure 安全契约违背） -> api_defect（强制 repair_allowed=False）
2. 确定性无法判定时，调用 DeepSeek 进行结构化归因。
3. 自动提取或合成可一键复现的 `curl` 命令（extract_or_build_curl）。
4. 新增 Engine B Schemathesis 缺陷归因器（analyze_schemathesis_finding），
   明确区分 5xx 崩溃 / 响应 Schema 违背 / OpenAPI 规范漂移。
"""

import re
import json
import shlex
from urllib.parse import quote, urlencode

from . import config


VALID_CATEGORIES = set(config.CATEGORIES)

_WORKFLOW_TAG_RE = re.compile(r"\[(WF_ID|CATEGORY|STEP|STATUS|CURL)=([^\]]+)\]")

# 环境类错误特征（小写匹配）
_ENV_PATTERNS = [
    "connectionerror",
    "connection refused",
    "connecterror",
    "readtimeout",
    "read timeout",
    "connecttimeouterror",
    "connect timeout",
    "max retries exceeded",
    "connectionaborted",
    "connectionreseterror",
    "newconnectionerror",
    "name or service not known",
    "nodename nor servname",
    "failed to establish a new connection",
    "errno 111",
    "errno 10061",
    "temporary failure in name resolution",
]

# 测试代码类错误特征
_CODE_PATTERNS = [
    ("syntaxerror", "SyntaxError"),
    ("indentationerror", "IndentationError"),
    ("nameerror", "NameError"),
    ("importerror", "ImportError"),
    ("modulenotfounderror", "ModuleNotFoundError"),
]

# 高置信安全/语义接口缺陷类别（来自 Engine A 工作流标签）
_SECURITY_BUG_CATEGORIES = {
    "bola": ("critical", "跨用户对象级越权（BOLA）"),
    "bfla": ("critical", "功能级越权（BFLA）"),
    "mass_assignment": ("critical", "批量赋值提权（Mass Assignment）"),
    "input_validation": ("critical", "输入校验/注入防护失效"),
    "data_exposure": ("high", "敏感信息/调试数据泄露"),
    "enumeration": ("medium", "账号/密码错误提示可枚举"),
}


# ---------- 复现 cURL 提取与合成 ----------

def extract_workflow_tags(failure: dict) -> dict[str, str]:
    """从 Engine A 工作流失败信息中提取结构化标签"""
    blob = str(failure.get("message") or "") + "\n" + str(failure.get("traceback") or "")
    return dict(_WORKFLOW_TAG_RE.findall(blob))


def build_curl_from_test_case(
    test_case: dict | None,
    api_spec: dict | None = None,
    base_url: str | None = None,
) -> str:
    """当失败日志未直接携带 curl 时，根据 test_case + api_spec 确定性合成可复现 curl 命令"""
    if not isinstance(test_case, dict):
        return ""
    req = test_case.get("request")
    if not isinstance(req, dict):
        return ""

    api_path = ""
    method = "GET"
    if isinstance(api_spec, dict):
        api_path = str(api_spec.get("api") or api_spec.get("path") or "")
        method = str(api_spec.get("method") or "GET").upper()
    if not api_path:
        api_path = str(test_case.get("api") or test_case.get("path") or "")
    if not api_path:
        return ""

    path_params = req.get("path_params") or {}
    query_params = req.get("query_params") or {}
    headers = req.get("headers") or {}
    body = req.get("body")

    resolved_path = api_path
    if isinstance(path_params, dict):
        for k, v in path_params.items():
            resolved_path = resolved_path.replace("{" + str(k) + "}", quote(str(v), safe=""))

    host = (base_url or config.get_test_base_url()).rstrip("/")
    full_url = host + "/" + resolved_path.lstrip("/")
    if isinstance(query_params, dict) and query_params:
        sep = "&" if "?" in full_url else "?"
        full_url = full_url + sep + urlencode(query_params, doseq=True)

    parts = ["curl", "-i", "-X", method, shlex.quote(full_url)]
    if isinstance(headers, dict):
        for hk, hv in headers.items():
            parts.extend(["-H", shlex.quote(f"{hk}: {hv}")])
    if body is not None and body != {}:
        if not any(k.lower() == "content-type" for k in (headers or {})):
            parts.extend(["-H", shlex.quote("Content-Type: application/json")])
        parts.extend(["-d", shlex.quote(json.dumps(body, ensure_ascii=False))])
    return " ".join(parts)


def extract_or_build_curl(
    failure: dict,
    test_case: dict | None = None,
    api_spec: dict | None = None,
    base_url: str | None = None,
) -> str:
    """优先从失败信息直接提取真实执行过的 curl，否则由 test_case + api_spec 合成"""
    if isinstance(failure, dict) and failure.get("curl_command"):
        return str(failure["curl_command"])
    tags = extract_workflow_tags(failure or {})
    if tags.get("CURL"):
        return tags["CURL"]
    return build_curl_from_test_case(test_case, api_spec=api_spec, base_url=base_url)


# ---------- 规范化 ----------

def _infer_attribution(category: str, bug_type: str = "") -> str:
    if category == "api_defect":
        if bug_type == "openapi_spec_drift":
            return "spec_drift"
        return "true_api_bug"
    if category == "test_code_error":
        return "test_code_bug"
    if category == "test_data_error":
        return "test_data_bug"
    if category == "environment_error":
        return "environment_issue"
    return "inconclusive"


def _normalize_analysis(result: dict) -> dict:
    """规范化分析结果，补全字段并校验 category"""
    category = result.get("category")
    if category not in VALID_CATEGORIES:
        category = "unknown"

    try:
        confidence = float(result.get("confidence", 0.5))
    except (TypeError, ValueError):
        confidence = 0.5
    confidence = max(0.0, min(1.0, confidence))

    evidence = result.get("evidence") or []
    if not isinstance(evidence, list):
        evidence = [str(evidence)] if evidence else []
    evidence = [str(e) for e in evidence]

    root_cause = str(result.get("root_cause", "") or "")
    recommended_action = str(result.get("recommended_action", "") or "")

    repair_allowed = result.get("repair_allowed", False)
    if not isinstance(repair_allowed, bool):
        repair_allowed = bool(repair_allowed)

    # 非 test_code_error 一律不允许修复
    if category != "test_code_error":
        repair_allowed = False

    bug_type = str(result.get("bug_type", "") or "")
    severity = str(result.get("severity", "medium" if category == "api_defect" else "low") or "low")
    curl_command = str(result.get("curl_command", "") or "")
    attribution = str(result.get("attribution") or _infer_attribution(category, bug_type))

    return {
        "category": category,
        "attribution": attribution,
        "bug_type": bug_type,
        "severity": severity,
        "confidence": confidence,
        "root_cause": root_cause,
        "evidence": evidence,
        "recommended_action": recommended_action,
        "repair_allowed": repair_allowed,
        "curl_command": curl_command,
    }


# ---------- 确定性预检 ----------

def _deterministic_analysis(
    failure: dict,
    test_code: str,
    test_case: dict | None = None,
    api_spec: dict | None = None,
    base_url: str | None = None,
):
    """
    确定性预检：基于 traceback 关键字与 Engine A 结构化标签直接判定。
    命中返回规范化 dict，未命中返回 None。
    """
    message = str(failure.get("message") or "")
    traceback = str(failure.get("traceback") or "")
    blob = (message + "\n" + traceback).lower()
    curl_cmd = extract_or_build_curl(failure, test_case=test_case, api_spec=api_spec, base_url=base_url)

    # 1. 环境错误优先（连接类）
    for pat in _ENV_PATTERNS:
        if pat in blob:
            return _normalize_analysis({
                "category": "environment_error",
                "confidence": 0.95,
                "root_cause": f"检测到网络/连接类错误（命中模式: {pat}）",
                "evidence": [f"traceback 命中: {pat}"],
                "recommended_action": "检查被测服务是否启动、网络/DNS、环境变量(TEST_BASE_URL)、依赖是否安装",
                "repair_allowed": False,
                "curl_command": curl_cmd,
            })

    # 2. 测试代码错误（语法/缩进/命名/导入）
    for pat, name in _CODE_PATTERNS:
        if pat in blob:
            return _normalize_analysis({
                "category": "test_code_error",
                "confidence": 0.92,
                "root_cause": f"检测到测试代码错误: {name}",
                "evidence": [f"traceback 命中 {name}"],
                "recommended_action": "修正测试代码中的语法/命名/导入错误（经 AST 防作弊护栏验证）",
                "repair_allowed": True,
                "curl_command": curl_cmd,
            })

    # 3. Engine A 工作流高置信真接口缺陷归因（5xx / 安全语义契约违背）
    tags = extract_workflow_tags(failure)
    if tags:
        wf_id = tags.get("WF_ID", "")
        wf_cat = tags.get("CATEGORY", "").lower()
        step_name = tags.get("STEP", "")
        status_str = tags.get("STATUS", "")
        status_code = int(status_str) if status_str.isdigit() else None

        if status_code is not None and status_code >= 500:
            return _normalize_analysis({
                "category": "api_defect",
                "bug_type": "server_error_5xx",
                "severity": "critical",
                "confidence": 0.95,
                "root_cause": f"接口在工作流 {wf_id} 步骤「{step_name}」返回服务端内部错误 HTTP {status_code}",
                "evidence": [
                    f"workflow={wf_id}",
                    f"step={step_name}",
                    f"status_code={status_code}",
                    message[:260],
                ],
                "recommended_action": "确认服务端未捕获异常并修复，禁止修改测试断言；可使用附带 cURL 一键复现",
                "repair_allowed": False,
                "curl_command": curl_cmd,
            })

        if wf_cat in _SECURITY_BUG_CATEGORIES:
            sev, desc = _SECURITY_BUG_CATEGORIES[wf_cat]
            return _normalize_analysis({
                "category": "api_defect",
                "bug_type": wf_cat,
                "severity": sev,
                "confidence": 0.92,
                "root_cause": f"检测到真实接口安全/业务缺陷：{desc}（{wf_id} / {step_name}）",
                "evidence": [
                    f"workflow={wf_id}",
                    f"category={wf_cat}",
                    f"step={step_name}",
                    f"status_code={status_code}",
                    message[:260],
                ],
                "recommended_action": f"修复服务端 {desc} 缺陷并回归验证，严禁通过改写测试断言掩盖漏洞",
                "repair_allowed": False,
                "curl_command": curl_cmd,
            })

    return None


# ---------- Schemathesis 缺陷归因 ----------

def analyze_schemathesis_finding(finding: dict) -> dict:
    """
    对 Engine B（Schemathesis）检出的契约/模糊测试缺陷进行结构化归因：
    - ST101 ServerError -> critical 真接口崩溃 Bug (true_api_bug)
    - ST108 JsonSchemaError -> high 响应结构违背 OpenAPI 契约 (true_api_bug)
    - ST103/ST105/ST202 -> medium OpenAPI 规范与实现漂移 (spec_drift)
    """
    code = str(finding.get("code") or "")
    ftype = str(finding.get("type") or "")
    endpoint = str(finding.get("endpoint") or "")
    status_code = finding.get("status_code")
    msg = str(finding.get("message") or finding.get("title") or "")
    curl_cmd = str(finding.get("curl_command") or "")

    if code == "ST101" or ftype == "ServerError" or (isinstance(status_code, int) and status_code >= 500):
        return _normalize_analysis({
            "category": "api_defect",
            "attribution": "true_api_bug",
            "bug_type": "server_error_5xx",
            "severity": "critical",
            "confidence": 0.96,
            "root_cause": f"Schemathesis 模糊测试在 {endpoint} 触发服务端 5xx 崩溃（HTTP {status_code}）",
            "evidence": [f"code={code}", f"endpoint={endpoint}", msg[:260]],
            "recommended_action": "排查服务端异常处理与空值/边界校验，使用附带 cURL 复现并修复",
            "repair_allowed": False,
            "curl_command": curl_cmd,
        })

    if code == "ST108" or ftype == "JsonSchemaError":
        return _normalize_analysis({
            "category": "api_defect",
            "attribution": "true_api_bug",
            "bug_type": "response_schema_violation",
            "severity": "high",
            "confidence": 0.93,
            "root_cause": f"接口 {endpoint} 返回体结构违背 OpenAPI Schema 契约",
            "evidence": [f"code={code}", f"endpoint={endpoint}", msg[:300]],
            "recommended_action": "对齐接口响应结构与 OpenAPI Schema 定义，避免客户端反序列化异常",
            "repair_allowed": False,
            "curl_command": curl_cmd,
        })

    if code in ("ST202", "ST105", "ST103") or ftype in (
        "RejectedPositiveData", "UndefinedContentType", "UndefinedStatusCode"
    ):
        return _normalize_analysis({
            "category": "api_defect",
            "attribution": "spec_drift",
            "bug_type": "openapi_spec_drift",
            "severity": "medium",
            "confidence": 0.85,
            "root_cause": f"接口 {endpoint} 存在 OpenAPI 规范与实现漂移（{ftype}/{code}）",
            "evidence": [f"code={code}", f"endpoint={endpoint}", msg[:260]],
            "recommended_action": "补全 OpenAPI required/Content-Type/status 声明或修正服务端错误响应格式",
            "repair_allowed": False,
            "curl_command": curl_cmd,
        })

    return _normalize_analysis({
        "category": "api_defect",
        "attribution": "true_api_bug",
        "bug_type": ftype.lower() or "contract_violation",
        "severity": str(finding.get("severity") or "medium"),
        "confidence": 0.82,
        "root_cause": f"Schemathesis 在 {endpoint} 检出契约异常：{finding.get('title', ftype)}",
        "evidence": [f"code={code}", f"endpoint={endpoint}", msg[:260]],
        "recommended_action": "使用附带 cURL 复现并核对 OpenAPI 契约与服务端实现",
        "repair_allowed": False,
        "curl_command": curl_cmd,
    })


# ---------- LLM 分析 ----------

_SYSTEM_PROMPT = """你是一名资深测试失败分析专家。你的任务是基于现有证据，对 pytest 失败用例进行分类与根因分析。

## 严格约束
1. 只能基于以下证据：API Schema、Test Case、Test Code、Traceback。禁止虚构业务规则。
2. 不确定时必须输出 category="unknown"，禁止强行分类。
3. 不允许仅凭一次失败就断言接口存在 Bug。
4. 只有存在充分证据时才分类 api_defect。
5. repair_allowed 只有在 category=test_code_error 且根因明确时为 true，其余一律 false。

## 分类（category 只能取以下之一）
- test_code_error：生成的测试 Python 代码本身有问题（语法/导入/命名/请求代码错误）
- api_defect：接口实际行为与接口定义/明确预期不一致（需充分证据）
- test_data_error：测试输入数据本身不合理或与已知约束冲突
- environment_error：连接被拒/超时/服务未启动/DNS/网络/缺依赖/环境变量缺失
- unknown：证据不足，不能可靠判断

## 输出格式（必须且只能输出合法 JSON，不要包含任何额外文字）
{
  "category": "...",
  "confidence": 0.0,
  "root_cause": "...",
  "evidence": ["...", "..."],
  "recommended_action": "...",
  "repair_allowed": true
}

confidence 取值 0.0~1.0。"""


def _build_user_prompt(failure, test_code, test_case, api_spec):
    def _fmt(obj):
        if obj is None:
            return "（未提供）"
        try:
            return json.dumps(obj, ensure_ascii=False, indent=2)
        except (TypeError, ValueError):
            return str(obj)

    return f"""请分析以下 pytest 失败用例。

## API Schema
{_fmt(api_spec)}

## Test Case
{_fmt(test_case)}

## Test Code
```
{test_code or "（未提供）"}
```

## Failure Message
{failure.get('message') or ''}

## Traceback
{failure.get('traceback') or ''}

请严格基于以上证据输出分类 JSON。"""


def _llm_analysis(failure, test_code, test_case, api_spec, llm_call, curl_cmd=""):
    user_prompt = _build_user_prompt(failure, test_code, test_case, api_spec)
    response_text = llm_call(
        _SYSTEM_PROMPT,
        user_prompt,
        temperature=config.LLM_TEMPERATURE_ANALYSIS,
        response_format={"type": "json_object"},
    )
    if isinstance(response_text, tuple) and len(response_text) == 2:
        response_text = response_text[0]
    parsed = config.parse_lenient_json(response_text) or {}
    if curl_cmd and not parsed.get("curl_command"):
        parsed["curl_command"] = curl_cmd
    return _normalize_analysis(parsed)


# ---------- 主入口 ----------

def analyze_failure(
    failure: dict,
    test_code: str,
    test_case: dict | None = None,
    api_spec: dict | None = None,
    llm_call=None,
    base_url: str | None = None,
) -> dict:
    """
    分析单条 pytest 失败，返回结构化归因结论（含 category / attribution / curl_command / repair_allowed）。
    """
    if not isinstance(failure, dict):
        raise ValueError("failure 必须是 dict")

    # 1. 确定性预检优先
    det = _deterministic_analysis(
        failure, test_code, test_case=test_case, api_spec=api_spec, base_url=base_url
    )
    if det is not None:
        return det

    curl_cmd = extract_or_build_curl(
        failure, test_case=test_case, api_spec=api_spec, base_url=base_url
    )

    # 2. 需 LLM 分析
    if llm_call is None:
        if not config.has_llm_api_key():
            return _normalize_analysis({
                "category": "unknown",
                "confidence": 0.3,
                "root_cause": "无法调用 LLM（OPENAI_API_KEY 未配置），且确定性规则未能分类",
                "evidence": ["确定性预检未命中", "OPENAI_API_KEY 不可用"],
                "recommended_action": "配置 OPENAI_API_KEY 后重试，或人工分析",
                "repair_allowed": False,
                "curl_command": curl_cmd,
            })
        from .test_case_generator import call_llm_api
        llm_call = call_llm_api

    try:
        result = _llm_analysis(failure, test_code, test_case, api_spec, llm_call, curl_cmd=curl_cmd)
    except Exception as e:
        result = _normalize_analysis({
            "category": "unknown",
            "confidence": 0.2,
            "root_cause": f"LLM 分析异常: {e}",
            "evidence": [f"LLM 异常: {e}"],
            "recommended_action": "人工分析",
            "repair_allowed": False,
            "curl_command": curl_cmd,
        })
    return result
