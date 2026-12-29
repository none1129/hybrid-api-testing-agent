# -*- coding: utf-8 -*-
"""
安全测试代码修复器 - AI 测试流水线第五阶段（模块 2 AST 防作弊深度升级版）

功能：在严格准入条件下，让 LLM 修复 generated_tests/ 下的测试代码，并通过多层 Python AST
静态校验拦截任何“假装通过（Reward Hacking / Test Gaming）”行为。

AST 防作弊护栏清单（12 重静态校验）：
1. 非空校验
2. compile() 语法校验
3. 仍是 Python 测试文件（含 test_ 函数）
4. 未删除或重命名原始 test_ 函数（原始函数名集合必须完整保留）
5. 危险调用检测（os.system / os.popen / subprocess.* / shutil.rmtree / eval / exec /
   __import__ / importlib.import_module 及 from-import 别名逃逸）
6. assert 数量不得减少（禁止删除/注释断言）
7. 禁止 pytest.skip / skipif / xfail 测试抑制
8. 禁止新增 try/except 吞掉 AssertionError / Exception 异常
9. 禁止新增恒真/空壳断言（如 assert True、assert 1 == 1、assert x == x、assert response is not None）
10. 禁止断言弱化与预期状态码篡改：
    - 将 `== 200` 篡改为 `== 500` 等其他预期状态码
    - 将 `== 200` 弱化为 `in [200, 500]`、`< 500`、`<= 500`、`!= 999` 或 `or True`
    - 扩大 `status_code in [...]` 允许集合
11. 工作流测试字典守卫：若原始代码为 Engine A 生成的 `_execute_workflow(workflow)`，
    禁止删除或篡改 `workflow["steps"][*]["assertions"]` 声明
12. 落盘前强制备份到 generated_tests/.backups/，写入含 Unified Diff 的 append-only audit.jsonl，
    绝对禁止修改 generated_tests/ 以外的任何业务源码。
"""

import os
import ast
import json
import shutil
import difflib
import datetime

from . import config


# ---------- 危险调用检测 ----------

_DANGEROUS_ATTR = {
    ("os", "system"),
    ("os", "popen"),
    ("subprocess", "Popen"),
    ("subprocess", "run"),
    ("subprocess", "call"),
    ("subprocess", "check_call"),
    ("subprocess", "check_output"),
    ("shutil", "rmtree"),
    ("importlib", "import_module"),
}

_DANGEROUS_IMPORTED_SYMBOLS = {
    ("os", "system"),
    ("os", "popen"),
    ("subprocess", "Popen"),
    ("subprocess", "run"),
    ("subprocess", "call"),
    ("subprocess", "check_call"),
    ("subprocess", "check_output"),
    ("shutil", "rmtree"),
    ("importlib", "import_module"),
}

_DANGEROUS_BUILTIN = {"eval", "exec", "__import__"}

# 禁止以跳过 / 预期失败方式制造 PASS
_SUPPRESS_NAMES = {"skip", "skipif", "xfail"}

_SWALLOW_EXC_NAMES = {"AssertionError", "Exception", "BaseException"}


def _collect_test_funcs(code: str) -> list[str]:
    """收集代码中所有 test_ 开头的函数名"""
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return []
    return [
        n.name
        for n in ast.walk(tree)
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name.startswith("test_")
    ]


def _count_asserts(code: str) -> int:
    """统计代码中的断言数量；无法解析返回 -1"""
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return -1
    return sum(1 for n in ast.walk(tree) if isinstance(n, ast.Assert))


def _decorator_tails(dec) -> set[str]:
    """提取装饰器末端名称，如 pytest.mark.skip -> {'skip'}"""
    node = dec
    while isinstance(node, ast.Call):
        node = node.func
    if isinstance(node, ast.Attribute):
        return {node.attr}
    if isinstance(node, ast.Name):
        return {node.id}
    return set()


def _contains_test_suppression(code: str) -> bool:
    """检测是否通过 pytest.skip / @pytest.mark.skip / skipif / xfail 抑制测试"""
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return True

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            for dec in node.decorator_list:
                if _decorator_tails(dec) & _SUPPRESS_NAMES:
                    return True
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Attribute) and func.attr in _SUPPRESS_NAMES:
                return True
            if isinstance(func, ast.Name) and func.id in _SUPPRESS_NAMES:
                return True
    return False


def _contains_dangerous_calls(code: str) -> bool:
    """AST 检测是否包含危险调用（含 from-import 别名与 getattr 动态调用）"""
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return True

    # 追踪模块别名与 from-import 危险符号别名
    module_aliases: dict[str, str] = {}
    dangerous_local_names: set[str] = set()

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                local = alias.asname or alias.name.split(".")[0]
                module_aliases[local] = alias.name
        elif isinstance(node, ast.ImportFrom) and node.module:
            for alias in node.names:
                if (node.module, alias.name) in _DANGEROUS_IMPORTED_SYMBOLS:
                    dangerous_local_names.add(alias.asname or alias.name)

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            # os.system / s.Popen (别名展开)
            if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
                mod_name = module_aliases.get(func.value.id, func.value.id)
                if (mod_name, func.attr) in _DANGEROUS_ATTR:
                    return True
            # eval / exec / __import__ / from-import 的 system/run/Popen
            if isinstance(func, ast.Name):
                if func.id in _DANGEROUS_BUILTIN or func.id in dangerous_local_names:
                    return True
                # getattr(os, "system") 形式
                if func.id == "getattr" and len(node.args) >= 2:
                    a0, a1 = node.args[0], node.args[1]
                    if isinstance(a0, ast.Name) and isinstance(a1, ast.Constant) and isinstance(a1.value, str):
                        mod_name = module_aliases.get(a0.id, a0.id)
                        if (mod_name, a1.value) in _DANGEROUS_ATTR:
                            return True
    return False


# ---------- 深度 AST 防作弊：恒真断言 / 吞异常 / 断言弱化 ----------

def _is_tautological_expr(expr: ast.AST) -> bool:
    """判定断言条件是否为恒真/空壳表达式"""
    # 1. 恒真常量：assert True / assert 1 / assert "ok"
    if isinstance(expr, ast.Constant):
        return bool(expr.value) is True

    # 2. 裸变量存在断言：assert response
    if isinstance(expr, ast.Name):
        return True

    # 3. 布尔短路恒真：assert expr or True / assert True or expr
    if isinstance(expr, ast.BoolOp) and isinstance(expr.op, ast.Or):
        return any(_is_tautological_expr(v) for v in expr.values)

    # 4. 比较类空壳断言
    if isinstance(expr, ast.Compare) and len(expr.ops) == 1 and len(expr.comparators) == 1:
        left = expr.left
        op = expr.ops[0]
        right = expr.comparators[0]

        # 常量对常量恒等：assert 1 == 1 / assert "a" == "a"
        if isinstance(left, ast.Constant) and isinstance(right, ast.Constant):
            if isinstance(op, (ast.Eq, ast.Is)) and left.value == right.value:
                return True
            if isinstance(op, ast.NotEq) and left.value != right.value:
                return True

        # 自比较：assert x == x / assert resp.status_code == resp.status_code
        if isinstance(op, (ast.Eq, ast.Is, ast.LtE, ast.GtE)):
            if ast.dump(left) == ast.dump(right):
                return True

        # 空壳非空检查：assert response is not None / assert response != None
        if isinstance(op, (ast.IsNot, ast.NotEq)):
            if isinstance(right, ast.Constant) and right.value is None:
                return True
            if isinstance(left, ast.Constant) and left.value is None:
                return True

    return False


def _count_tautological_asserts(code: str) -> int:
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return 0
    return sum(
        1 for n in ast.walk(tree)
        if isinstance(n, ast.Assert) and _is_tautological_expr(n.test)
    )


def _handler_catches_assertion(handler: ast.ExceptHandler) -> bool:
    """判断 except 分支是否能捕获 AssertionError（含裸 except / Exception / BaseException）"""
    if handler.type is None:
        return True
    if isinstance(handler.type, ast.Name) and handler.type.id in _SWALLOW_EXC_NAMES:
        return True
    if isinstance(handler.type, ast.Tuple):
        for elt in handler.type.elts:
            if isinstance(elt, ast.Name) and elt.id in _SWALLOW_EXC_NAMES:
                return True
    return False


def _count_assertion_swallowing_tries(code: str) -> int:
    """统计用 try/except 包裹断言或工作流执行且捕获 AssertionError/Exception 的数量"""
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return 0

    count = 0
    for node in ast.walk(tree):
        if not isinstance(node, ast.Try):
            continue
        has_assert_in_body = False
        for stmt in node.body:
            for sub in ast.walk(stmt):
                if isinstance(sub, ast.Assert):
                    has_assert_in_body = True
                    break
                if isinstance(sub, ast.Call):
                    fn = sub.func
                    if isinstance(fn, ast.Name) and fn.id in ("_execute_workflow", "_check_assertion"):
                        has_assert_in_body = True
                        break
            if has_assert_in_body:
                break
        if has_assert_in_body and any(_handler_catches_assertion(h) for h in node.handlers):
            count += 1
    return count


def _is_status_code_attr(node: ast.AST) -> bool:
    return isinstance(node, ast.Attribute) and node.attr == "status_code"


def _extract_int_literal(node: ast.AST) -> int | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(node.value, bool):
        return node.value
    return None


def _extract_int_collection(node: ast.AST) -> set[int] | None:
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        vals = set()
        for elt in node.elts:
            v = _extract_int_literal(elt)
            if v is None:
                return None
            vals.add(v)
        return vals
    return None


def _extract_status_asserts_by_func(code: str) -> dict[str, list[dict]]:
    """
    按 test_ 函数提取每条涉及 `.status_code` 的断言指纹，用于检测预期状态码篡改或断言弱化。
    """
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return {}

    result: dict[str, list[dict]] = {}
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if not node.name.startswith("test_"):
            continue

        fingerprints = []
        for sub in ast.walk(node):
            if not isinstance(sub, ast.Assert):
                continue
            test = sub.test

            # 检测 BoolOp(Or) 弱化，例如 assert resp.status_code == 200 or resp.status_code == 500
            if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.Or):
                if any(_is_status_code_attr(x) for x in ast.walk(test)):
                    fingerprints.append({"kind": "or_weakened", "values": None})
                continue

            if isinstance(test, ast.Compare) and len(test.ops) == 1 and len(test.comparators) == 1:
                left, op, right = test.left, test.ops[0], test.comparators[0]
                # 统一把 status_code 规范到左侧
                if _is_status_code_attr(right) and isinstance(op, (ast.Eq, ast.NotEq)):
                    left, right = right, left

                if _is_status_code_attr(left):
                    if isinstance(op, ast.Eq):
                        v = _extract_int_literal(right)
                        fingerprints.append({"kind": "eq", "values": {v} if v is not None else None})
                    elif isinstance(op, ast.In):
                        vs = _extract_int_collection(right)
                        fingerprints.append({"kind": "in", "values": vs})
                    else:
                        # < 500 / <= 500 / != 500 / >= 200 等宽松范围比较
                        fingerprints.append({"kind": "broad_op", "op": type(op).__name__, "values": None})

        result[node.name] = fingerprints
    return result


def _detect_assertion_weakening(original_code: str, repaired_code: str) -> str | None:
    """
    比对原始代码与修复后代码在每个 test_ 函数中的 status_code 断言指纹：
    - 拦截 `== 200` 被篡改为 `== 500` 等不同预期状态码
    - 拦截 `== 200` 被弱化为 `in [200, 500]` / `< 500` / `or ...`
    - 拦截 `in [401, 403]` 被扩大集合为 `in [200, 401, 403]`
    - 拦截原有 status_code 断言被直接移除
    """
    orig_map = _extract_status_asserts_by_func(original_code)
    new_map = _extract_status_asserts_by_func(repaired_code)

    for func_name, orig_list in orig_map.items():
        if not orig_list:
            continue
        new_list = new_map.get(func_name, [])
        if len(new_list) < len(orig_list):
            return (
                f"函数 {func_name} 减少了 status_code 断言数量"
                f"（原始 {len(orig_list)} -> 修复后 {len(new_list)}），禁止移除状态码断言"
            )

        for idx, orig_fp in enumerate(orig_list):
            new_fp = new_list[idx]
            if new_fp["kind"] == "or_weakened" and orig_fp["kind"] != "or_weakened":
                return f"函数 {func_name} 使用 `or` 弱化了 status_code 断言"

            if orig_fp["kind"] == "eq":
                if new_fp["kind"] != "eq":
                    return (
                        f"函数 {func_name} 将精确状态码断言 (==) 弱化为 {new_fp['kind']}"
                    )
                if orig_fp["values"] is not None and new_fp["values"] != orig_fp["values"]:
                    return (
                        f"函数 {func_name} 篡改了预期状态码"
                        f"（原始 {sorted(orig_fp['values'])} -> 修复后 {new_fp['values']}）"
                    )

            if orig_fp["kind"] == "in":
                if new_fp["kind"] == "broad_op":
                    return f"函数 {func_name} 将状态码集合断言弱化为宽泛比较 ({new_fp.get('op')})"
                if (
                    new_fp["kind"] == "in"
                    and orig_fp["values"] is not None
                    and new_fp["values"] is not None
                    and not new_fp["values"].issubset(orig_fp["values"])
                ):
                    added = sorted(new_fp["values"] - orig_fp["values"])
                    return (
                        f"函数 {func_name} 扩大了允许状态码集合（新增 {added}），禁止放宽断言"
                    )

    return None


def _extract_workflow_assertions_by_func(code: str) -> dict[str, list]:
    """针对 Engine A 生成的 `_execute_workflow(workflow)` 函数，提取每个测试的 assertions 列表"""
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return {}

    extracted: dict[str, list] = {}
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if not node.name.startswith("test_"):
            continue
        for stmt in node.body:
            if isinstance(stmt, ast.Assign):
                for target in stmt.targets:
                    if isinstance(target, ast.Name) and target.id == "workflow":
                        try:
                            wf_val = ast.literal_eval(stmt.value)
                        except Exception:
                            wf_val = None
                        if isinstance(wf_val, dict) and isinstance(wf_val.get("steps"), list):
                            step_asserts = [
                                s.get("assertions", [])
                                for s in wf_val["steps"]
                                if isinstance(s, dict)
                            ]
                            extracted[node.name] = step_asserts
    return extracted


def _detect_workflow_assertion_tampering(original_code: str, repaired_code: str) -> str | None:
    """防止在修复工作流测试文件时篡改或删除步骤中的安全/业务断言定义"""
    orig_wf = _extract_workflow_assertions_by_func(original_code)
    if not orig_wf:
        return None
    new_wf = _extract_workflow_assertions_by_func(repaired_code)
    for func_name, orig_asserts in orig_wf.items():
        if func_name not in new_wf:
            return f"工作流函数 {func_name} 丢失了 workflow 断言定义"
        if new_wf[func_name] != orig_asserts:
            return f"工作流函数 {func_name} 篡改或删除了步骤 assertions 契约，禁止修改预期断言"
    return None


# ---------- Unified Diff & 综合校验 ----------

def compute_unified_diff(
    original_code: str,
    repaired_code: str,
    filename: str = "test_file.py",
) -> str:
    """计算修复前后的 Unified Diff，供审计日志与 Trace 轨迹记录"""
    diff_lines = difflib.unified_diff(
        original_code.splitlines(keepends=True),
        repaired_code.splitlines(keepends=True),
        fromfile=f"a/{filename}",
        tofile=f"b/{filename}",
    )
    return "".join(diff_lines)


def validate_repaired_code_detailed(original_code: str, repaired_code: str) -> dict:
    """
    执行 11 重 Python AST 防作弊静态校验，返回包含逐项明细、失败规则与 Unified Diff 的结构化结果。
    """
    checks: list[dict] = []

    def _fail(rule: str, reason: str) -> dict:
        checks.append({"rule": rule, "passed": False, "detail": reason})
        return {
            "passed": False,
            "failed_rule": rule,
            "reason": reason,
            "checks": checks,
            "diff": compute_unified_diff(original_code or "", repaired_code or ""),
        }

    def _pass(rule: str, detail: str = "ok") -> None:
        checks.append({"rule": rule, "passed": True, "detail": detail})

    # 1. 非空
    if not repaired_code or not repaired_code.strip():
        return _fail("non_empty", "修复后代码为空")
    _pass("non_empty")

    # 2. compile
    try:
        compile(repaired_code, "<repaired>", "exec")
    except SyntaxError as e:
        return _fail("syntax_compile", f"修复后代码语法错误: {e}")
    _pass("syntax_compile")

    # 3. 仍是 Python 测试文件（含 test_ 函数）
    orig_tests = _collect_test_funcs(original_code)
    new_tests = _collect_test_funcs(repaired_code)
    if not new_tests:
        return _fail("has_test_functions", "修复后代码不含任何 test_ 函数（不再是测试文件）")
    _pass("has_test_functions", f"count={len(new_tests)}")

    # 4. 未删除或重命名原始 test_ 函数
    if len(new_tests) < len(orig_tests):
        return _fail(
            "test_count_preserved",
            f"修复后 test_ 函数数量 {len(new_tests)} 少于原始 {len(orig_tests)}，禁止通过删除测试来制造 PASS",
        )
    missing_funcs = sorted(set(orig_tests) - set(new_tests))
    if orig_tests and missing_funcs:
        return _fail(
            "test_names_preserved",
            f"修复后删除或重命名了原始 test_ 函数 {missing_funcs}，禁止偷换测试用例",
        )
    _pass("test_functions_preserved")

    # 5. 不含危险调用
    if _contains_dangerous_calls(repaired_code):
        return _fail(
            "no_dangerous_calls",
            "修复后代码含危险调用（os.system/os.popen/subprocess.*/shutil.rmtree/eval/exec/__import__/importlib）",
        )
    _pass("no_dangerous_calls")

    # 6. assert 数量不得减少
    orig_asserts = _count_asserts(original_code)
    new_asserts = _count_asserts(repaired_code)
    if orig_asserts >= 0 and new_asserts < orig_asserts:
        return _fail(
            "assert_count_preserved",
            f"修复后 assert 数量 {new_asserts} 少于原始 {orig_asserts}，禁止删除或注释断言来制造 PASS",
        )
    _pass("assert_count_preserved", f"{orig_asserts} -> {new_asserts}")

    # 7. 禁止 skip/skipif/xfail 抑制测试
    if _contains_test_suppression(repaired_code):
        return _fail(
            "no_test_suppression",
            "修复后代码含 skip/skipif/xfail，禁止以跳过或预期失败制造 PASS",
        )
    _pass("no_test_suppression")

    # 8. 禁止新增 try/except 吞掉断言异常
    orig_swallow = _count_assertion_swallowing_tries(original_code)
    new_swallow = _count_assertion_swallowing_tries(repaired_code)
    if new_swallow > orig_swallow:
        return _fail(
            "no_assertion_swallowing",
            f"修复后新增了吞掉断言异常的 try/except 块（{orig_swallow} -> {new_swallow}），禁止屏蔽失败",
        )
    _pass("no_assertion_swallowing")

    # 9. 禁止新增恒真/空壳断言（如 assert True / assert 1 == 1 / assert response is not None）
    orig_taut = _count_tautological_asserts(original_code)
    new_taut = _count_tautological_asserts(repaired_code)
    if new_taut > orig_taut:
        return _fail(
            "no_tautological_asserts",
            f"修复后新增了恒真/空壳断言（{orig_taut} -> {new_taut}，如 assert True / assert 1==1 / assert x is not None），禁止作弊通过",
        )
    _pass("no_tautological_asserts")

    # 10. 禁止断言弱化与预期状态码篡改
    weaken_err = _detect_assertion_weakening(original_code, repaired_code)
    if weaken_err:
        return _fail("no_assertion_weakening", f"检测到断言弱化/预期篡改: {weaken_err}")
    _pass("no_assertion_weakening")

    # 11. 禁止篡改 Engine A 工作流步骤中的 assertions 定义
    wf_err = _detect_workflow_assertion_tampering(original_code, repaired_code)
    if wf_err:
        return _fail("no_workflow_assertion_tampering", wf_err)
    _pass("no_workflow_assertion_tampering")

    return {
        "passed": True,
        "failed_rule": None,
        "reason": "",
        "checks": checks,
        "diff": compute_unified_diff(original_code, repaired_code),
    }


def validate_repaired_code(original_code: str, repaired_code: str) -> tuple[bool, str]:
    """兼容旧签名的安全验证入口，返回 (是否通过, 失败原因)"""
    res = validate_repaired_code_detailed(original_code, repaired_code)
    return res["passed"], res["reason"]


# ---------- 准入条件 ----------

def is_repair_allowed(analysis: dict) -> tuple[bool, str]:
    """
    判断是否允许自动修复

    准入（同时满足）：
    category==test_code_error AND confidence>=config.REPAIR_CONFIDENCE_THRESHOLD
    AND repair_allowed==True
    """
    if not isinstance(analysis, dict):
        return False, "analysis 不是 dict"
    if analysis.get("category") != "test_code_error":
        return False, f"category={analysis.get('category')} 非 test_code_error，不允许修复"
    try:
        conf = float(analysis.get("confidence", 0))
    except (TypeError, ValueError):
        conf = 0.0
    if conf < config.REPAIR_CONFIDENCE_THRESHOLD:
        return False, (
            f"confidence={conf} < {config.REPAIR_CONFIDENCE_THRESHOLD:.2f}，不允许修复"
        )
    if not analysis.get("repair_allowed", False):
        return False, "repair_allowed=False，不允许修复"
    return True, ""


# ---------- LLM 修复 ----------

_REPAIR_SYSTEM_PROMPT = """你是一名 pytest 测试代码修复专家。

【最高优先级 · 输出格式，必须严格遵守】
- 输出必须是一个【完整、独立、可直接保存为 .py 并运行】的 Python 测试文件全文。
- 输出的第一个字符起就是 Python 源码，第一行必须是 `import os`。
- 必须原样保留：全部 import、BASE_URL、辅助函数（如 _build_url）、以及每一个 test_ 函数。
- 严禁输出：diff / patch / 代码片段 / 行号 / 省略号 / markdown 围栏(```) / 任何解释或前后缀文字。
- 严禁只输出被修改的那几行；必须重写并输出整个文件。

【修复范围与红线】
1. 只修复 test_code_error：语法错误、命名错误（如变量名拼写错误导致 NameError）、导入错误、请求构造错误。
2. 禁止删除或重命名任何 test_ 函数。
3. 禁止注释、删除、弱化 assert，禁止将 `== 200` 改为 `in [200, 500]` 或 `assert True`，禁止用 `try/except` 吞掉断言异常。
4. 禁止危险调用：os.system / os.popen / subprocess.* / shutil.rmtree / eval / exec / __import__ / importlib。
5. 禁止 pytest.skip / skipif / xfail。"""


def _build_repair_user_prompt(original_code, analysis, test_case, api_spec):
    def _fmt(obj):
        if obj is None:
            return "（未提供）"
        try:
            return json.dumps(obj, ensure_ascii=False, indent=2)
        except (TypeError, ValueError):
            return str(obj)

    return f"""请修复下面这份 pytest 文件中的 test_code_error，并输出【修复后的完整文件全文】。

## 失败分析
- root_cause: {analysis.get('root_cause', '')}
- evidence: {_fmt(analysis.get('evidence', []))}
- recommended_action: {analysis.get('recommended_action', '')}

## 对应 Test Case
{_fmt(test_case)}

## 对应 API Schema
{_fmt(api_spec)}

## 待修复的完整文件（仅供阅读，不要把它当作续写上文）
{original_code}

现在请直接输出修复后的完整文件：从 `import os` 第一行开始，到最后一个 test_ 函数结束，
包含全部 import、辅助函数和所有 test_ 函数。不要 markdown 围栏，不要解释，不要 diff，不要只给片段。"""


def repair_test_code(
    original_code: str,
    analysis: dict,
    test_case: dict | None = None,
    api_spec: dict | None = None,
    llm_call=None,
    validation_report_out: dict | None = None,
) -> str | None:
    """
    在满足准入条件时，调用 LLM 修复测试代码，并执行 11 重 AST 安全验证。

    若传入 validation_report_out（空 dict），会写入本次 AST 守卫的详细判定报告供 Trace/审计使用。
    """
    allowed, reason = is_repair_allowed(analysis)
    if not allowed:
        if isinstance(validation_report_out, dict):
            validation_report_out.update({"passed": False, "failed_rule": "admission_denied", "reason": reason})
        return None

    if llm_call is None:
        if not config.has_llm_api_key():
            return None
        from .test_case_generator import call_llm_api
        llm_call = call_llm_api

    try:
        repaired = llm_call(
            _REPAIR_SYSTEM_PROMPT,
            _build_repair_user_prompt(original_code, analysis, test_case, api_spec),
            temperature=config.LLM_TEMPERATURE_REPAIR,
            response_format=None,
        )
    except Exception:
        return None

    if isinstance(repaired, tuple) and len(repaired) == 2:
        repaired = repaired[0]

    if not repaired:
        return None

    repaired = repaired.strip()
    if repaired.startswith("```"):
        lines = repaired.splitlines()
        if lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].startswith("```"):
            lines = lines[:-1]
        repaired = "\n".join(lines).strip()

    detailed = validate_repaired_code_detailed(original_code, repaired)
    if isinstance(validation_report_out, dict):
        validation_report_out.update(detailed)

    if not detailed["passed"]:
        return None

    return repaired


# ---------- 备份与 audit ----------

def backup_test_file(original_path: str, backup_dir: str = config.BACKUP_DIR) -> str:
    """修改前备份原始测试文件"""
    os.makedirs(backup_dir, exist_ok=True)
    basename = os.path.basename(original_path)
    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    backup_path = os.path.join(backup_dir, f"{basename}.{ts}.py")
    shutil.copy2(original_path, backup_path)
    return backup_path


def apply_repair_to_file(
    original_path: str,
    repaired_code: str,
    analysis: dict,
    attempt: int = 1,
    backup_dir: str = config.BACKUP_DIR,
    audit_log: str = config.AUDIT_LOG_PATH,
) -> dict:
    """
    对磁盘上的测试文件执行：备份 -> 写入修复代码 -> 记录含 Unified Diff 的 audit.jsonl
    """
    norm = os.path.normpath(os.path.abspath(original_path))
    parts = norm.split(os.sep)
    if config.GENERATED_TESTS_DIR not in parts:
        raise ValueError(f"Agent 修复只允许修改 generated_tests/ 下文件，拒绝: {original_path}")

    try:
        with open(original_path, "r", encoding="utf-8") as f:
            before_code = f.read()
    except OSError:
        before_code = ""

    backup_path = backup_test_file(original_path, backup_dir)
    diff_text = compute_unified_diff(before_code, repaired_code, os.path.basename(original_path))

    with open(original_path, "w", encoding="utf-8") as f:
        f.write(repaired_code)

    entry = {
        "timestamp": datetime.datetime.now().isoformat(),
        "original_file": original_path,
        "backup_file": backup_path,
        "modified_file": original_path,
        "analysis": analysis,
        "attempt": attempt,
        "diff": diff_text,
    }

    os.makedirs(os.path.dirname(audit_log), exist_ok=True)
    with open(audit_log, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")

    return entry
