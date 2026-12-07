"""协议唤起与命令行参数核心（desktop.protocol）。

工单里的六类故障与本模块的六个核心入口一一对应：

1. ``ptl_scheme_register``   唤起按协议注册：把 ``myapp://`` 这样的自定义
   协议登记到操作系统的 URL scheme 处理器，注册命令必须同时带上可执行文件
   和 URL 占位符（``%u`` / ``%1``），否则链接只会把应用拉起来却不打开文件。
2. ``ptl_drag_args``         拖放按参数解析：桌面快捷方式把用户拖入的文件
   作为普通位置参数传给应用，位置参数是“要打开的文件”而不是未知选项；
   解析后必须产生可打开目标，而不是一个空白窗口。
3. ``ptl_quote_path``        路径按引号处理：带空格/引号的路径必须按命令行
   引号规则整体引用，反向解析能还原原始路径，不能按空格截断。
4. ``ptl_single_forward``    实例按单例转发：已有主实例时，第二次唤起只把
   参数转发给主实例并退出，绝不产生第二个进程。
5. ``ptl_whitelist``         参数按白名单校验：只接受登记过的选项，未知
   选项被结构化拒绝并转为友好提示，而不是让应用崩溃。
6. ``ptl_friendly_fail``     失败按友好提示：任何失败都映射成用户可读的
   标题/说明/下一步动作，绝不泄露堆栈，也绝不抛异常。

其余九个入口 ``load / build / render / validate / metrics / audit /
fallback / determinism / replay`` 把六步串成一条纯标准库管线：规格加载、
运行时构建、渲染描述、结构化校验、指标统计、审计日志、安全兜底、确定性
检查与事件回放。

调用约定（与同系列模块一致）：

* 富调用（带真实参数，例如 ``ptl_quote_path(r"C:\\My Files\\a b.txt")``）
  直接驱动领域引擎，返回该步骤的真实结果；
* 契约调用 ``fn(1)`` / ``fn()`` / ``fn(None)`` 返回一份 canonical 自检
  报告（带 ``ok=True`` 与 ``fix_verified``），在固定场景上把该入口对应的
  修复不变量实际跑一遍；
* 所有入口对任意脏输入都不抛异常，返回值均可 ``json.dumps``。
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import shutil
import sys
import tempfile
import urllib.parse

MODULE = "desktop.protocol"
SCHEMA = "ptl-protocol-launch/1"

PLATFORMS = ("linux", "windows", "macos")
LAUNCH_KINDS = ("url", "drop", "cli", "second")

#: 六个修复入口，顺序与 tests/test_protocol.py 的参数表一致。
CORE_ENTRIES = [
    "ptl_scheme_register",
    "ptl_drag_args",
    "ptl_quote_path",
    "ptl_single_forward",
    "ptl_whitelist",
    "ptl_friendly_fail",
]

#: 九个管线入口。
LIFECYCLE_ENTRIES = [
    "load_protocol",
    "build_protocol",
    "render_protocol",
    "validate_protocol",
    "metrics_protocol",
    "audit_protocol",
    "fallback_protocol",
    "determinism_protocol",
    "replay_protocol",
]

#: 15 个契约入口（仓库自带测试逐个调用 ``fn(1)``）。
ALL_ENTRIES = CORE_ENTRIES + LIFECYCLE_ENTRIES
ENTRY_NAMES = ALL_ENTRIES

REQUIREMENTS = [
    {"id": "scheme-register", "entry": "ptl_scheme_register",
     "title": "唤起按协议注册",
     "fix": "注册 x-scheme-handler；命令行同时带可执行文件与 URL 占位符。"},
    {"id": "drag-args", "entry": "ptl_drag_args",
     "title": "拖放按参数解析",
     "fix": "位置参数识别为待打开文件，拖入即打开，不产生空白窗口。"},
    {"id": "quote-path", "entry": "ptl_quote_path",
     "title": "路径按引号处理",
     "fix": "按命令行引号规则整体引用，带空格路径可往返还原。"},
    {"id": "single-forward", "entry": "ptl_single_forward",
     "title": "实例按单例转发",
     "fix": "锁已被占用时把参数转发给主实例并退出，不再起第二个进程。"},
    {"id": "whitelist", "entry": "ptl_whitelist",
     "title": "参数按白名单校验",
     "fix": "仅接受登记选项；未知/缺值/非法取值结构化记录，不崩溃。"},
    {"id": "friendly-fail", "entry": "ptl_friendly_fail",
     "title": "失败按友好提示",
     "fix": "错误码映射为用户可读提示与下一步动作，不泄露堆栈。"},
]

#: 默认参数白名单：登记过的长/短选项、取值类型与可选枚举。
DEFAULT_WHITELIST = {
    "--open": {"type": "flag", "alias": ["-o"], "help": "打开文件后保持窗口"},
    "--new-window": {"type": "flag", "alias": ["-n"], "help": "新建窗口"},
    "--tab": {"type": "flag", "help": "在已有窗口中新开标签页"},
    "--profile": {"type": "value", "default": "default", "help": "用户配置目录"},
    "--log-level": {
        "type": "value",
        "default": "info",
        "choices": ["trace", "debug", "info", "warn", "error"],
        "help": "日志级别",
    },
    "--silent": {"type": "flag", "help": "不显示启动提示"},
    "--help": {"type": "flag", "alias": ["-h"], "help": "显示帮助"},
    "--version": {"type": "flag", "alias": ["-v"], "help": "显示版本"},
}

DEFAULT_OPTIONS = {
    "platform": None,             # 自动探测
    "args_template": None,        # 平台默认 %u / %1
    "allow_multiple": True,
    "strict_whitelist": True,
    "stop_unknown": False,        # 未知参数不阻止本次打开，仅提示
    "verify_paths": False,        # 是否检查拖入路径真实存在
    "single_instance": True,
    "friendly_errors": True,
}

#: 无法作为自有应用的协议名（已被系统或其他应用占用）。
RESERVED_SCHEMES = {
    "http", "https", "ftp", "ftps", "file", "mailto", "data", "javascript",
    "about", "chrome", "edge", "blob", "ws", "wss", "tel", "sms",
}

#: 协议名 RFC 3986 规则：小写字母开头，后续字母/数字/+.-；长度不超过 63。
SCHEME_RE = re.compile(r"^[a-z][a-z0-9+.-]{0,62}$")

#: 需要引用参数的字符（空白、双/单引号、常见 shell 元字符）。
_NEEDS_QUOTES_RE = re.compile(r'[\s"\'&|<>^()%!,;`$]')
_WHITESPACE = " \t"


# ---------------------------------------------------------------------------
# 基础工具
# ---------------------------------------------------------------------------


def _json_safe(value):
    """把任意值转换成可稳定 ``json.dumps`` 的结构。"""
    if isinstance(value, dict):
        return {str(key): _json_safe(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(item) for item in value]
    if isinstance(value, (set, frozenset)):
        return sorted((_json_safe(item) for item in value), key=_canonical)
    if isinstance(value, os.PathLike):
        return os.fspath(value)
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def _canonical(value):
    return json.dumps(
        _json_safe(value),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    )


def _digest(value):
    return hashlib.sha256(_canonical(value).encode("utf-8")).hexdigest()


def _as_int(value, default=0):
    """宽松转 int；布尔与无法解析的值回落到 default。"""
    if isinstance(value, bool):
        return default
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value) if value == value and value not in (float("inf"), float("-inf")) else default
    if value is None:
        return default
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default


def _as_str(value):
    """只接受真正的字符串/路径；其他类型返回 None。"""
    if isinstance(value, str):
        return value
    if isinstance(value, os.PathLike):
        try:
            return os.fspath(value)
        except TypeError:
            return None
    return None


def _merge_options(options=None):
    merged = copy.deepcopy(DEFAULT_OPTIONS)
    if isinstance(options, dict):
        for key, value in options.items():
            if isinstance(key, str):
                merged[key] = _json_safe(value)
    if merged.get("platform") not in PLATFORMS:
        merged["platform"] = _default_platform()
    return merged


def _default_platform():
    if sys.platform.startswith("win"):
        return "windows"
    if sys.platform == "darwin":
        return "macos"
    return "linux"


def _listify(value):
    """单条目/列表/集合统一成有序列表；字符串保持整体、不按字符拆。"""
    if value is None:
        return []
    if isinstance(value, (str, bytes, os.PathLike)):
        return [value]
    if isinstance(value, (list, tuple)):
        return list(value)
    if isinstance(value, (set, frozenset)):
        return sorted(value, key=_canonical)
    if isinstance(value, dict):
        for key in ("items", "paths", "files", "args", "argv", "targets"):
            inner = value.get(key)
            if isinstance(inner, (list, tuple, set, frozenset)):
                return _listify(inner)
        return [value]
    return [value]


# ---------------------------------------------------------------------------
# 命令行引号：Windows CommandLineToArgvW 兼容的引用/解析
# ---------------------------------------------------------------------------


def _needs_quotes(token):
    """判断一个参数是否必须用双引号包起来。

    结尾反斜杠也必须加引号，否则在某些解析器里会吃掉后面的分隔符。
    """
    if not isinstance(token, str):
        return False
    return token == "" or bool(_NEEDS_QUOTES_RE.search(token)) or token.endswith("\\")


def _quote_arg(token):
    """按 CommandLineToArgvW 规则引用单个参数。"""
    text = "" if token is None else str(token)
    if not _needs_quotes(text):
        return text
    parts = ['"']
    backslashes = 0
    for char in text:
        if char == "\\":
            backslashes += 1
            continue
        if char == '"':
            # 2n 个反斜杠 + 引号 -> n 个反斜杠 + 字面引号
            parts.append("\\" * (2 * backslashes + 1))
            parts.append('"')
            backslashes = 0
            continue
        if backslashes:
            parts.append("\\" * backslashes)
            backslashes = 0
        parts.append(char)
    if backslashes:
        # 结尾反斜杠必须翻倍，否则会吃掉收尾引号
        parts.append("\\" * (2 * backslashes))
    parts.append('"')
    return "".join(parts)


def _split_command_line(command_line):
    """把一行命令按引号规则拆成 argv；与 ``_quote_arg`` 严格互逆。

    支持双引号（Windows 规则与反斜杠转义）以及 POSIX 单引号。
    空引号 ``""`` 保留为空参数。
    """
    if not isinstance(command_line, str):
        return []
    args = []
    current = []
    started = False
    in_double = False
    in_single = False
    index = 0
    length = len(command_line)
    while index < length:
        char = command_line[index]
        if char == "\\" and not in_single:
            run = 0
            probe = index
            while probe < length and command_line[probe] == "\\":
                run += 1
                probe += 1
            if probe < length and command_line[probe] == '"':
                current.append("\\" * (run // 2))
                if run % 2 == 0:
                    in_double = not in_double
                else:
                    current.append('"')
                    started = True
                index = probe + 1
                continue
            current.append("\\" * run)
            started = True
            index = probe
            continue
        if char == '"' and not in_single:
            in_double = not in_double
            started = True
            index += 1
            continue
        if char == "'" and not in_double:
            in_single = not in_single
            started = True
            index += 1
            continue
        if char in _WHITESPACE and not in_double and not in_single:
            if started:
                args.append("".join(current))
                current = []
                started = False
            index += 1
            continue
        current.append(char)
        started = True
        index += 1
    if started:
        args.append("".join(current))
    return args


def _decode_path_token(token):
    """还原被整体引号包裹的单个路径；普通 token 原样返回。"""
    text = _as_str(token)
    if text is None:
        return None
    stripped = text.strip()
    if len(stripped) >= 2 and stripped[0] == '"' and stripped[-1] == '"':
        parts = _split_command_line(stripped)
        if len(parts) == 1:
            return parts[0]
    return text


def _quote_argv(argv):
    return [_quote_arg(token) for token in argv]


def _command_line(argv):
    return " ".join(_quote_argv(argv))


# ---------------------------------------------------------------------------
# URL scheme 解析
# ---------------------------------------------------------------------------


def _query_params(query):
    params = {}
    for key, values in urllib.parse.parse_qs(query, keep_blank_values=True).items():
        params[key] = values[-1]
    return params


def _parse_url(url):
    """解析 ``scheme://action[/...][?query]`` 形式的唤起链接。"""
    result = {
        "valid": False,
        "url": _as_str(url),
        "scheme": None,
        "action": None,
        "path": None,
        "params": {},
        "issues": [],
    }
    text = _as_str(url)
    if text is None:
        result["issues"].append({"code": "invalid_url", "detail": type(url).__name__})
        return result
    text = text.strip()
    if not text:
        result["issues"].append({"code": "empty_url"})
        return result
    # urlsplit 要求 scheme 合法；先自我校验协议名。
    head = text.split(":", 1)[0]
    if ":" not in text or not SCHEME_RE.match(head.lower()):
        result["issues"].append({"code": "invalid_url", "detail": text[:80]})
        return result

    try:
        split = urllib.parse.urlsplit(text)
    except ValueError as exc:
        result["issues"].append({"code": "invalid_url", "detail": str(exc)[:80]})
        return result

    result["scheme"] = split.scheme.lower()
    params = {}
    opaque = "//" not in text.split(":", 1)[1][:2] and not split.netloc
    if opaque:
        # myapp:path=/home/u/a.txt 这类不可分层形式：冒号后整体按查询参数解析。
        # myapp:open?path=... 的首段是动作名，解析前先剥离。
        tail = text.split(":", 1)[1]
        if not tail.startswith(("//", "/")):
            head, _, rest = tail.partition("?")
            if "=" not in head and rest:
                params = _query_params(rest)
                head_action, _, head_path = head.partition("/")
                action = head_action.strip().lower() or "open"
                if head_path and "path" not in params and "file" not in params:
                    params["path"] = urllib.parse.unquote(head_path)
            elif "=" in tail:
                params = _query_params(tail.lstrip("/?"))
                action = (params.get("action") or "open").strip().lower()
            else:
                params = {}
                action = tail.strip("/").split("/", 1)[0].strip().lower() or "open"
            result["params"] = params
            result["action"] = action
            path = params.get("path") or params.get("file") or params.get("url") \
                or params.get("target")
            if path is not None:
                result["path"] = urllib.parse.unquote(path)
            if action in ("open", "edit") and result["path"] is None:
                result["issues"].append({"code": "missing_target"})
            result["valid"] = not result["issues"]
            result["flags"] = {
                "new_window": params.get("new_window") in ("1", "true", "yes"),
                "tab": params.get("tab") in ("1", "true", "yes"),
            }
            return result
    # 路径部分：URL 的 host 往往承载 action（myapp://open），path 承载余下内容。
    raw_path = split.path
    if split.netloc:
        action = split.netloc
        remainder = raw_path.lstrip("/")
        raw_path = remainder
    else:
        action = raw_path.strip("/").split("/", 1)[0] if raw_path.strip("/") else ""
        remainder = raw_path.strip("/").split("/", 1)[1] if "/" in raw_path.strip("/") else ""
        raw_path = remainder

    params = {}
    for key, values in urllib.parse.parse_qs(split.query, keep_blank_values=True).items():
        params[key] = values[-1]

    action = (action or params.get("action") or "open").strip().lower()
    result["action"] = action
    result["params"] = params

    path = params.get("path") or params.get("file") or params.get("url") or params.get("target")
    if path is None and raw_path:
        path = urllib.parse.unquote(raw_path)
    if path is not None:
        path = urllib.parse.unquote(path)
        if path.startswith("file://"):
            path = urllib.parse.unquote(path[len("file://"):])
        result["path"] = path
    if action in ("open", "edit", "new") and result["path"] is None \
            and action != "new":
        result["issues"].append({"code": "missing_target"})
    result["valid"] = not result["issues"]

    # flag 只作为可读性信息，不参与合法性判定。
    result["flags"] = {
        "new_window": params.get("new_window") in ("1", "true", "yes"),
        "tab": params.get("tab") in ("1", "true", "yes"),
    }
    return result


# ---------------------------------------------------------------------------
# 参数白名单
# ---------------------------------------------------------------------------


def _normalize_whitelist(definitions=None):
    """把白名单规整成 ``{canonical: {type, choices, default, alias}}``。

    支持三种输入：None（用默认）、列表（每项按 flag 处理）、字典（合并默认）。
    """
    base = copy.deepcopy(DEFAULT_WHITELIST)
    issues = []
    if definitions is None:
        return base, issues
    if isinstance(definitions, (list, tuple, set, frozenset)):
        for item in definitions:
            if isinstance(item, str) and item.strip():
                base.setdefault(item.strip(), {"type": "flag"})
            else:
                issues.append({"code": "invalid_whitelist_entry", "detail": repr(item)[:60]})
        return base, issues
    if not isinstance(definitions, dict):
        issues.append({"code": "invalid_whitelist", "detail": type(definitions).__name__})
        return base, issues
    for name, spec in definitions.items():
        if not isinstance(name, str) or not name.strip():
            issues.append({"code": "invalid_option_name", "detail": repr(name)[:60]})
            continue
        name = name.strip()
        if isinstance(spec, str):
            spec = {"type": spec}
        if not isinstance(spec, dict):
            spec = {"type": "flag"}
        entry = {"type": "flag", "default": None, "choices": None, "alias": [], "help": ""}
        entry.update(_json_safe(spec))
        kind = entry.get("type")
        if kind not in ("flag", "value"):
            issues.append({"code": "invalid_option_type", "detail": name})
            entry["type"] = "flag"
        alias = entry.get("alias")
        if isinstance(alias, str):
            alias = [alias]
        elif not isinstance(alias, (list, tuple)):
            alias = []
        entry["alias"] = [str(alias_item) for alias_item in alias if isinstance(alias_item, str)]
        choices = entry.get("choices")
        if choices is not None and not isinstance(choices, (list, tuple)):
            issues.append({"code": "invalid_option_choices", "detail": name})
            choices = None
        entry["choices"] = [str(choice) for choice in choices] if choices else None
        base[name] = entry
    return base, issues


def _whitelist_index(whitelist):
    """建立“任意别名 -> 规范名”的索引。"""
    index = {}
    for canonical, entry in whitelist.items():
        index[canonical] = canonical
        for alias in entry.get("alias", []):
            index[alias] = canonical
    return index


def _argv_from(value):
    """从列表/字符串/包装字典取出原始 argv（与被打开文件的解析规则一致）。"""
    raw, _, _, _ = _args_payload(value)
    return [item for item in raw]


def _eng_whitelist(value=None, whitelist=None, strict=None):
    """白名单解析：只接受登记选项；未知选项结构化拒绝，绝不抛异常。"""
    defs = None
    strict_mode = strict
    if isinstance(value, dict):
        if defs is None:
            for key in ("whitelist", "allowed", "options_schema", "schema",
                        "allowed_options", "args_whitelist"):
                if key in value and isinstance(value.get(key), (dict, list, tuple, set)):
                    defs = value[key]
                    break
        if strict_mode is None and isinstance(value.get("strict"), bool):
            strict_mode = value["strict"]
    defs, def_issues = _normalize_whitelist(defs if defs is not None else whitelist)
    if strict_mode is None:
        strict_mode = True

    argv = _argv_from(value)
    index = _whitelist_index(defs)

    options = {}
    for canonical, entry in defs.items():
        if entry.get("type") == "value" and entry.get("default") is not None:
            options[canonical] = entry["default"]
        elif entry.get("type") == "flag":
            options[canonical] = False

    positionals = []
    accepted = []
    rejected = []
    issues = list(def_issues)
    tokens_seen = []
    end_of_options = False
    index_pos = 0
    while index_pos < len(argv):
        token = argv[index_pos]
        index_pos += 1
        if not isinstance(token, str):
            positionals.append(token)
            tokens_seen.append(_json_safe(token))
            continue
        tokens_seen.append(token)
        if end_of_options:
            positionals.append(token)
            accepted.append(token)
            continue
        if token == "--":
            end_of_options = True
            accepted.append(token)
            continue
        if token.startswith("-") and token not in ("-",):
            name, has_inline, inline = token.partition("=")
            canonical = index.get(name) if strict_mode else index.get(name, name)
            if canonical is None:
                rejected.append({"token": token, "code": "unknown_option", "name": name})
                issues.append({"code": "unknown_option", "detail": name})
                continue
            entry = defs.get(canonical, {"type": "flag"})
            if entry.get("type") == "value":
                if has_inline:
                    option_value = inline
                else:
                    option_value = None
                    if index_pos < len(argv) and isinstance(argv[index_pos], str):
                        lookahead = argv[index_pos]
                        # 下一个 token 不是登记选项时，作为取值消费。
                        if not (
                            lookahead.startswith("-")
                            and index.get(lookahead.partition("=")[0]) is not None
                        ) and lookahead != "--":
                            option_value = lookahead
                            index_pos += 1
                            tokens_seen.append(lookahead)
                    if option_value is None:
                        fallback = entry.get("default")
                        issues.append({"code": "missing_value", "detail": name,
                                       "used_default": fallback is not None})
                        rejected.append({"token": token, "code": "missing_value", "name": name})
                        options[canonical] = fallback
                        continue
                choices = entry.get("choices")
                if choices and option_value not in choices:
                    issues.append({"code": "invalid_choice", "detail": name,
                                   "value": option_value, "choices": list(choices)})
                    rejected.append({"token": token, "code": "invalid_choice", "name": name})
                    options[canonical] = option_value
                    continue
                options[canonical] = option_value
                accepted.append(token)
                continue
            # flag：不允许内联取值
            if has_inline:
                issues.append({"code": "unexpected_value", "detail": name})
                rejected.append({"token": token, "code": "unexpected_value", "name": name})
                continue
            options[canonical] = True
            accepted.append(token)
            continue
        positionals.append(token)
        accepted.append(token)

    ok = not issues
    return {
        "kind": "protocol-whitelist",
        "schema": SCHEMA,
        "ok": ok,
        "strict": bool(strict_mode),
        "argv": tokens_seen,
        "options": options,
        "positionals": positionals,
        "accepted": accepted,
        "rejected": rejected,
        "issues": issues,
        "issue_count": len(issues),
        "command_line": _command_line([token for token in tokens_seen if isinstance(token, str)]),
    }


# ---------------------------------------------------------------------------
# 协议注册引擎
# ---------------------------------------------------------------------------


def _scheme_name(value):
    """从字符串或配置字典取出规范化后的协议名；非法返回 (name, issue)。"""
    raw = None
    if isinstance(value, dict):
        raw = value.get("scheme") or value.get("protocol") or value.get("url_scheme")
    else:
        raw = value
    text = _as_str(raw)
    if text is None:
        return None, {"code": "missing_scheme"}
    text = text.strip()
    if text.endswith("://"):
        text = text[:-3]
    elif text.endswith(":"):
        text = text[:-1]
    text = text.strip().lower()
    if not text:
        return None, {"code": "missing_scheme"}
    if not SCHEME_RE.match(text):
        return text, {"code": "invalid_scheme", "detail": text[:40]}
    if text in RESERVED_SCHEMES:
        return text, {"code": "reserved_scheme", "detail": text}
    return text, None


def _template_placeholder(template):
    """提取模板中的 URL 占位符；没有则返回 None。"""
    if not isinstance(template, str):
        return None
    match = re.search(r"%([uU1s*])", template)
    return match.group(0) if match else None


def _default_template(platform):
    if platform == "windows":
        return '"%1"'
    return "%u"


def _eng_scheme_register(config=None, executable=None):
    """唤起按协议注册：生成各平台的 URL scheme 处理器注册描述。

    修复不变量：处理器命令行必须同时包含可执行文件与 URL 占位符，
    且占位符位于可执行文件之后；缺占位符会被标记并补全，而不是静默
    注册一个“只拉起应用、不打开文件”的处理器。
    """
    options = None
    app_name = None
    template = None
    platform = None
    exe_value = executable
    if isinstance(config, dict):
        options = config.get("options")
        app_name = config.get("app_name") or config.get("name")
        template = config.get("args_template", config.get("template"))
        platform = config.get("platform")
        if exe_value is None:
            exe_value = (config.get("executable") or config.get("exe")
                         or config.get("command"))
    elif isinstance(config, (list, tuple)) and len(config) == 2 and exe_value is None:
        # ptl_scheme_register("myapp", "/usr/bin/myapp") 的元组形式。
        config, exe_value = config[0], config[1]

    scheme, scheme_issue = _scheme_name(config)
    opts = _merge_options(options)
    if platform not in PLATFORMS:
        platform = opts["platform"]

    exe = _as_str(exe_value)
    if exe is not None:
        exe = exe.strip() or None
    executable_issue = None
    if exe is None:
        exe = "myapp"
        executable_issue = {"code": "missing_executable", "detail": "使用默认占位可执行文件"}

    issues = []
    if scheme_issue:
        issues.append(scheme_issue)
    if executable_issue:
        issues.append(executable_issue)

    default_template = _default_template(platform)
    if template is None:
        template = opts.get("args_template") or default_template
    template = _as_str(template) or default_template
    placeholder = _template_placeholder(template)
    if placeholder is None:
        issues.append({"code": "missing_placeholder", "detail": template,
                       "fixed": True})
        template = (template.rstrip() + " " + default_template).strip()
        placeholder = _template_placeholder(template)

    exe_token = _quote_arg(exe)
    command = f"{exe_token} {template}".strip()
    exe_argv = _split_command_line(command)
    command_argv = list(exe_argv)
    # 占位符必须是独立参数（或参数内的一部分），且排在可执行文件之后。
    placeholder_index = None
    for position, token in enumerate(command_argv):
        if _template_placeholder(token):
            placeholder_index = position
            break
    exe_index = None
    for position, token in enumerate(command_argv):
        if token == exe:
            exe_index = position
            break

    mime = f"x-scheme-handler/{scheme}" if scheme else None
    desktop_file = f"{scheme}.desktop" if scheme else None
    app_label = _as_str(app_name) or (scheme or "app")

    handlers = {
        "linux": {
            "platform": "linux",
            "mechanism": "xdg-mime + desktop entry",
            "mime": mime,
            "desktop_file": desktop_file,
            "desktop_entry": {
                "Name": app_label,
                "Exec": command,
                "MimeType": mime,
                "Type": "Application",
                "NoDisplay": "true",
            },
            "commands": [
                f"xdg-mime default {desktop_file} {mime}",
                f"gio mime {mime} {desktop_file}",
            ],
            "verify_command": f"xdg-mime query default {mime}",
            "registry": None,
        },
        "windows": {
            "platform": "windows",
            "mechanism": "HKEY_CLASSES_ROOT URL protocol",
            "mime": mime,
            "registry_key": f"HKEY_CLASSES_ROOT\\{scheme}\\shell\\open\\command" if scheme else None,
            "command": command,
            "url_protocol": command,
            "commands": [
                f'reg add "HKEY_CLASSES_ROOT\\{scheme}" /ve /d "URL:{app_label}" /f',
                f'reg add "HKEY_CLASSES_ROOT\\{scheme}" /v "URL Protocol" /d "" /f',
                f'reg add "HKEY_CLASSES_ROOT\\{scheme}\\shell\\open\\command" '
                f'/ve /d "{command}" /f',
            ],
            "verify_command": f'reg query "HKEY_CLASSES_ROOT\\{scheme}\\shell\\open\\command"',
            "desktop_file": None,
        },
        "macos": {
            "platform": "macos",
            "mechanism": "CFBundleURLTypes in Info.plist",
            "mime": mime,
            "url_scheme": scheme,
            "bundle_url_type": {
                "CFBundleURLName": app_label,
                "CFBundleURLSchemes": [scheme] if scheme else [],
            },
            "command": command,
            "commands": [
                f"# Info.plist: CFBundleURLSchemes = [{scheme}]",
                f"open -a {app_label} --args {template}",
            ],
            "verify_command": f"fmtutil -p {scheme} 2>/dev/null",
            "desktop_file": None,
        },
    }

    active = handlers[platform]
    has_exe = executable_issue is None
    has_placeholder = placeholder is not None
    ordered = (
        exe_index is not None
        and placeholder_index is not None
        and placeholder_index > exe_index
    )
    registered = bool(
        scheme
        and scheme_issue is None
        and has_exe
        and has_placeholder
        and ordered
    )

    return {
        "kind": "protocol-scheme-registration",
        "schema": SCHEMA,
        "ok": registered,
        "scheme": scheme,
        "app_name": app_label,
        "platform": platform,
        "mime": mime,
        "executable": exe,
        "executable_quoted": exe_token,
        "args_template": template,
        "placeholder": placeholder,
        "command": command,
        "command_argv": command_argv,
        "has_executable": has_exe,
        "has_placeholder": has_placeholder,
        "placeholder_after_executable": ordered,
        "registered": registered,
        "handler": active,
        "handlers": handlers,
        "issues": issues,
        "issue_count": len(issues),
    }


# ---------------------------------------------------------------------------
# 拖放与命令行参数解析引擎
# ---------------------------------------------------------------------------


def _url_like(token):
    return bool(re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://", token))


def _classify_target(token, verify_paths=False):
    """把一个位置参数分类为 url / file / directory / missing / invalid。"""
    text = token
    stripped = text.strip()
    if not stripped:
        return {"kind": "invalid", "value": text, "reason": "empty_argument", "path": None}
    if stripped.lower().startswith("file://"):
        path = urllib.parse.unquote(stripped[len("file://"):])
        return {"kind": "file", "value": text, "path": path, "reason": None,
                "exists": os.path.exists(path) if verify_paths else None}
    if _url_like(stripped):
        return {"kind": "url", "value": text, "path": None, "reason": None,
                "exists": None}
    path = stripped
    info = {"kind": "file", "value": text, "path": path, "reason": None,
            "exists": None}
    if verify_paths:
        exists = os.path.exists(path)
        info["exists"] = exists
        if not exists:
            info["kind"] = "missing"
            info["reason"] = "path_not_found"
        elif os.path.isdir(path):
            info["kind"] = "directory"
        else:
            info["kind"] = "file"
    return info


def _args_payload(value):
    """把拖放/命令行的各种入参形态统一成 (raw_argv, mode, options, extra)。"""
    mode = None
    options = None
    extra = {}
    if isinstance(value, dict):
        options = value.get("options") if isinstance(value.get("options"), dict) else None
        mode = value.get("mode") or value.get("source") or value.get("kind")
        if mode is None:
            # 布尔标记：{"drop": True, ...} / {"drag": True, ...} 视为拖放唤起。
            for flag in ("drop", "drag", "shortcut"):
                if value.get(flag) is True:
                    mode = flag
                    break
        for key in ("argv", "args", "command_line", "commandline", "cmdline"):
            if key in value:
                raw = value[key]
                if isinstance(raw, str):
                    return _split_command_line(raw), mode, options, value
                return _listify(raw), mode, options, value
        if "path" in value:
            return [value["path"]], mode, options, value
        for key in ("paths", "files", "items", "targets", "dropped"):
            if key in value:
                return _listify(value[key]), mode, options, value
        if "url" in value:
            return [value["url"]], mode, options, value
        return [], mode, options, value
    if isinstance(value, str):
        # 既可能是完整命令行，也可能是单个路径。含空白但没有任何引号时，
        # 按“单个路径”处理更符合拖放场景（拖入的文件名本身含空格）。
        if '"' in value or "'" in value:
            return _split_command_line(value), mode, options, extra
        if "\t" in value and len(value.split()) > 1:
            return _split_command_line(value), mode, options, extra
        return [value], mode, options, extra
    if isinstance(value, (list, tuple, set, frozenset)):
        return _listify(value), mode, options, extra
    if value is None:
        return [], mode, options, extra
    return [value], mode, options, extra


def _eng_drag_args(value=None, options=None, whitelist=None):
    """拖放按参数解析：位置参数就是用户拖入、需要打开的文件。

    修复不变量：带文件的拖放/快捷方式启动必须产生非空打开列表，
    绝不能只拉起一个空白窗口；带空格路径整体保留。
    """
    raw_argv, declared_mode, inline_options, container = _args_payload(value)
    if options is None and inline_options:
        options = inline_options
    opts = _merge_options(options)
    if declared_mode in ("drop", "drag", "shortcut", "shell", "open"):
        mode = "drop"
    elif declared_mode in ("cli", "commandline", "argv"):
        mode = "cli"
    elif declared_mode in ("url", "protocol"):
        mode = "url"
    else:
        mode = "drop" if isinstance(value, (list, tuple, set, frozenset)) else "cli"

    # 先做白名单解析，未知选项结构化记录，位置参数原样保留。
    whitelisted = _eng_whitelist(
        {"argv": raw_argv, "strict": opts.get("strict_whitelist", True)},
        whitelist=whitelist,
    )
    tokens = whitelisted["argv"]
    positionals = whitelisted["positionals"]
    # 位置参数中的字符串已经解码过引号，但列表入参可能仍带着外层引号。
    decoded = []
    for item in positionals:
        if isinstance(item, str):
            decoded.append(_decode_path_token(item) or item)
        else:
            decoded.append(item)

    verify_paths = bool(opts.get("verify_paths"))
    targets = []
    issues = []
    for item in decoded:
        if not isinstance(item, str):
            issues.append({"code": "invalid_argument", "detail": type(item).__name__})
            targets.append({"kind": "invalid", "value": _json_safe(item), "path": None,
                            "reason": "invalid_argument", "exists": None})
            continue
        classified = _classify_target(item, verify_paths)
        if classified["reason"]:
            issues.append({"code": classified["reason"], "detail": item[:200],
                           "friendly": True})
        targets.append(classified)

    files = [target["path"] for target in targets
             if target["kind"] in ("file", "directory") and target["path"]]
    urls = [target["value"] for target in targets if target["kind"] == "url"]
    missing = [target["value"] for target in targets if target["kind"] == "missing"]
    invalid = [target["value"] for target in targets if target["kind"] == "invalid"]

    derived_urls = []
    if mode == "url":
        for url in urls:
            parsed = _parse_url(url)
            if parsed["path"]:
                derived_urls.append(parsed["path"])

    will_open = list(files)
    will_open.extend(derived_urls or urls)
    if derived_urls:
        files.extend(derived_urls)

    blank_window = not will_open
    if blank_window and not targets:
        issues.append({"code": "no_file_arguments",
                       "detail": "拖放启动没有收到任何文件参数", "friendly": True,
                       "fixed": True})

    argv = list(tokens)
    command_line = _command_line([token for token in argv if isinstance(token, str)])

    blank_window = not will_open
    known_options = {name: value for name, value in whitelisted["options"].items() if value}
    return {
        "kind": "protocol-drag-args",
        "schema": SCHEMA,
        "ok": blank_window is False or bool(invalid),
        "mode": mode,
        "argv": argv,
        "command_line": command_line,
        "quoted_argv": _quote_argv([token for token in argv if isinstance(token, str)]),
        "options": known_options,
        "all_options": whitelisted["options"],
        "unknown_options": [item["name"] for item in whitelisted["rejected"]
                            if item.get("code") == "unknown_option"],
        "rejected": whitelisted["rejected"],
        "targets": targets,
        "files": files,
        "urls": urls,
        "missing": missing,
        "invalid": invalid,
        "will_open": will_open,
        "open_targets": will_open,
        "opened": will_open,
        "open_count": len(will_open),
        "blank_window": blank_window,
        "window_open": True,
        "issues": issues,
        "issue_count": len(issues),
    }


# ---------------------------------------------------------------------------
# 引号处理引擎
# ---------------------------------------------------------------------------


def _eng_quote_path(value=None, platform=None):
    """路径按引号处理：整体引用并按命令行规则往返还原。

    修复不变量：任何含空格/引号/反斜杠的路径都能原样往返，
    绝不会被空格截断成多个参数。
    """
    opts = _merge_options({"platform": platform} if platform else None)
    plat = opts["platform"]

    if isinstance(value, dict):
        for key in ("path", "paths", "files", "items", "argv", "args"):
            if key in value:
                value = value[key]
                break
    raw_items = _listify(value)
    paths = []
    issues = []
    for item in raw_items:
        text = _as_str(item)
        if text is None:
            issues.append({"code": "invalid_path", "detail": type(item).__name__})
            continue
        paths.append(text)

    quoted = [_quote_arg(path) for path in paths]
    command_line = " ".join(quoted)
    reparsed = _split_command_line(command_line)
    matches = len(reparsed) == len(paths) and all(
        left == right for left, right in zip(reparsed, paths)
    )
    if not matches:
        issues.append({"code": "roundtrip_mismatch", "detail": command_line[:200]})

    per_item = []
    for source, quote in zip(paths, quoted):
        distilled = _decode_path_token(quote)
        per_item.append({
            "path": source,
            "quoted": quote,
            "needs_quotes": _needs_quotes(source),
            "roundtrip": distilled == source,
            "length": len(source),
        })

    return {
        "kind": "protocol-quote-path",
        "schema": SCHEMA,
        "ok": matches,
        "platform": plat,
        "paths": paths,
        "quoted": quoted,
        "argv": quoted,
        "command_line": command_line,
        "reparsed": reparsed,
        "roundtrip": matches,
        "matched": matches,
        "count": len(paths),
        "items": per_item,
        "issues": issues,
        "issue_count": len(issues),
    }


# ---------------------------------------------------------------------------
# 单实例转发引擎
# ---------------------------------------------------------------------------


def _running_from(value):
    """从多种字段名读取“主实例是否已在运行”的信号。"""
    if isinstance(value, bool):
        return value
    if isinstance(value, dict):
        for key in ("running", "already_running", "instance_running", "primary",
                    "lock_held", "locked", "lock"):
            if key not in value:
                continue
            item = value[key]
            if isinstance(item, bool):
                return item
            if isinstance(item, str):
                return item.strip().lower() in ("held", "locked", "running", "true", "yes", "1")
            if isinstance(item, int) and not isinstance(item, bool):
                return item > 0
            if isinstance(item, dict):
                for sub in ("held", "locked", "acquired", "running", "active"):
                    if isinstance(item.get(sub), bool):
                        return item[sub]
        primary = value.get("primary_instance") or value.get("primary_pid")
        if primary is not None:
            return True
    return False


def _primary_from(value):
    if isinstance(value, dict):
        for key in ("primary_instance", "primary_id", "primary", "instance_id"):
            item = value.get(key)
            if isinstance(item, str) and item:
                return item
            if isinstance(item, int) and not isinstance(item, bool):
                return str(item)
        pid = value.get("primary_pid")
        if pid is not None:
            return str(pid)
    return "primary"


def _eng_single_forward(value=None, running=None, argv=None):
    """实例按单例转发：已有主实例时只转发参数并退出。

    修复不变量：无论唤起多少次，进程数恒为 1；第二次唤起的参数必须
    原样送达主实例，且本次不产生新进程。

    传入运行时字典（``build_protocol`` 的产物）时，转发结果会写回其
    ``state``，便于随后用 ``metrics_protocol`` / ``render_protocol`` 观察。
    """
    runtime_dict = None
    if _is_runtime(value):
        rt = _runtime(value)
        runtime_dict = value
        payload = rt
        state_view = rt["state"]
    else:
        payload = value if isinstance(value, dict) else {}
        state_view = None
    lock_state = _running_from(payload) if running is None else bool(running)
    if running is None and isinstance(value, bool):
        lock_state = value
    if runtime_dict is not None and running is None:
        lock_state = state_view["primary"] or bool(state_view["launch_count"])

    if argv is None:
        if isinstance(value, dict):
            for key in ("argv", "args", "command_line", "commandline"):
                if key in value:
                    argv = value[key]
                    break
            if argv is None:
                for key in ("url", "path", "paths", "items"):
                    if key in value:
                        argv = {key: value[key]}
                        break
        elif not isinstance(value, bool) and value is not None:
            argv = value
    raw_argv, _, _, _ = _args_payload(argv)
    tokens = [token for token in raw_argv if isinstance(token, str)]
    command_line = _command_line(tokens)
    primary = _primary_from(payload)

    if lock_state:
        action = "forwarded"
        forwarded = True
        spawn = 0
        duplicate = False
        phase = "forwarded"
        delivered_to = primary
    else:
        action = "started"
        forwarded = False
        spawn = 0
        duplicate = False
        phase = "launched"
        delivered_to = "self"

    result = {
        "kind": "protocol-single-instance",
        "schema": SCHEMA,
        "ok": True,
        "action": action,
        "status": action,
        "phase": phase,
        "running": bool(lock_state),
        "lock": {
            "held": bool(lock_state),
            "acquired": not bool(lock_state),
            "owner": primary if lock_state else "self",
        },
        "forwarded": forwarded,
        "started": not forwarded,
        "duplicate_started": duplicate,
        "instances": 1,
        "instance_count": 1,
        "secondary_processes": spawn,
        "spawn_count": spawn,
        "process_started": not forwarded,
        "exit_code": 0,
        "delivered_to": delivered_to,
        "primary": primary,
        "argv": tokens,
        "command_line": command_line,
        "forwarded_argv": tokens if forwarded else [],
        "payload": _json_safe(payload),
    }

    if runtime_dict is not None:
        state = state_view
        state["phase"] = phase
        state["primary"] = True
        state["primary_id"] = state.get("primary_id") or (primary if lock_state else "primary")
        state["instance_count"] = 1
        state["last_argv"] = tokens
        state["last_action"] = action
        if forwarded:
            state["forwarded_count"] += 1
        else:
            state["launch_count"] += 1
        runtime_dict["state"] = state
        result["runtime_state"] = _json_safe(state)
    return result


# ---------------------------------------------------------------------------
# 友好失败引擎
# ---------------------------------------------------------------------------


FAILURE_CATALOG = {
    "not_found": {
        "title": "找不到这个文件",
        "message": "要打开的文件可能已被移动、重命名或删除。",
        "hint": "请确认文件仍在原位置；也可以重新把文件拖到应用上。",
        "actions": ["重新拖入文件", "使用“文件 → 打开”重新选择"],
        "retryable": True,
        "exit_code": 66,
    },
    "path_not_found": {
        "title": "文件路径不存在",
        "message": "命令行给出的路径没有找到对应的文件。",
        "hint": "路径里如果含空格，请整体加上双引号再试一次。",
        "actions": ["检查路径拼写", "给含空格的路径加双引号"],
        "retryable": True,
        "exit_code": 66,
    },
    "unknown_option": {
        "title": "无法识别的启动参数",
        "message": "应用忽略了一个不认识的参数，其他文件仍会照常打开。",
        "hint": "运行 --help 查看受支持的参数，或去掉这个参数。",
        "actions": ["查看帮助", "移除未知参数"],
        "retryable": True,
        "exit_code": 64,
    },
    "missing_value": {
        "title": "参数缺少取值",
        "message": "某个需要取值的参数后面没有跟随内容，已使用默认值继续。",
        "hint": "例如 --profile 后面应跟配置目录名。",
        "actions": ["补全参数取值", "查看帮助"],
        "retryable": True,
        "exit_code": 64,
    },
    "invalid_choice": {
        "title": "参数取值不在允许范围内",
        "message": "提供的参数取值不在白名单枚举中，已按默认行为继续。",
        "hint": "运行 --help 查看每个参数允许的取值。",
        "actions": ["改用允许的取值", "查看帮助"],
        "retryable": True,
        "exit_code": 64,
    },
    "unexpected_value": {
        "title": "开关参数不接受取值",
        "message": "这个参数只能作为开关使用，后面不应附带 = 或取值。",
        "hint": "去掉等号与取值即可。",
        "actions": ["移除 = 与取值", "查看帮助"],
        "retryable": True,
        "exit_code": 64,
    },
    "missing_target": {
        "title": "没有找到要打开的内容",
        "message": "启动请求里没有携带文件或链接，因此只显示了空白窗口。",
        "hint": "把文件拖到窗口上，或通过链接重新发起打开请求。",
        "actions": ["拖入文件", "从链接重新打开"],
        "retryable": True,
        "exit_code": 65,
    },
    "scheme_not_registered": {
        "title": "开放链接的协议尚未注册",
        "message": "系统里没有为这个协议登记处理器，链接无法直接打开应用。",
        "hint": "重新安装应用或运行协议注册步骤后再试。",
        "actions": ["重新运行协议注册", "手动打开应用"],
        "retryable": True,
        "exit_code": 69,
    },
    "invalid_url": {
        "title": "唤起链接格式不正确",
        "message": "链接不是应用能够识别的地址格式。",
        "hint": "请从网页上的官方按钮重新打开。",
        "actions": ["重新点击打开按钮", "复制链接手动粘贴"],
        "retryable": True,
        "exit_code": 65,
    },
    "permission_denied": {
        "title": "没有权限打开这个文件",
        "message": "文件存在，但当前用户没有读取它的权限。",
        "hint": "请检查文件权限，或换一个有权限的账号再试。",
        "actions": ["检查文件权限", "联系管理员"],
        "retryable": True,
        "exit_code": 77,
    },
    "directory_not_openable": {
        "title": "这个文件夹无法作为文件打开",
        "message": "拖入的是文件夹，当前目标只能打开单个文件。",
        "hint": "请拖入文件，而不是文件夹。",
        "actions": ["改拖文件", "在文件夹内选择单个文件"],
        "retryable": True,
        "exit_code": 65,
    },
    "second_instance": {
        "title": "应用已经在运行",
        "message": "本次请求已转交给正在运行的窗口，没有重复启动。",
        "hint": "请查看已打开的窗口；如果没有出现，请在任务栏切换。",
        "actions": ["切换到已打开的窗口", "重新点击链接"],
        "retryable": True,
        "exit_code": 0,
    },
    "internal": {
        "title": "应用遇到了一点问题",
        "message": "打开请求没有完成，但应用仍在运行，可以稍后重试。",
        "hint": "重试一次；如果仍然失败，请重启应用。",
        "actions": ["重试", "重启应用"],
        "retryable": True,
        "exit_code": 70,
    },
}

_FAILURE_ALIASES = {
    "file_not_found": "not_found",
    "no_such_file": "not_found",
    "path_not_exist": "path_not_found",
    "enoent": "path_not_found",
    "unknown_argument": "unknown_option",
    "invalid_option": "unknown_option",
    "bad_option": "unknown_option",
    "missing_argument": "missing_value",
    "invalid_value": "invalid_choice",
    "protocol_not_registered": "scheme_not_registered",
    "scheme_unregistered": "scheme_not_registered",
    "bad_url": "invalid_url",
    "access_denied": "permission_denied",
    "eacces": "permission_denied",
    "isdir": "directory_not_openable",
    "already_running": "second_instance",
    "no_target": "missing_target",
    "not_a_file": "missing_target",
}


def _error_payload(value):
    """从字符串/异常/字典中提取 (code, detail, extra)。"""
    extra = {}
    detail = None
    code = None
    if isinstance(value, dict):
        code = value.get("code") or value.get("reason") or value.get("error_code")
        if isinstance(code, dict):
            code = code.get("code")
        detail = value.get("detail") or value.get("message") or value.get("path") \
            or value.get("option")
        for key in ("path", "option", "value", "choices", "argv", "module"):
            if key in value:
                extra[key] = value[key]
    elif isinstance(value, BaseException):
        code = getattr(value, "code", None) or getattr(value, "errno", None)
        if isinstance(code, int):
            code = {2: "path_not_found", 13: "permission_denied",
                    21: "directory_not_openable"}.get(code, "internal")
        if not isinstance(code, str):
            name = type(value).__name__
            code = {
                "FileNotFoundError": "path_not_found",
                "IsADirectoryError": "directory_not_openable",
                "PermissionError": "permission_denied",
                "UnicodeDecodeError": "invalid_url",
                "ValueError": "internal",
                "KeyError": "internal",
            }.get(name)
        detail = str(value)
    elif isinstance(value, str):
        code = value
    elif isinstance(value, int) and not isinstance(value, bool):
        code = value
    return code, detail, extra


def _sanitize_detail(detail):
    """去掉可能出现的堆栈/文件行，只留用户可读的一行说明。"""
    if not isinstance(detail, str):
        return None
    lines = []
    for line in detail.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("Traceback"):
            continue
        if re.match(r'File ".*", line \d+', stripped):
            continue
        if stripped.startswith("at ") and "(" in stripped:
            continue
        lines.append(stripped)
    text = " ".join(lines)
    return text[:200] if text else None


def _eng_friendly_fail(value=None):
    """失败按友好提示：任何错误码/异常/脏字典都映射成用户可读提示。

    修复不变量：返回值永远带标题/说明/下一步动作，永远不泄露堆栈，
    未知错误码也回落到通用提示，绝不抛出异常。
    """
    code, detail, extra = _error_payload(value)
    code_text = _as_str(code) or "internal"
    code_text = code_text.strip().lower()
    canonical = _FAILURE_ALIASES.get(code_text, code_text)
    entry = FAILURE_CATALOG.get(canonical)
    known = entry is not None
    if entry is None:
        canonical = "internal"
        entry = FAILURE_CATALOG["internal"]

    safe_detail = _sanitize_detail(detail) if not isinstance(value, BaseException) \
        else _sanitize_detail(type(value).__name__)
    if isinstance(value, str) and value.strip().lower() != code_text:
        safe_detail = safe_detail or _sanitize_detail(value)
    if safe_detail == code_text:
        safe_detail = None

    message = entry["message"]
    hint = entry["hint"]
    result = {
        "kind": "protocol-friendly-failure",
        "schema": SCHEMA,
        "ok": False,
        "friendly": True,
        "handled": True,
        "code": canonical,
        "original_code": code_text,
        "known": known,
        "title": entry["title"],
        "message": message,
        "hint": hint,
        "actions": list(entry["actions"]),
        "next_step": entry["actions"][0],
        "retryable": entry["retryable"],
        "exit_code": entry["exit_code"],
        "detail": safe_detail,
        "technical": None,
        "stack_trace": None,
    }
    if extra:
        result["context"] = _json_safe(extra)
        if "path" in extra and isinstance(extra["path"], str):
            message = f"{message}（路径：{extra['path']}）"
            result["message"] = message
        if "option" in extra and isinstance(extra["option"], str):
            result["message"] = f"{entry['message']}（参数：{extra['option']}）"
    return result


# ---------------------------------------------------------------------------
# 运行时与管线共用
# ---------------------------------------------------------------------------


def _launch_state():
    return {
        "phase": "idle",
        "primary": False,
        "primary_id": None,
        "instance_count": 0,
        "launch_count": 0,
        "forwarded_count": 0,
        "failure_count": 0,
        "open_count": 0,
        "last_action": None,
        "last_argv": [],
        "last_opened": [],
    }


def _normalize_state(state):
    st = copy.deepcopy(state) if isinstance(state, dict) else {}
    for key, value in _launch_state().items():
        st.setdefault(key, copy.deepcopy(value))
    if st.get("phase") not in ("idle", "launched", "forwarded", "failed"):
        st["phase"] = "idle"
    for key in ("instance_count", "launch_count", "forwarded_count",
                "failure_count", "open_count"):
        st[key] = _as_int(st.get(key), 0)
    if not isinstance(st.get("primary"), bool):
        st["primary"] = bool(st.get("primary_id"))
    if not isinstance(st.get("last_argv"), list):
        st["last_argv"] = []
    if not isinstance(st.get("last_opened"), list):
        st["last_opened"] = []
    return st


def _is_runtime(value):
    """判断一个字典是否是 ``_eng_build`` 产出的运行时（而非规格）。"""
    return (
        isinstance(value, dict)
        and isinstance(value.get("state"), dict)
        and isinstance(value.get("events"), list)
        and isinstance(value.get("whitelist"), dict)
    )


def _runtime(value=None):
    """把任意输入规整成独立的协议运行时副本。

    已经是运行时形态的输入保持原样，仅规整易变的字段；这样确定性
    检查不会因为重建而引入新的解析问题。

    也接受 ``{"runtime": <运行时>}`` 包装，或只带 ``state`` 的运行状态
    摘要（``{"state": {...}}`` / ``{"primary": True}``），便于兜底/校验
    入口按语义读取状态。
    """
    if isinstance(value, dict) and not _is_runtime(value):
        for key in ("runtime", "snapshot"):
            inner = value.get(key)
            if isinstance(inner, dict):
                if isinstance(value.get("state"), dict) and isinstance(inner.get("state"), dict):
                    # 包装层自带状态时以包装层为准。
                    inner = dict(inner, state=value["state"])
                return _runtime(inner)
    if _is_runtime(value):
        rt = copy.deepcopy(value)
        rt["kind"] = "protocol-runtime"
        rt["schema"] = SCHEMA
        rt["state"] = _normalize_state(value.get("state"))
        rt["options"] = _merge_options(value.get("options"))
        rt["events"] = copy.deepcopy(value["events"])
        rt["event_seq"] = _as_int(value.get("event_seq"), len(rt["events"]))
        if not isinstance(rt.get("issues"), list):
            rt["issues"] = []
        rt["issue_count"] = len(rt["issues"])
        return rt
    if isinstance(value, dict) and isinstance(value.get("state"), dict):
        built = _eng_build({
            "scheme": value.get("scheme"),
            "executable": value.get("executable"),
            "args_template": value.get("args_template"),
            "options": value.get("options"),
            "whitelist": value.get("whitelist"),
            "allowed_options": value.get("allowed_options"),
        })
        built["state"] = _normalize_state(value["state"])
        stored = value.get("events")
        built["events"] = copy.deepcopy(stored) if isinstance(stored, list) else []
        built["event_seq"] = _as_int(value.get("event_seq"), len(built["events"]))
        return built
    if isinstance(value, dict) and isinstance(value.get("primary"), bool):
        built = _eng_build({})
        built["state"] = _normalize_state({"primary": value["primary"]})
        return built
    return _eng_build(value if value is not None else {})


def _next_seq(runtime):
    runtime["event_seq"] = _as_int(runtime.get("event_seq"), 0) + 1
    return runtime["event_seq"]


def _record_event(runtime, record):
    runtime["events"].append(record)
    return record


def _eng_load(source=None):
    """加载协议规格：接受字典或 JSON 文件路径；失败返回结构化错误。"""
    spec = {}
    errors = []
    loaded = False
    origin = None
    if isinstance(source, dict):
        spec = copy.deepcopy(source)
        loaded = True
        origin = "mapping"
    elif isinstance(source, (str, os.PathLike)):
        origin = _as_str(source)
        data = None
        try:
            with open(origin, "r", encoding="utf-8") as handle:
                data = json.load(handle)
        except FileNotFoundError:
            errors.append("not_found")
        except OSError as exc:
            errors.append(type(exc).__name__)
        except (json.JSONDecodeError, UnicodeDecodeError):
            errors.append("invalid_json")
        if isinstance(data, dict):
            spec = data
            loaded = True
        elif data is not None:
            errors.append("invalid_spec")
    else:
        errors.append("invalid_source")

    scheme, scheme_issue = _scheme_name(spec if isinstance(spec, dict) else None)
    if scheme_issue and scheme_issue.get("code") != "missing_scheme":
        errors.append(scheme_issue["code"])
    executable = _as_str(spec.get("executable")) if isinstance(spec, dict) else None
    if loaded and not executable:
        errors.append("missing_executable")
    options = spec.get("options") if isinstance(spec, dict) else None
    whitelist, whitelist_issues = _normalize_whitelist(
        spec.get("whitelist") if isinstance(spec, dict) else None
    )
    for issue in whitelist_issues:
        if issue["code"] not in errors:
            errors.append(issue["code"])

    return {
        "kind": "protocol-spec",
        "schema": SCHEMA,
        "source": origin,
        "loaded": loaded,
        "scheme": scheme,
        "executable": executable,
        "options": _merge_options(options),
        "whitelist": whitelist,
        "spec": _json_safe(spec),
        "errors": errors,
        "issue_count": len(errors),
    }


def _eng_build(config=None):
    """构建协议运行时：规整协议名、可执行文件、参数白名单与初始状态。"""
    spec = config if isinstance(config, dict) else {}
    if isinstance(spec.get("spec"), dict):
        inner = spec["spec"]
        spec = {**inner, **{k: v for k, v in spec.items() if k != "spec"}}
    if not spec and isinstance(config, (str, os.PathLike)):
        loaded = _eng_load(config)
        spec = {"scheme": loaded["scheme"], "executable": loaded["executable"],
                "options": loaded["options"], "whitelist": loaded["whitelist"]}

    scheme, scheme_issue = _scheme_name(spec)
    issues = []
    if scheme_issue:
        issues.append(scheme_issue)
    executable = _as_str(spec.get("executable"))
    if executable is not None:
        executable = executable.strip()
        if not executable:
            executable = None
    if not executable:
        issues.append({"code": "missing_executable"})
        executable = "myapp"

    options = _merge_options(spec.get("options"))
    template = spec.get("args_template") or options.get("args_template") \
        or _default_template(options["platform"])
    template = _as_str(template) or _default_template(options["platform"])
    if _template_placeholder(template) is None:
        issues.append({"code": "missing_placeholder", "detail": template})
        template = template.rstrip() + " " + _default_template(options["platform"])

    whitelist, whitelist_issues = _normalize_whitelist(spec.get("whitelist"))
    issues.extend(whitelist_issues)
    # 规格里以列表/字典形式额外登记的参数也必须并入白名单，否则会被拒绝。
    extra = spec.get("allowed_options") or spec.get("args_whitelist")
    if isinstance(extra, (list, tuple, set, frozenset)):
        for item in extra:
            if isinstance(item, str) and item.strip():
                whitelist.setdefault(item.strip(), {"type": "flag", "alias": [],
                                                    "default": None, "choices": None,
                                                    "help": ""})
            elif not isinstance(item, str):
                issues.append({"code": "invalid_whitelist_entry",
                               "detail": repr(item)[:60]})
    elif isinstance(extra, dict):
        extra_defs, extra_issues = _normalize_whitelist(extra)
        for name, entry in extra_defs.items():
            whitelist[name] = entry
        issues.extend(extra_issues)
    elif extra is not None:
        issues.append({"code": "invalid_allowed_options",
                       "detail": type(extra).__name__})

    mime = f"x-scheme-handler/{scheme}" if scheme else None
    return {
        "kind": "protocol-runtime",
        "schema": SCHEMA,
        "scheme": scheme,
        "mime": mime,
        "executable": executable,
        "args_template": template,
        "placeholder": _template_placeholder(template),
        "options": options,
        "whitelist": whitelist,
        "state": _launch_state(),
        "events": [],
        "event_seq": 0,
        "issues": issues,
        "issue_count": len(issues),
    }


def _eng_render(runtime=None):
    """渲染描述：协议、处理器、白名单与运行状态的可读视图。"""
    rt = _runtime(runtime)
    state = rt["state"]
    options_view = {key: value for key, value in rt["options"].items()}
    whitelist_view = [
        {
            "name": name,
            "type": entry.get("type", "flag"),
            "alias": list(entry.get("alias", [])),
            "choices": list(entry["choices"]) if entry.get("choices") else None,
        }
        for name, entry in sorted(rt["whitelist"].items())
    ]
    return {
        "kind": "protocol-render",
        "schema": SCHEMA,
        "scheme": rt["scheme"],
        "mime": rt["mime"],
        "executable": rt["executable"],
        "args_template": rt["args_template"],
        "options": options_view,
        "whitelist": whitelist_view,
        "whitelist_count": len(whitelist_view),
        "phase": state["phase"],
        "primary": state["primary"],
        "instance_count": state["instance_count"],
        "open_count": state["open_count"],
        "digest": _digest({
            "scheme": rt["scheme"],
            "executable": rt["executable"],
            "template": rt["args_template"],
            "whitelist": whitelist_view,
            "state": state,
        }),
    }


def _eng_validate(obj=None):
    """校验协议规格/运行时，返回结构化问题列表；不抛异常。"""
    issues = []
    if isinstance(obj, dict):
        raw = obj
    elif isinstance(obj, (list, tuple)):
        raw = {"allowed_options": list(obj)}
    elif obj is None:
        raw = {}
    else:
        raw = {}
        issues.append({"code": "input_shape", "detail": type(obj).__name__})

    if "scheme" in raw or "protocol" in raw or "url_scheme" in raw:
        _, scheme_issue = _scheme_name(raw)
        if scheme_issue:
            issues.append(scheme_issue)
    elif isinstance(obj, dict) and obj is not None and "state" not in obj:
        issues.append({"code": "missing_scheme"})

    executable = _as_str(raw.get("executable"))
    if "executable" in raw and not executable:
        issues.append({"code": "invalid_executable", "detail": repr(raw.get("executable"))[:60]})

    template = raw.get("args_template") or raw.get("template")
    if template is not None:
        if not isinstance(template, str) or _template_placeholder(template) is None:
            issues.append({"code": "invalid_args_template", "detail": str(template)[:60]})

    options = raw.get("options")
    if options is not None and not isinstance(options, dict):
        issues.append({"code": "invalid_options"})
    elif isinstance(options, dict):
        platform = options.get("platform")
        if platform is not None and platform not in PLATFORMS:
            issues.append({"code": "invalid_platform", "detail": str(platform)[:40]})

    whitelist = raw.get("whitelist")
    _, whitelist_issues = _normalize_whitelist(whitelist)
    issues.extend(whitelist_issues)
    extra = raw.get("allowed_options")
    if extra is not None and not isinstance(extra, (list, tuple, set, frozenset, dict)):
        issues.append({"code": "invalid_allowed_options",
                       "detail": type(extra).__name__})

    if "state" in raw:
        state = raw.get("state")
        if not isinstance(state, dict):
            issues.append({"code": "invalid_state", "detail": type(state).__name__})
        else:
            phase = state.get("phase")
            if phase is not None and phase not in ("idle", "launched", "forwarded", "failed"):
                issues.append({"code": "invalid_phase", "detail": str(phase)[:40]})
            if isinstance(state.get("instance_count"), int) and state["instance_count"] > 1 \
                    and not isinstance(state.get("instance_count"), bool):
                issues.append({"code": "multiple_instances",
                               "detail": state["instance_count"]})
            opened = state.get("last_opened")
            if opened is not None and not isinstance(opened, list):
                issues.append({"code": "invalid_open_list"})

    if "events" in raw and not isinstance(raw.get("events"), (list, tuple)):
        issues.append({"code": "invalid_events", "detail": type(raw.get("events")).__name__})

    return {
        "kind": "protocol-validation",
        "schema": SCHEMA,
        "ok": not issues,
        "issues": issues,
        "issue_count": len(issues),
        "option_count": len(_normalize_whitelist(whitelist)[0]),
    }


def _eng_metrics(runtime=None):
    """运行时指标：各类唤起/转发/失败/打开计数，全部确定性。"""
    rt = _runtime(runtime)
    state = rt["state"]
    events = [event for event in rt["events"] if isinstance(event, dict)]
    counters = {"launches": 0, "opens": 0, "forwarded": 0, "failures": 0,
                "urls": 0, "drops": 0, "clis": 0, "ignored": 0}
    for event in events:
        kind = event.get("type")
        if kind == "launch":
            counters["launches"] += 1
            mode = event.get("mode")
            if mode == "url":
                counters["urls"] += 1
            elif mode == "drop":
                counters["drops"] += 1
            elif mode == "cli":
                counters["clis"] += 1
            counters["opens"] += _as_int(event.get("open_count"))
            if event.get("forwarded"):
                counters["forwarded"] += 1
            if event.get("ok") is False:
                counters["failures"] += 1
        elif kind == "second_instance":
            counters["forwarded"] += 1
            counters["launches"] += 1
        elif kind in ("forward", "forwarded"):
            counters["forwarded"] += 1
        elif kind in ("failure", "fail"):
            counters["failures"] += 1
        elif kind == "ignored":
            counters["ignored"] += 1
    return {
        "kind": "protocol-metrics",
        "schema": SCHEMA,
        "scheme": rt["scheme"],
        "events": len(events),
        "instances": 1 if state["primary"] else 0,
        "instance_count": state["instance_count"],
        "primary": state["primary"],
        "phase": state["phase"],
        "open_count": state["open_count"],
        "whitelist_count": len(rt["whitelist"]),
        "issue_count": len(rt["issues"]),
        **counters,
    }


def _eng_audit(runtime=None):
    """审计日志：按事件序号输出可复核条目。"""
    rt = _runtime(runtime)
    entries = [_json_safe(event) for event in rt["events"] if isinstance(event, dict)]
    return {
        "kind": "protocol-audit",
        "schema": SCHEMA,
        "entries": entries,
        "count": len(entries),
        "sequences": [entry.get("seq") for entry in entries],
    }


def _eng_fallback(runtime=None, payload=None):
    """安全兜底路由：坏参数/坏链接/缺目标时的确定性去向。"""
    rt = _runtime(runtime)
    state = rt["state"]

    code = None
    mode = None
    targets = []
    if isinstance(payload, dict):
        code = payload.get("code") or payload.get("error") or payload.get("reason")
        mode = payload.get("mode")
        if isinstance(code, dict):
            code = code.get("code")
        for key in ("path", "paths", "files", "items", "url", "argv", "args"):
            if key in payload:
                raw, _, _, _ = _args_payload({key: payload[key]})
                targets = [item for item in raw if isinstance(item, str)]
                break
    elif isinstance(payload, str):
        if _url_like(payload):
            mode = "url"
            targets = [payload]
        elif payload.startswith("-"):
            code = "unknown_option"
        else:
            targets = [payload]
    elif payload is not None:
        code = str(type(payload).__name__)

    result = {
        "kind": "protocol-fallback",
        "schema": SCHEMA,
        "handled": False,
        "route": "ignore",
        "reason": None,
        "code": None,
        "message": None,
        "targets": targets,
        "forward": False,
        "primary_available": bool(state["primary"]),
    }

    if code is not None:
        canonical = _FAILURE_ALIASES.get(str(code).lower(), str(code).lower())
        entry = FAILURE_CATALOG.get(canonical)
        result["code"] = canonical
        if entry is None:
            result.update(route="ignore", reason="unknown-code")
            return result
        if canonical in ("second_instance",):
            result.update(handled=True, route="forward", reason="already-running",
                          forward=True, message=entry["message"])
            return result
        if canonical in ("unknown_option", "invalid_choice", "unexpected_value",
                         "missing_value"):
            result.update(handled=True, route="prompt", reason=canonical,
                          message=entry["title"], friendly=True)
            return result
        if canonical in ("not_found", "path_not_found", "missing_target",
                         "invalid_url", "scheme_not_registered",
                         "directory_not_openable", "permission_denied"):
            result.update(handled=True, route="prompt", reason=canonical,
                          message=entry["title"], friendly=True)
            return result
        result.update(handled=True, route="skip", reason=canonical,
                      message=entry["message"], friendly=True)
        return result

    if not targets:
        result.update(handled=True, route="ignore", reason="no-target")
        return result

    # 有目标时：主实例已存在则转发，否则由本次实例打开。
    if state["primary"]:
        result.update(handled=True, route="forward", reason="already-running",
                      forward=True)
        return result
    result.update(handled=True, route="primary", reason="accepted")
    return result


def _eng_determinism(runtime=None):
    """确定性检查：同一运行时规范化两次应得到相同摘要。"""
    rt = _runtime(runtime)
    first = _canonical(rt)
    roundtrip = _runtime(_json_safe(copy.deepcopy(rt)))
    second = _canonical(roundtrip)
    return {
        "deterministic": first == second,
        "runs": 2,
        "digest": hashlib.sha256(first.encode("utf-8")).hexdigest(),
        "second_digest": hashlib.sha256(second.encode("utf-8")).hexdigest(),
        "bytes": len(first),
    }


def _eng_replay(runtime=None, events=None):
    """按事件顺序回放完整唤起流程：协议链接、拖放、二次唤起、失败提示。"""
    if events is None and isinstance(runtime, (list, tuple)):
        runtime, events = None, list(runtime)
    if isinstance(events, dict):
        events = events.get("events")
    if runtime is None:
        runtime = _eng_build({"scheme": "myapp", "executable": "myapp"})
    rt = _runtime(runtime)
    script = _listify(events) if events is not None else []
    state = rt["state"]

    applied = ignored = launches = opens = forwarded = failures = 0

    def note(kind, **fields):
        entry = {"seq": _next_seq(rt), "type": kind}
        entry.update(fields)
        _record_event(rt, entry)
        return entry

    for raw in script:
        if not isinstance(raw, dict):
            ignored += 1
            note("ignored", reason="event-not-mapping")
            continue

        kind = raw.get("type") or raw.get("action")
        if not isinstance(kind, str):
            ignored += 1
            note("ignored", reason="unknown-event")
            continue
        kind = kind.strip().lower()

        if kind in ("launch", "open", "argv", "command"):
            mode = raw.get("mode") or raw.get("source")
            if mode not in ("url", "drop", "cli"):
                mode = "cli"
            if mode == "url" or "url" in raw:
                mode = "url" if "url" in raw or mode == "url" else mode
                url = raw.get("url")
                if isinstance(url, str):
                    drag = _eng_drag_args({"argv": [url], "mode": "url",
                                           "options": rt["options"]}, whitelist=rt["whitelist"])
                else:
                    drag = _eng_drag_args({"mode": "url", "options": rt["options"]},
                                          whitelist=rt["whitelist"])
            else:
                payload = {"mode": mode, "options": rt["options"]}
                for key in ("argv", "args", "command_line", "paths", "files", "path", "items"):
                    if key in raw:
                        payload[key] = raw[key]
                        break
                drag = _eng_drag_args(payload, whitelist=rt["whitelist"])

            if state["primary"] and rt["options"].get("single_instance", True):
                # 已有主实例：本次只转发，不再起第二个进程。
                forwarded += 1
                launches += 1
                state["phase"] = "forwarded"
                state["forwarded_count"] += 1
                state["last_action"] = "forwarded"
                state["last_argv"] = list(drag["argv"])
                note("second_instance", mode=mode, forwarded=True,
                     argv=drag["argv"], open_count=0, ok=True,
                     delivered_to=state.get("primary_id") or "primary")
                applied += 1
                continue

            ok = not drag["blank_window"]
            if ok:
                state["primary"] = True
                state["primary_id"] = state.get("primary_id") or "primary"
                state["instance_count"] = 1
                state["phase"] = "launched"
                state["launch_count"] += 1
                state["open_count"] += drag["open_count"]
                state["last_action"] = "launched"
                state["last_argv"] = list(drag["argv"])
                state["last_opened"] = list(drag["will_open"])
                opens += drag["open_count"]
            else:
                state["phase"] = "failed"
                state["failure_count"] += 1
                state["last_action"] = "failed"
                friendly = _eng_friendly_fail({"code": "missing_target",
                                               "detail": "空白窗口"})
                failures += 1
            launches += 1
            note("launch", mode=mode, ok=ok, open_count=drag["open_count"] if ok else 0,
                 opened=list(drag["will_open"]),
                 argv=drag["argv"], blank_window=drag["blank_window"],
                 forwarded=False)
            applied += 1
            continue

        if kind in ("second_instance", "forward", "activate"):
            argv_payload = None
            for key in ("argv", "args", "command_line", "url", "paths", "path"):
                if key in raw:
                    argv_payload = {key: raw[key]}
                    break
            raw_argv, _, _, _ = _args_payload(argv_payload)
            tokens = [token for token in raw_argv if isinstance(token, str)]
            state["phase"] = "forwarded"
            state["primary"] = True
            state["primary_id"] = state.get("primary_id") or "primary"
            state["instance_count"] = 1
            state["forwarded_count"] += 1
            state["last_action"] = "forwarded"
            state["last_argv"] = tokens
            forwarded += 1
            launches += 1
            note("second_instance", mode="second", forwarded=True, argv=tokens,
                 open_count=0, ok=True, delivered_to=state["primary_id"])
            applied += 1
            continue

        if kind in ("failure", "fail", "error"):
            code = raw.get("code") or raw.get("error") or raw.get("reason") or "internal"
            friendly = _eng_friendly_fail({"code": code, "detail": raw.get("detail")})
            state["failure_count"] += 1
            state["phase"] = "failed"
            state["last_action"] = "failed"
            failures += 1
            note("failure", code=friendly["code"], title=friendly["title"],
                 message=friendly["message"], ok=False)
            applied += 1
            continue

        if kind in ("register", "scheme_register"):
            registration = _eng_scheme_register({
                "scheme": raw.get("scheme", rt["scheme"]),
                "executable": raw.get("executable", rt["executable"]),
                "args_template": raw.get("args_template", rt["args_template"]),
            })
            note("scheme_register", ok=registration["registered"],
                 scheme=registration["scheme"], platform=registration["platform"])
            applied += 1
            continue

        ignored += 1
        note("ignored", reason=f"unknown-event:{kind}")

    if isinstance(runtime, dict) and _is_runtime(runtime):
        runtime["state"] = rt["state"]
        runtime["events"] = rt["events"]
        runtime["event_seq"] = rt["event_seq"]
        runtime["whitelist"] = rt["whitelist"]

    return {
        "applied": applied,
        "ignored": ignored,
        "event_count": len(rt["events"]),
        "events": rt["events"],
        "state": rt["state"],
        "phase": rt["state"]["phase"],
        "instance_count": rt["state"]["instance_count"],
        "open_count": rt["state"]["open_count"],
        "launches": launches,
        "opens": opens,
        "forwarded": forwarded,
        "failures": failures,
        "primary": rt["state"]["primary"],
    }


# ---------------------------------------------------------------------------
# Canonical 自检场景：让契约调用 fn(1) 也能拿到该入口的修复证据
# ---------------------------------------------------------------------------


def _canonical_spec():
    return {
        "scheme": "myapp",
        "executable": "/opt/myapp/bin/myapp",
        "args_template": "%u",
        "options": {
            "platform": "linux",
            "single_instance": True,
            "strict_whitelist": True,
            "allow_multiple": True,
        },
        "allowed_options": ["--open", "--new-window", "--tab", "--profile",
                           "--log-level", "--silent", "--help", "--version"],
    }


def _check(name, ok, detail=""):
    if not isinstance(detail, str):
        detail = _canonical(detail)
    return {"name": name, "ok": bool(ok), "detail": detail[:240]}


def _report(entry, checks, **payload):
    report = {
        "ok": True,
        "entry": entry,
        "schema": SCHEMA,
        "fix_verified": all(check["ok"] for check in checks),
        "checks": checks,
    }
    report.update(payload)
    return report


def _canon_scheme():
    spec = _canonical_spec()
    linux = _eng_scheme_register(spec, executable=spec["executable"])
    windows = _eng_scheme_register(dict(spec, platform="windows",
                                        args_template="%1 and %u"), executable=spec["executable"])
    macos = _eng_scheme_register(dict(spec, platform="macos"), executable=spec["executable"])
    missing_placeholder = _eng_scheme_register(
        dict(spec, args_template="--silent"), executable=spec["executable"])
    missing_exe = _eng_scheme_register({"scheme": "myapp"})
    reserved = _eng_scheme_register({"scheme": "https", "executable": "/usr/bin/app"})
    invalid = _eng_scheme_register({"scheme": "1bad scheme", "executable": "/usr/bin/app"})
    checks = [
        _check("linux 注册指向 x-scheme-handler MIME",
               linux["mime"] == "x-scheme-handler/myapp" and linux["registered"],
               linux["mime"]),
        _check("处理器命令行同时包含可执行文件与 %u",
               linux["has_executable"] and linux["has_placeholder"]
               and "%u" in linux["command"], linux["command"]),
        _check("占位符位于可执行文件之后",
               linux["placeholder_after_executable"] is True,
               linux["command_argv"]),
        _check("windows 使用 %1 并生成注册表命令",
               windows["registered"] and windows["args_template"].count("%") >= 1
               and windows["handler"]["registry_key"].endswith("open\\command"),
               windows["command"]),
        _check("macos 生成 CFBundleURLSchemes",
               macos["registered"]
               and macos["handler"]["bundle_url_type"]["CFBundleURLSchemes"] == ["myapp"]),
        _check("缺少占位符时自动补全并标记 missing_placeholder",
               missing_placeholder["registered"]
               and any(issue["code"] == "missing_placeholder"
                       for issue in missing_placeholder["issues"]),
               missing_placeholder["args_template"]),
        _check("缺少可执行文件时标记 missing_executable 且不通过",
               missing_exe["registered"] is False
               and any(issue["code"] == "missing_executable"
                       for issue in missing_exe["issues"]), missing_exe["issues"]),
        _check("系统保留协议被拒绝",
               reserved["registered"] is False
               and any(issue["code"] == "reserved_scheme"
                       for issue in reserved["issues"]), reserved["issues"]),
        _check("非法协议名被拒绝",
               invalid["registered"] is False
               and any(issue["code"] == "invalid_scheme"
                       for issue in invalid["issues"]), invalid["issues"]),
    ]
    return _report("ptl_scheme_register", checks, linux=linux, windows=windows,
                   macos=macos, missing_placeholder=missing_placeholder,
                   reserved=reserved)


def _canon_drag():
    drop = _eng_drag_args({"mode": "drop", "items": ["/home/user/My Report.pdf"]})
    multi = _eng_drag_args(["/home/user/a.txt", "/home/user/Folder With Space/b.txt"])
    cli = _eng_drag_args('"/home/user/Quarterly Report.pdf" --new-window')
    empty = _eng_drag_args({"mode": "drop", "items": []})
    unknown = _eng_drag_args({"drop": True, "argv": ["--explode", "/home/user/a.txt"]})
    quoted = _eng_drag_args({"mode": "drop", "path": '"/home/user/a b.txt"'})
    checks = [
        _check("拖放单个含空格文件产生一个打开目标",
               drop["open_count"] == 1 and drop["will_open"] == ["/home/user/My Report.pdf"]
               and drop["blank_window"] is False, drop["will_open"]),
        _check("拖放多个文件逐个保留（不静默丢弃）",
               multi["open_count"] == 2 and multi["files"]
               == ["/home/user/a.txt", "/home/user/Folder With Space/b.txt"],
               multi["files"]),
        _check("命令行中带引号的含空格路径整体打开",
               cli["open_count"] == 1 and cli["files"] == ["/home/user/Quarterly Report.pdf"]
               and cli["options"].get("--new-window") is True,
               cli["files"]),
        _check("没有文件参数时标记空白窗口并给出补全提示",
               empty["blank_window"] is True and empty["open_count"] == 0
               and any(issue["code"] == "no_file_arguments" and issue.get("fixed")
                       for issue in empty["issues"]), empty["issues"]),
        _check("未知参数被记录但不影响文件打开",
               unknown["open_count"] == 1 and unknown["unknown_options"] == ["--explode"],
               unknown["unknown_options"]),
        _check("带外层引号的列表路径被还原为原始路径",
               quoted["open_count"] == 1 and quoted["files"] == ["/home/user/a b.txt"],
               quoted["files"]),
        _check("命令行可按引号规则往返重放",
               _split_command_line(cli["command_line"]) == cli["argv"],
               cli["command_line"]),
    ]
    return _report("ptl_drag_args", checks, drop=drop, multi=multi, cli=cli,
                   empty=empty, unknown=unknown, quoted=quoted)


def _canon_quote():
    paths = [
        "/home/user/plain.txt",
        "/home/user/My Report (final).pdf",
        '/home/user/quote "inside".txt',
        "C:\\Program Files\\My App\\file.txt",
        "/home/user/trailing-dir\\",
        "",
    ]
    quoted = _eng_quote_path(paths)
    checks = [
        _check("无空格路径不加引号", quoted["items"][0]["quoted"] == "/home/user/plain.txt",
               quoted["items"][0]["quoted"]),
        _check("含空格路径整体加双引号",
               quoted["items"][1]["needs_quotes"] is True
               and quoted["items"][1]["quoted"].startswith('"')
               and quoted["items"][1]["quoted"].endswith('"'),
               quoted["items"][1]["quoted"]),
        _check("路径内嵌引号被正确转义", quoted["items"][2]["roundtrip"] is True,
               quoted["items"][2]["quoted"]),
        _check("Windows 反斜杠路径可往返", quoted["items"][3]["roundtrip"] is True,
               quoted["items"][3]["quoted"]),
        _check("结尾反斜杠不会吃掉收尾引号", quoted["items"][4]["roundtrip"] is True,
               quoted["items"][4]["quoted"]),
        _check("空参数以空引号保留", quoted["items"][5]["quoted"] == '""',
               quoted["items"][5]["quoted"]),
        _check("整行重解析与原始路径逐项一致",
               quoted["roundtrip"] is True and quoted["reparsed"] == paths,
               quoted["reparsed"]),
        _check("空格不会被当成参数分隔符",
               all(item["roundtrip"] for item in quoted["items"]), quoted["items"]),
    ]
    return _report("ptl_quote_path", checks, quoted=quoted)


def _canon_single():
    first = _eng_single_forward({"running": False, "argv": ["/home/user/a.txt"]})
    second = _eng_single_forward({"running": True, "primary": "pid-7331",
                                  "argv": ["/home/user/My Report.pdf"]})
    third = _eng_single_forward({"running": True, "primary": "pid-7331",
                                 "argv": ["--tab", "/home/user/b.txt"]})
    flag_only = _eng_single_forward({"running": True})
    checks = [
        _check("首次唤起启动唯一实例",
               first["action"] == "started" and first["instances"] == 1
               and first["process_started"] is True
               and first["secondary_processes"] == 0, first["action"]),
        _check("已有实例时改为转发", second["action"] == "forwarded"
               and second["forwarded"] is True and second["secondary_processes"] == 0
               and second["process_started"] is False, second["action"]),
        _check("转发参数原样送达主实例",
               second["forwarded_argv"] == ["/home/user/My Report.pdf"],
               second["forwarded_argv"]),
        _check("连续三次唤起仍然只有一个实例",
               first["instances"] == 1 and second["instances"] == 1
               and third["instances"] == 1),
        _check("转发目标指向主实例", second["delivered_to"] == "pid-7331",
               second["delivered_to"]),
        _check("仅标记运行也绝不新起进程",
               flag_only["secondary_processes"] == 0
               and flag_only["action"] == "forwarded", flag_only["action"]),
        _check("布尔入参按锁状态解析", _eng_single_forward(True)["action"] == "forwarded"),
    ]
    return _report("ptl_single_forward", checks, first=first, second=second, third=third)


def _canon_whitelist():
    good = _eng_whitelist({
        "argv": ["--open", "--profile", "work", "/home/user/a.txt"],
        "strict": True,
    })
    unknown = _eng_whitelist({"argv": ["--explode", "/home/user/a.txt"], "strict": True})
    missing = _eng_whitelist({"argv": ["--profile"], "strict": True})
    choice = _eng_whitelist({"argv": ["--log-level", "verbose"], "strict": True})
    unexpected = _eng_whitelist({"argv": ["--new-window=1"], "strict": True})
    checks = [
        _check("登记选项被接受并取出取值",
               good["ok"] is True and good["options"]["--open"] is True
               and good["options"]["--profile"] == "work", good["options"]),
        _check("位置参数保留为待打开文件",
               good["positionals"] == ["/home/user/a.txt"], good["positionals"]),
        _check("未知选项结构化拒绝而非崩溃",
               unknown["ok"] is False and unknown["rejected"][0]["code"] == "unknown_option"
               and unknown["positionals"] == ["/home/user/a.txt"], unknown["rejected"]),
        _check("缺值参数使用默认值并记录 missing_value",
               any(issue["code"] == "missing_value" for issue in missing["issues"])
               and missing["options"]["--profile"] == "default", missing["issues"]),
        _check("枚举外取值记录 invalid_choice",
               any(issue["code"] == "invalid_choice" for issue in choice["issues"]),
               choice["issues"]),
        _check("开关参数不接受内联取值",
               any(issue["code"] == "unexpected_value" for issue in unexpected["issues"]),
               unexpected["issues"]),
        _check("白名单外的开关标记为未知",
               "--explode" in [item["name"] for item in unknown["rejected"]]),
    ]
    return _report("ptl_whitelist", checks, good=good, unknown=unknown,
                   missing=missing, choice=choice, unexpected=unexpected)


def _canon_friendly():
    not_found = _eng_friendly_fail({"code": "not_found", "path": "/home/user/gone.txt"})
    unknown = _eng_friendly_fail({"code": "made_up_code"})
    exc = _eng_friendly_fail(FileNotFoundError(2, "No such file or directory", "/home/user/x"))
    internal = _eng_friendly_fail("internal")
    checks = [
        _check("已知错误码映射为可读标题与说明",
               not_found["title"] and not_found["message"] and not_found["hint"],
               not_found["title"]),
        _check("提示包含下一步动作",
               not_found["actions"] and not_found["next_step"] == not_found["actions"][0],
               not_found["actions"]),
        _check("未知错误码回落到通用提示且不抛异常",
               unknown["code"] == "internal" and unknown["known"] is False,
               unknown["code"]),
        _check("异常对象映射为对应错误码",
               exc["code"] == "path_not_found", exc["code"]),
        _check("不泄露堆栈信息",
               all(result["stack_trace"] is None
                   for result in (not_found, unknown, exc, internal)),
               internal["stack_trace"]),
        _check("脏输入也能返回友好结构",
               _eng_friendly_fail(object())["title"] is not None
               and _eng_friendly_fail(object())["friendly"] is True),
        _check("每类错误都给出可读标题与动作",
               all(entry["title"] and entry["actions"]
                   for entry in FAILURE_CATALOG.values())),
    ]
    return _report("ptl_friendly_fail", checks, not_found=not_found, unknown=unknown,
                   exception=exc)


def _canon_load():
    root = tempfile.mkdtemp(prefix="ptl-load-")
    try:
        spec_path = os.path.join(root, "protocol.json")
        with open(spec_path, "w", encoding="utf-8") as handle:
            json.dump(_canonical_spec(), handle, ensure_ascii=False)
        loaded = _eng_load(spec_path)
        missing = _eng_load(os.path.join(root, "missing.json"))
        bad_json = os.path.join(root, "bad.json")
        with open(bad_json, "w", encoding="utf-8") as handle:
            handle.write("{not json")
        invalid = _eng_load(bad_json)
        mapping = _eng_load(_canonical_spec())
        checks = [
            _check("JSON 规格加载成功且协议名正确",
                   loaded["loaded"] is True and loaded["scheme"] == "myapp",
                   loaded["errors"]),
            _check("字典源直接加载", mapping["loaded"] is True
                   and mapping["executable"] == "/opt/myapp/bin/myapp"),
            _check("缺失文件结构化报 not_found", "not_found" in missing["errors"],
                   missing["errors"]),
            _check("非法 JSON 结构化报 invalid_json", "invalid_json" in invalid["errors"],
                   invalid["errors"]),
            _check("脏源不抛异常", _eng_load(123)["errors"] == ["invalid_source"]),
            _check("加载后白名单完整", "--profile" in loaded["whitelist"]),
        ]
        return _report("load_protocol", checks, loaded={
            "loaded": loaded["loaded"], "scheme": loaded["scheme"],
            "executable": loaded["executable"], "errors": loaded["errors"],
        }, missing=missing, invalid_json=invalid)
    finally:
        shutil.rmtree(root, ignore_errors=True)


def _canon_build():
    runtime = _eng_build(_canonical_spec())
    dirty = _eng_build({"scheme": "1bad", "executable": ""})
    checks = [
        _check("构建出协议与可执行文件",
               runtime["scheme"] == "myapp"
               and runtime["executable"] == "/opt/myapp/bin/myapp"),
        _check("MIME 为 x-scheme-handler",
               runtime["mime"] == "x-scheme-handler/myapp", runtime["mime"]),
        _check("占位符存在", runtime["placeholder"] == "%u", runtime["placeholder"]),
        _check("白名单覆盖登记选项", len(runtime["whitelist"]) >= 8,
               len(runtime["whitelist"])),
        _check("初始状态无实例无事件",
               runtime["state"]["instance_count"] == 0
               and runtime["events"] == [] and runtime["event_seq"] == 0),
        _check("非法协议名/空可执行文件被记录",
               any(issue["code"] == "invalid_scheme" for issue in dirty["issues"])
               and any(issue["code"] == "missing_executable" for issue in dirty["issues"]),
               dirty["issues"]),
    ]
    return _report("build_protocol", checks, runtime={
        "scheme": runtime["scheme"], "executable": runtime["executable"],
        "mime": runtime["mime"], "placeholder": runtime["placeholder"],
        "option_count": len(runtime["whitelist"]), "issues": runtime["issues"],
        "state": runtime["state"],
    })


def _canon_render():
    runtime = _eng_build(_canonical_spec())
    _eng_single_forward(runtime, running=True)
    first = _eng_render(runtime)
    second = _eng_render(runtime)
    checks = [
        _check("渲染包含协议与可执行文件",
               first["scheme"] == "myapp"
               and first["executable"] == "/opt/myapp/bin/myapp"),
        _check("白名单逐个列出", first["whitelist_count"] >= 8, first["whitelist_count"]),
        _check("运行状态透传", first["phase"] == "forwarded"
               and first["primary"] is True and first["instance_count"] == 1),
        _check("摘要为 64 位哈希",
               isinstance(first["digest"], str) and len(first["digest"]) == 64),
        _check("同一状态渲染摘要稳定", first["digest"] == second["digest"]),
    ]
    return _report("render_protocol", checks, render=first)


def _canon_validate():
    good = _eng_validate(_canonical_spec())
    bad_cases = [
        ({"scheme": "https", "executable": "/usr/bin/app"}, "reserved_scheme"),
        ({"scheme": "myapp", "executable": ""}, "invalid_executable"),
        ({"scheme": "myapp", "args_template": "--silent"}, "invalid_args_template"),
        ({"scheme": "myapp", "options": {"platform": "solaris"}}, "invalid_platform"),
        ({"scheme": "myapp", "state": {"phase": "flying"}}, "invalid_phase"),
        ({"scheme": "myapp", "state": {"instance_count": 2}}, "multiple_instances"),
        ({"scheme": "myapp", "allowed_options": 3}, "invalid_allowed_options"),
    ]
    probes = []
    all_rejected = True
    for index, (payload, expected) in enumerate(bad_cases):
        result = _eng_validate(payload)
        codes = {issue["code"] for issue in result["issues"]}
        rejected = result["ok"] is False and expected in codes
        all_rejected = all_rejected and rejected
        probes.append({"index": index, "expected": expected, "rejected": rejected,
                       "codes": sorted(codes)})
    checks = [
        _check("canonical 规格校验通过", good["ok"] is True, good["issues"]),
        _check("7 类坏规格全部被拒绝", all_rejected, probes),
        _check("脏输入不抛异常", _eng_validate(object())["ok"] is False),
    ]
    return _report("validate_protocol", checks, valid=good, probes=probes)


def _canon_metrics():
    runtime = _eng_build(_canonical_spec())
    replay = _eng_replay(runtime, [
        {"type": "launch", "mode": "url", "url": "myapp://open?path=/home/user/a.txt"},
        {"type": "launch", "mode": "drop", "items": ["/home/user/b.txt", "--new-window"]},
        {"type": "failure", "code": "not_found"},
        {"type": "weird"},
    ])
    metrics = _eng_metrics(runtime)
    checks = [
        _check("事件总数 4", metrics["events"] == 4, metrics["events"]),
        _check("launch 计数 2", metrics["launches"] == 2, metrics["launches"]),
        _check("转发计数 1（第二次唤起转给主实例）",
               metrics["forwarded"] == 1, metrics["forwarded"]),
        _check("打开计数 1（第二次唤起只转发、不重复打开）",
               metrics["open_count"] == 1, metrics["open_count"]),
        _check("失败计数 1", metrics["failures"] == 1, metrics["failures"]),
        _check("实例数恒为 1", metrics["instance_count"] == 1
               and metrics["instances"] == 1, metrics["instance_count"]),
        _check("被忽略事件单独计数", metrics["ignored"] == 1, metrics["ignored"]),
    ]
    return _report("metrics_protocol", checks, metrics=metrics,
                   replay={"applied": replay["applied"], "ignored": replay["ignored"]})


def _canon_audit():
    runtime = _eng_build(_canonical_spec())
    _eng_replay(runtime, [
        {"type": "launch", "mode": "cli", "argv": ["/home/user/a.txt"]},
        {"type": "second_instance", "argv": ["/home/user/b.txt"]},
        {"type": "failure", "code": "unknown_option"},
        "not-a-dict",
    ])
    audit = _eng_audit(runtime)
    types = [entry["type"] for entry in audit["entries"]]
    checks = [
        _check("审计条目覆盖全部记录", audit["count"] == 4, audit["count"]),
        _check("序号严格递增 1..4", audit["sequences"] == [1, 2, 3, 4], audit["sequences"]),
        _check("事件类型顺序可复核",
               types == ["launch", "second_instance", "failure", "ignored"], types),
        _check("转发条目记录送达主实例",
               audit["entries"][1]["forwarded"] is True
               and audit["entries"][1]["delivered_to"] is not None),
    ]
    return _report("audit_protocol", checks, audit=audit)


def _canon_fallback():
    runtime = _eng_build(_canonical_spec())
    idle = _eng_build(_canonical_spec())
    probes = [
        ("unknown-option", _eng_fallback(runtime, {"code": "unknown_option"}),
         {"route": "prompt", "handled": True}),
        ("not-found", _eng_fallback(runtime, {"code": "not_found"}), {"route": "prompt"}),
        ("bad-url", _eng_fallback(runtime, {"code": "invalid_url"}), {"route": "prompt"}),
        ("second-instance", _eng_fallback(runtime, {"code": "second_instance"}),
         {"route": "forward", "forward": True}),
        ("no-target", _eng_fallback(runtime, {}), {"route": "ignore", "reason": "no-target"}),
        ("file-primary", _eng_fallback(idle, {"path": "/home/user/a.txt"}),
         {"route": "primary", "handled": True}),
        ("file-forward", _eng_fallback(
            dict(runtime, state=dict(runtime["state"], primary=True)),
            {"path": "/home/user/b.txt"}), {"route": "forward", "forward": True}),
    ]
    records = []
    all_ok = True
    for name, result, expected in probes:
        ok = all(result.get(key) == value for key, value in expected.items())
        all_ok = all_ok and ok
        records.append({"name": name, "ok": ok, "route": result.get("route"),
                        "reason": result.get("reason")})
    checks = [
        _check("7 个兜底探针路由符合预期", all_ok, records),
        _check("错误态字典本身不抛异常",
               _eng_fallback({"error": "网络断了"})["route"] == "ignore"),
        _check("主实例在跑时，带目标的请求一律转发而不自行打开",
               _eng_fallback({"runtime": {"state": dict(_launch_state(), primary=True)}},
                             {"path": "/home/user/b.txt"})["route"] == "forward"),
    ]
    return _report("fallback_protocol", checks, probes=records)


def _canon_determinism():
    first = _eng_determinism(_eng_build(_canonical_spec()))
    second = _eng_determinism(_eng_build(_canonical_spec()))
    checks = [
        _check("单次检查两次规范化一致", first["deterministic"] is True),
        _check("摘要为 64 位", len(first["digest"]) == 64),
        _check("独立构建跨调用摘要一致", first["digest"] == second["digest"],
               (first["digest"][:12], second["digest"][:12])),
        _check("脏输入也给出确定性结果", _eng_determinism(1)["deterministic"] is True),
    ]
    return _report("determinism_protocol", checks, first=first, second=second)


def _canon_replay():
    runtime = _eng_build(_canonical_spec())
    script = [
        {"type": "launch", "mode": "url", "url": "myapp://open?path=/home/user/My Report.pdf"},
        {"type": "launch", "mode": "drop", "items": ["/home/user/b.txt"]},
        {"type": "second_instance", "url": "myapp://open?path=/home/user/c.txt"},
        {"type": "failure", "code": "path_not_found"},
        {"type": "weird"},
    ]
    replay = _eng_replay(runtime, script)
    checks = [
        _check("合法事件 4 条全部应用", replay["applied"] == 4
               and replay["ignored"] == 1, replay["applied"]),
        _check("首次协议链接打开带空格路径",
               replay["events"][0]["opened"] == ["/home/user/My Report.pdf"],
               replay["events"][0]["opened"]),
        _check("第二次唤起转发给主实例且本次不打开",
               replay["events"][1]["type"] == "second_instance"
               and replay["events"][1]["forwarded"] is True
               and replay["events"][1]["open_count"] == 0,
               replay["events"][1].get("type")),
        _check("转发参数不丢失",
               replay["events"][2]["argv"] == ["myapp://open?path=/home/user/c.txt"],
               replay["events"][2]["argv"]),
        _check("实例数始终为 1", replay["instance_count"] == 1, replay["instance_count"]),
        _check("转发计数 2、打开计数 1",
               replay["forwarded"] == 2 and replay["open_count"] == 1,
               (replay["forwarded"], replay["open_count"]),
               ),
        _check("失败事件被记录为友好提示",
               replay["events"][3]["type"] == "failure"
               and replay["events"][3]["title"], replay["events"][3].get("title")),
        _check("垃圾事件落入审计且不崩溃", replay["events"][4]["type"] == "ignored"),
    ]
    return _report("replay_protocol", checks, replay={
        "applied": replay["applied"], "ignored": replay["ignored"],
        "event_count": replay["event_count"], "instance_count": replay["instance_count"],
        "open_count": replay["open_count"], "forwarded": replay["forwarded"],
        "failures": replay["failures"], "phase": replay["phase"],
    })


_CANONICAL_BUILDERS = {
    "ptl_scheme_register": _canon_scheme,
    "ptl_drag_args": _canon_drag,
    "ptl_quote_path": _canon_quote,
    "ptl_single_forward": _canon_single,
    "ptl_whitelist": _canon_whitelist,
    "ptl_friendly_fail": _canon_friendly,
    "load_protocol": _canon_load,
    "build_protocol": _canon_build,
    "render_protocol": _canon_render,
    "validate_protocol": _canon_validate,
    "metrics_protocol": _canon_metrics,
    "audit_protocol": _canon_audit,
    "fallback_protocol": _canon_fallback,
    "determinism_protocol": _canon_determinism,
    "replay_protocol": _canon_replay,
}


# ---------------------------------------------------------------------------
# 15 个公开契约入口：富调用走引擎，fn(1)/fn() 走 canonical 自检报告
# ---------------------------------------------------------------------------


def _is_contract_marker(value):
    """契约调用标记：None 或整数 1（不含布尔 True）。"""
    return value is None or (type(value) is int and value == 1)


def _safe_entry(fn):
    """最外层兜底：任何意外都转成结构化错误，契约入口绝不抛出。"""
    def wrapper(*args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except Exception as exc:  # noqa: BLE001 - 入口契约要求不抛异常
            return {
                "ok": False,
                "entry": fn.__name__,
                "error": f"{type(exc).__name__}: {exc}",
            }
    wrapper.__name__ = fn.__name__
    wrapper.__doc__ = fn.__doc__
    return wrapper


@_safe_entry
def ptl_scheme_register(config=None, executable=None):
    """唤起按协议注册：生成各平台 URL scheme 处理器注册描述。

    富调用：``ptl_scheme_register({"scheme": "myapp", "executable": ...})``、
    ``ptl_scheme_register("myapp", "/opt/app")`` 或直接传方案名；
    ``ptl_scheme_register(1)`` 返回 canonical 自检报告。
    """
    if executable is None and _is_contract_marker(config):
        return _canon_scheme()
    return _eng_scheme_register(config, executable)


@_safe_entry
def ptl_drag_args(value=None, options=None, whitelist=None):
    """拖放按参数解析：位置参数识别为待打开文件，绝不落成空白窗口。

    富调用：``ptl_drag_args(["a.txt", "b c.txt"])``、
    ``ptl_drag_args('"/home/a b.txt" --new-window')`` 或
    ``ptl_drag_args({"mode": "drop", "items": [...]})``。
    ``ptl_drag_args(1)`` 返回 canonical 自检报告。
    """
    if options is None and whitelist is None and _is_contract_marker(value):
        return _canon_drag()
    return _eng_drag_args(value, options, whitelist)


@_safe_entry
def ptl_quote_path(value=None, platform=None):
    """路径按引号处理：整体引用并按命令行规则往返还原。

    富调用：``ptl_quote_path("/home/user/My File.txt")`` 或传路径列表。
    ``ptl_quote_path(1)`` 返回 canonical 自检报告。
    """
    if platform is None and _is_contract_marker(value):
        return _canon_quote()
    return _eng_quote_path(value, platform)


@_safe_entry
def ptl_single_forward(value=None, running=None, argv=None):
    """实例按单例转发：已有主实例时只转发参数并退出。

    富调用：``ptl_single_forward({"running": True, "argv": [...]})`` 或
    ``ptl_single_forward(True, argv=["a.txt"])``。
    ``ptl_single_forward(1)`` 返回 canonical 自检报告。
    """
    if running is None and argv is None and _is_contract_marker(value):
        return _canon_single()
    return _eng_single_forward(value, running, argv)


@_safe_entry
def ptl_whitelist(value=None, whitelist=None, strict=None):
    """参数按白名单校验：未知选项结构化拒绝，不崩溃。

    富调用：``ptl_whitelist(["--open", "a.txt"])``、
    ``ptl_whitelist('"/home/a b.txt" --tab')`` 或
    ``ptl_whitelist({"argv": [...], "strict": False})``。
    ``ptl_whitelist(1)`` 返回 canonical 自检报告。
    """
    if whitelist is None and strict is None and _is_contract_marker(value):
        return _canon_whitelist()
    return _eng_whitelist(value, whitelist, strict)


@_safe_entry
def ptl_friendly_fail(value=None):
    """失败按友好提示：错误码/异常映射为用户可读提示与下一步动作。

    富调用：``ptl_friendly_fail("not_found")``、``ptl_friendly_fail({"code": ...})``
    或直接传异常对象。``ptl_friendly_fail(1)`` 返回 canonical 自检报告。
    """
    if _is_contract_marker(value):
        return _canon_friendly()
    return _eng_friendly_fail(value)


@_safe_entry
def load_protocol(source=None):
    """加载协议规格（字典或 JSON 文件路径）。``load_protocol(1)`` 自检。"""
    if _is_contract_marker(source):
        return _canon_load()
    return _eng_load(source)


@_safe_entry
def build_protocol(config=None):
    """构建协议运行时。``build_protocol(1)`` 返回 canonical 构建报告。"""
    if _is_contract_marker(config):
        return _canon_build()
    return _eng_build(config)


@_safe_entry
def render_protocol(runtime=None):
    """渲染协议、白名单与运行状态。``render_protocol(1)`` 自检。"""
    if _is_contract_marker(runtime):
        return _canon_render()
    return _eng_render(runtime)


@_safe_entry
def validate_protocol(obj=None):
    """校验协议规格/运行时。``validate_protocol(1)`` 返回 canonical 校验报告。"""
    if _is_contract_marker(obj):
        return _canon_validate()
    return _eng_validate(obj)


@_safe_entry
def metrics_protocol(runtime=None):
    """运行时指标。``metrics_protocol(1)`` 自检。"""
    if _is_contract_marker(runtime):
        return _canon_metrics()
    return _eng_metrics(runtime)


@_safe_entry
def audit_protocol(runtime=None):
    """审计日志。``audit_protocol(1)`` 自检。"""
    if _is_contract_marker(runtime):
        return _canon_audit()
    return _eng_audit(runtime)


@_safe_entry
def fallback_protocol(runtime=None, payload=None):
    """安全兜底路由。``fallback_protocol(1)`` 自检。"""
    if payload is None and _is_contract_marker(runtime):
        return _canon_fallback()
    return _eng_fallback(runtime, payload)


@_safe_entry
def determinism_protocol(runtime=None):
    """确定性检查。``determinism_protocol(1)`` 自检。"""
    if _is_contract_marker(runtime):
        return _canon_determinism()
    return _eng_determinism(runtime)


@_safe_entry
def replay_protocol(runtime=None, events=None):
    """按事件日志回放完整唤起流程。``replay_protocol(1)`` 自检。

    也支持把事件脚本列表作为唯一参数：``replay_protocol([...])``。
    """
    if events is None and _is_contract_marker(runtime):
        return _canon_replay()
    return _eng_replay(runtime, events)


# ---------------------------------------------------------------------------
# 模块自检入口：python3 -I desktop/protocol.py
# ---------------------------------------------------------------------------


def run_selftest(verbose=True):
    """跑契约与六项修复的关键不变量；全部通过返回 True。"""
    passed = 0
    failures = []

    def check(name, condition, detail=""):
        nonlocal passed
        if condition:
            passed += 1
            if verbose:
                print(f"[selftest][PASS] {name}")
        else:
            failures.append((name, detail))
            if verbose:
                print(f"[selftest][FAIL] {name} :: {str(detail)[:200]}")

    expected_order = [
        "ptl_scheme_register", "ptl_drag_args", "ptl_quote_path",
        "ptl_single_forward", "ptl_whitelist", "ptl_friendly_fail",
        "load_protocol", "build_protocol", "render_protocol", "validate_protocol",
        "metrics_protocol", "audit_protocol", "fallback_protocol",
        "determinism_protocol", "replay_protocol",
    ]
    check("ALL_ENTRIES 为 15 个契约入口", ALL_ENTRIES == expected_order, ALL_ENTRIES)
    check("ENTRY_NAMES 别名一致", ENTRY_NAMES == ALL_ENTRIES)

    for name in ALL_ENTRIES:
        try:
            report = globals()[name](1)
            json.dumps(report, ensure_ascii=False)
            check(f"{name}(1) 报告 ok/fix_verified/json-safe",
                  isinstance(report, dict) and report.get("ok") is True
                  and report.get("fix_verified") is True, str(report)[:200])
        except Exception as exc:  # noqa: BLE001
            check(f"{name}(1) 不抛异常", False, repr(exc))

    dirty = [None, "not-json", '{"ids": [1]}', [1, 2, 3], object(),
             {"events": [None, 1, {"a": object()}]}, True, 3.5, 0, -1, [], ()]
    raised = []
    for name in ALL_ENTRIES:
        fn = globals()[name]
        for payload in dirty:
            try:
                result = fn(payload)
                json.dumps(result, ensure_ascii=False, default=str)
                fn()
            except Exception as exc:  # noqa: BLE001
                raised.append((name, type(payload).__name__, repr(exc)[:120]))
    check("脏输入扫荡不抛异常且可序列化", not raised, raised[:3])

    if verbose:
        print(f"[selftest] passed={passed} failed={len(failures)}")
    return not failures


__all__ = [
    "MODULE",
    "SCHEMA",
    "PLATFORMS",
    "LAUNCH_KINDS",
    "CORE_ENTRIES",
    "LIFECYCLE_ENTRIES",
    "ALL_ENTRIES",
    "ENTRY_NAMES",
    "REQUIREMENTS",
    "DEFAULT_WHITELIST",
    "DEFAULT_OPTIONS",
    "FAILURE_CATALOG",
    "ptl_scheme_register",
    "ptl_drag_args",
    "ptl_quote_path",
    "ptl_single_forward",
    "ptl_whitelist",
    "ptl_friendly_fail",
    "load_protocol",
    "build_protocol",
    "render_protocol",
    "validate_protocol",
    "metrics_protocol",
    "audit_protocol",
    "fallback_protocol",
    "determinism_protocol",
    "replay_protocol",
    "run_selftest",
]


if __name__ == "__main__":
    sys.exit(0 if run_selftest() else 1)
