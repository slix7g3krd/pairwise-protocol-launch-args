"""六个线上故障修复的行为测试，与 tests/test_protocol.py 的契约测试并存。

六个故障对应工单给出的六个场景：

1. 网页点“打开客户端”，应用启动但没打开对应文件 -> 协议注册缺 URL 占位符。
2. 文件拖到桌面快捷方式，应用只启动空白窗口 -> 位置参数没被当成待打开文件。
3. 命令行传入带空格路径，应用提示文件不存在 -> 路径没按引号整体处理。
4. 应用运行时再通过链接唤起，起了第二个进程 -> 缺单实例转发。
5. 传未知参数，应用直接崩溃 -> 缺参数白名单校验。
6. 失败没有可读提示 -> 缺友好失败映射。

运行：python -m pytest -q
"""

import json

from desktop import protocol as mod


# -- 1. 唤起按协议注册 ---------------------------------------------------------


def test_scheme_registration_carries_url_placeholder_after_executable():
    spec = {"scheme": "myapp", "executable": "/opt/myapp/bin/myapp"}
    reg = mod.ptl_scheme_register(spec)

    assert reg["registered"] is True
    assert reg["mime"] == "x-scheme-handler/myapp"
    assert reg["has_executable"] and reg["has_placeholder"]
    assert reg["placeholder_after_executable"]
    # 这一条正是“只拉起应用、不打开文件”的根因。
    argv = reg["command_argv"]
    assert argv[0] == "/opt/myapp/bin/myapp"
    assert "%u" in argv[-1]


def test_registration_without_placeholder_is_flagged_and_fixed():
    reg = mod.ptl_scheme_register(
        {"scheme": "myapp", "executable": "/usr/bin/myapp", "args_template": "--silent"}
    )

    assert reg["registered"] is True
    codes = {issue["code"] for issue in reg["issues"]}
    assert "missing_placeholder" in codes
    assert "%" in reg["args_template"]


def test_registration_platform_handlers_match_os():
    linux = mod.ptl_scheme_register({"scheme": "myapp", "executable": "/usr/bin/myapp",
                                     "platform": "linux"})
    windows = mod.ptl_scheme_register({"scheme": "myapp", "executable": r"C:\App\app.exe",
                                       "platform": "windows", "args_template": '"%1"'})
    macos = mod.ptl_scheme_register({"scheme": "myapp", "executable": "/Applications/App.app",
                                     "platform": "macos"})

    assert linux["handler"]["desktop_file"] == "myapp.desktop"
    assert windows["handler"]["registry_key"] == (
        r"HKEY_CLASSES_ROOT\myapp\shell\open\command"
    )
    assert macos["handler"]["bundle_url_type"]["CFBundleURLSchemes"] == ["myapp"]


def test_reserved_and_invalid_schemes_are_rejected():
    reserved = mod.ptl_scheme_register({"scheme": "https", "executable": "/usr/bin/app"})
    invalid = mod.ptl_scheme_register({"scheme": "no space allowed",
                                       "executable": "/usr/bin/app"})

    assert reserved["registered"] is False
    assert any(issue["code"] == "reserved_scheme" for issue in reserved["issues"])
    assert invalid["registered"] is False
    assert any(issue["code"] == "invalid_scheme" for issue in invalid["issues"])


# -- 2. 拖放按参数解析 ---------------------------------------------------------


def test_dropped_files_become_open_targets_not_blank_window():
    result = mod.ptl_drag_args({"mode": "drop", "items": ["/home/u/My Report.pdf"]})

    assert result["blank_window"] is False
    assert result["open_count"] == 1
    assert result["will_open"] == ["/home/u/My Report.pdf"]


def test_multiple_dropped_files_are_all_kept():
    result = mod.ptl_drag_args(["/home/u/a.txt", "/home/u/Dir Name/b.txt"])

    assert result["open_count"] == 2
    assert result["files"] == ["/home/u/a.txt", "/home/u/Dir Name/b.txt"]


def test_shortcut_with_no_file_is_reported_with_fix_hint():
    result = mod.ptl_drag_args({"mode": "drop", "items": []})

    assert result["blank_window"] is True
    issue = next(i for i in result["issues"] if i["code"] == "no_file_arguments")
    assert issue["fixed"] is True


def test_unknown_flag_does_not_block_file_opening():
    result = mod.ptl_drag_args({"argv": ["--explode", "/home/u/a.txt"]})

    assert result["files"] == ["/home/u/a.txt"]
    assert result["unknown_options"] == ["--explode"]
    assert result["blank_window"] is False


def test_scheme_url_path_is_decoded_as_open_target():
    result = mod.ptl_drag_args({"mode": "url",
                                "url": "myapp://open?path=/home/u/My%20Report.pdf"})

    assert result["open_count"] == 1
    assert result["will_open"] == ["/home/u/My Report.pdf"]


# -- 3. 路径按引号处理 ---------------------------------------------------------


def test_path_with_space_roundtrips_through_quoting():
    result = mod.ptl_quote_path("/home/u/My Report (final).pdf")

    assert result["roundtrip"] is True
    assert result["quoted"] == ['"/home/u/My Report (final).pdf"']
    assert result["reparsed"] == ["/home/u/My Report (final).pdf"]


def test_embedded_quotes_and_trailing_backslash_survive():
    paths = ['/home/u/quote "x".txt', "/home/u/dir ending in slash\\",
             r"C:\Program Files\My App\f.txt"]
    result = mod.ptl_quote_path(paths)

    assert result["roundtrip"] is True
    assert result["reparsed"] == paths
    assert all(item["roundtrip"] for item in result["items"])


def test_plain_path_is_not_needlessly_quoted_and_empty_is_quoted():
    result = mod.ptl_quote_path(["/home/u/plain.txt", ""])

    assert result["quoted"][0] == "/home/u/plain.txt"
    assert result["quoted"][1] == '""'
    assert result["reparsed"] == ["/home/u/plain.txt", ""]


def test_cli_path_is_split_on_quotes_not_spaces():
    args = mod.ptl_drag_args('"/home/u/My Report.pdf" --new-window')

    assert args["files"] == ["/home/u/My Report.pdf"]
    assert args["options"]["--new-window"] is True


# -- 4. 实例按单例转发 ---------------------------------------------------------


def test_first_launch_starts_single_instance():
    result = mod.ptl_single_forward({"running": False, "argv": ["/home/u/a.txt"]})

    assert result["action"] == "started"
    assert result["instance_count"] == 1
    assert result["secondary_processes"] == 0


def test_second_launch_forwards_and_spawns_no_process():
    result = mod.ptl_single_forward({"running": True, "primary": "pid-7001",
                                     "argv": ["/home/u/My Report.pdf"]})

    assert result["action"] == "forwarded"
    assert result["forwarded"] is True
    assert result["secondary_processes"] == 0
    assert result["delivered_to"] == "pid-7001"
    assert result["forwarded_argv"] == ["/home/u/My Report.pdf"]


def test_runtime_stays_single_instance_across_repeated_wakes():
    runtime = mod.build_protocol({"scheme": "myapp", "executable": "/usr/bin/myapp"})
    mod.ptl_single_forward(runtime, running=False, argv=["a.txt"])
    mod.ptl_single_forward(runtime)
    mod.ptl_single_forward(runtime)

    assert runtime["state"]["instance_count"] == 1
    assert runtime["state"]["launch_count"] == 1
    assert runtime["state"]["forwarded_count"] == 2


# -- 5. 参数按白名单校验 ---------------------------------------------------------


def test_whitelisted_option_and_value_are_accepted():
    result = mod.ptl_whitelist(["--open", "--profile", "work", "/home/u/a.txt"])

    assert result["ok"] is True
    assert result["options"]["--open"] is True
    assert result["options"]["--profile"] == "work"
    assert result["positionals"] == ["/home/u/a.txt"]


def test_unknown_option_is_rejected_structurally_not_crashed():
    result = mod.ptl_whitelist(["--explode", "/home/u/a.txt"])

    assert result["ok"] is False
    assert result["rejected"][0]["code"] == "unknown_option"
    assert result["positionals"] == ["/home/u/a.txt"]


def test_missing_value_and_invalid_choice_are_reported():
    missing = mod.ptl_whitelist(["--profile"])
    bad_choice = mod.ptl_whitelist(["--log-level", "verbose"])
    bad_form = mod.ptl_whitelist(["--new-window=1"])

    assert any(i["code"] == "missing_value" for i in missing["issues"])
    assert any(i["code"] == "invalid_choice" for i in bad_choice["issues"])
    assert any(i["code"] == "unexpected_value" for i in bad_form["issues"])
    # 出错时全部仍返回结构完整的结果，没有异常。
    for result in (missing, bad_choice, bad_form):
        json.dumps(result, ensure_ascii=False)


# -- 6. 失败按友好提示 ---------------------------------------------------------


def test_known_error_becomes_readable_message_with_next_step():
    result = mod.ptl_friendly_fail({"code": "path_not_found",
                                     "path": "/home/u/My File.txt"})

    assert result["friendly"] is True
    assert result["title"] and result["message"] and result["hint"]
    assert result["actions"] and result["next_step"] == result["actions"][0]
    assert "My File.txt" in result["message"]


def test_real_exception_maps_to_code_without_stack_trace():
    exc = FileNotFoundError(2, "No such file or directory", "/home/u/missing.txt")
    result = mod.ptl_friendly_fail(exc)

    assert result["code"] == "path_not_found"
    assert result["stack_trace"] is None
    assert "Traceback" not in json.dumps(result, default=str)


def test_unknown_error_falls_back_to_generic_prompt():
    result = mod.ptl_friendly_fail("made_up_error_code")

    assert result["code"] == "internal"
    assert result["known"] is False
    assert result["title"]


# -- 管线与端到端 -------------------------------------------------------------


def test_replay_opens_url_and_forwards_second_wake():
    runtime = mod.build_protocol({"scheme": "myapp", "executable": "/usr/bin/myapp"})
    replay = mod.replay_protocol(runtime, [
        {"type": "launch", "mode": "url", "url": "myapp://open?path=/home/u/My%20File.txt"},
        {"type": "launch", "mode": "drop", "items": ["/home/u/b.txt"]},
    ])

    assert replay["events"][0]["opened"] == ["/home/u/My File.txt"]
    assert replay["events"][1]["type"] == "second_instance"
    assert replay["events"][1]["forwarded"] is True
    assert replay["events"][1]["argv"] == ["/home/u/b.txt"]
    assert replay["instance_count"] == 1
    assert replay["open_count"] == 1


def test_snapshot_and_determinism_are_stable():
    runtime = mod.build_protocol({"scheme": "myapp", "executable": "/usr/bin/myapp"})
    first = mod.determinism_protocol(runtime)
    second = mod.determinism_protocol(mod.build_protocol(
        {"scheme": "myapp", "executable": "/usr/bin/myapp"}))

    assert first["deterministic"] is True
    assert len(first["digest"]) == 64
    assert first["digest"] == second["digest"]


def test_validate_rejects_bad_spec_and_accepts_canonical():
    good = mod.validate_protocol({"scheme": "myapp", "executable": "/usr/bin/myapp",
                                  "args_template": "%u"})
    bad = mod.validate_protocol({"scheme": "https", "executable": "",
                                 "state": {"instance_count": 2}})

    assert good["ok"] is True
    assert bad["ok"] is False
    codes = {issue["code"] for issue in bad["issues"]}
    assert {"reserved_scheme", "invalid_executable", "multiple_instances"} <= codes


def test_all_entries_tolerate_dirty_input():
    dirty = [None, "junk", [1, 2], {"x": object()}, True, 3.5, -1, ()]
    for name in mod.ALL_ENTRIES:
        fn = getattr(mod, name)
        for payload in dirty:
            json.dumps(fn(payload), ensure_ascii=False, default=str)
