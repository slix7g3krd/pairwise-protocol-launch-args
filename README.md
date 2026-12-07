# pairwise-protocol-launch-args

## 领域

应用开发

## 主题

协议唤起与命令行参数

## 说明

唤起按注册、路径按引号、参数按白名单、实例按单例、失败按友好提示。

### 六个故障与修复落点（`desktop/protocol.py`）

| 线上故障 | 修复机制 | 入口 |
| --- | --- | --- |
| 网页点“打开客户端”，应用启动了但没打开对应文件 | 注册 `x-scheme-handler/<scheme>`，处理器命令行同时带可执行文件与 URL 占位符（`%u` / `%1`）；缺占位符会被补全并标记 | `ptl_scheme_register` |
| 文件拖到桌面快捷方式，只启动了空白窗口 | 位置参数识别为待打开文件（拖放/快捷方式模式），逐个产生打开目标；没有文件时给出补全提示 | `ptl_drag_args` |
| 命令行传入带空格路径，提示文件不存在 | 按 CommandLineToArgvW 规则整体引用，反向解析逐项还原，空格不再截断路径 | `ptl_quote_path` |
| 应用运行时再通过链接唤起，起了第二个进程 | 主实例锁已存在时只把参数转发给主实例并退出，进程数恒为 1 | `ptl_single_forward` |
| 传了未知参数，应用直接崩溃 | 参数白名单校验：未知选项/缺值/非法取值/内联赋值结构化记录，绝不抛异常 | `ptl_whitelist` |
| 失败时只有堆栈或静默 | 错误码/异常映射为用户可读标题、说明与下一步动作，不泄露堆栈 | `ptl_friendly_fail` |

### 基础设施入口

`load` / `build` / `render` / `validate` / `metrics` / `audit` / `fallback` /
`determinism` / `replay` 九个函数覆盖规格加载（字典或 JSON 文件）、运行时
构建、渲染描述、结构校验、指标统计、审计日志、兜底路由、确定性摘要与
事件回放（协议链接、拖放、二次唤起转发、失败提示串成一条端到端流程）。

### 调用约定

- 富调用（`ptl_quote_path("/home/a b.txt")`）返回该步骤的真实结果；
- 契约调用 `fn(1)` / `fn()` / `fn(None)` 返回 canonical 自检报告
  （`ok=True`、`fix_verified=True`、`checks` 逐条证据）；
- 所有入口对任意脏输入都不抛异常，返回值均可 `json.dumps`。

## 目录

- `desktop/__init__.py`
- `desktop/protocol.py`：协议唤起与命令行参数引擎 + 15 个对外入口
- `tests/test_protocol.py`：15 个参数化契约用例
- `tests/test_fixes.py`：六个故障修复的行为用例 + 管线/端到端用例
- `conftest.py`：把仓库根目录加入 `sys.path`

## 运行

```bash
python -m pytest -q
python -I desktop/protocol.py     # 模块自检
```

全部 41 个用例通过，模块自检 18 项全部通过。
