# pairwise-protocol-launch-args

## 领域

应用开发

## 主题

协议唤起与命令行参数

## 说明

唤起按注册、路径按引号、参数按白名单。

## 目录

- `desktop/__init__.py`
- `desktop/protocol.py`：15 个待实现函数，当前全部抛出 `NotImplementedError`
- `tests/test_protocol.py`：15 个参数化用例
- `conftest.py`：把仓库根目录加入 `sys.path`

## 运行

```bash
python -m pytest -q
```

初始状态：15 个用例全部失败。
