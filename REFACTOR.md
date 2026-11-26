# 重构记录（2026-11-26）

## 四刀都做了什么

| 刀 | 内容 | 落点 |
|---|---|---|
| 1 结构 | 端口改写的纯函数抽到 `lib/ports.py`，core 只做委托 | `lib/ports.py`、`core.py` 减 110 行 |
| 2 缺陷 | 见下表 6 条 | `core.py` |
| 3 去重 | `_rewrite_yaml_ports` / `_rewrite_json_ports` 合并为 `rewrite_ports()` 自动识别格式；`_make_port_copy` 不再按扩展名分支 | `lib/ports.py`、`core.py` |
| 4 状态 | `_validate_state()` 在 `_load_state` 末尾修类型/补默认值；`_cleanup_runtime()` 清过期临时文件 | `core.py` |

## 第 2 刀修掉的 6 个缺陷

| # | 原问题 | 现在 |
|---|---|---|
| 1 | `proxy_original` 缺 `autoconfig` 默认值，restore 可能写成 DeleteValue | 默认值与校验都补齐 `autoconfig` |
| 2 | `atexit` + `finally` 双跑 `shutdown`（多写一份快照） | `shutdown` 加 `_shutdown_done` 幂等闸 |
| 3 | `save_config` 每次落盘都复制快照，只有 `commit` 会裁剪 | 落盘后立即 `_trim_snapshots()` |
| 4 | `_mark_source` 直写 `config.json`，无备份 | 写前复制 `config.json.bak` |
| 5 | `start` 反复 `open(KERNEL_LOG,"ab")` 泄漏句柄 | 先关旧句柄；`kernel.log` 超 20 MB 滚动；`panel.log` 超 5 MB 滚动 |
| 6 | `staging/` 与 `run/` 残留不清理 | 启动时清 staging>1 天、run>3 天（保留当前 `run_copy`） |

## 第 3 刀顺带修掉的真 bug

`_set_port_by_path` 在 YAML 上遇到**纯数字**端口（`port: 1080`）时改不动——正则取出来是字符串 `"1080"`，
旧逻辑只认 `host:port` 形式。测试 `test_yaml_flat` 抓到了它，已修（纯数字直接替换）。

## 验证

```
python -m unittest discover -s tests -v   → 14 passed
python smoke.py                            → 19 PASS / 0 FAIL
面板重启（旧 pid 9952 → 新进程）           → 8801 /api/state 200，HKCU 未被改动
启动清理                                    → runtime/run 由多次残留降为 4 个近期副本；staging 清零
```

## 还没做（留给后续）

- `Core` 类仍是 2543 行的大类，未按 `kernel / update / browserobj / probe` 拆成独立模块。
- `state.json` 只是"校验 + 自愈"，还不是显式状态机。
- 真实启停内核 3 次、换内核 2 次的验收没做（需要动系统代理，得先问用户）。

## 追加修复（发布前）

- **面板可重复启动**：`HTTPServer` 默认 `allow_reuse_address`，Windows 上同一端口能绑定两次，
  导致两个面板各持一份状态。`server.py` 启动前先探测端口，已被占用就直接退出。
  （发现原因：发布时看到 8801 上有两个 pid 在听。）
