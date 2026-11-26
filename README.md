# proxy（原 browser-go）

Windows 上用的本地代理管理器：一个面板管多个代理内核（clash-meta / sing-box / xray / hysteria / naive / juicity / mieru…），
统一出口端口、统一系统代理、统一 PAC 分流。纯 Python 标准库，无第三方依赖。

## 它解决什么问题

- **多内核切换**：11 个预设，换内核不用改浏览器、不用改系统代理。
- **统一端口**：所有内核都监听 `127.0.0.1:17890`，客户端只认这一个端口。
- **PAC 分流**：国内域名直连、其余走统一端口；系统代理写成 `AutoConfigURL`，不劫持全局。
- **两阶段拉配置**：从源站拉模板 → 预览 → 确认落盘（写入前自动备份 + 快照）。
- **系统代理可还原**：改之前记住原值，停止时逐字段还原；有幂等标志，不会漏还原。
- **开机自恢复**：`recover.py` 依次拉起 PAC、面板、内核，再做出网自检（可选，需自己建快捷方式/计划任务）。

## 快速开始

```bat
:: 依赖：Python 3.10+（只用标准库）
python server.py
```

浏览器打开 <http://127.0.0.1:8801/>。

- 面板只监听回环地址，`allow_lan` 默认关闭。
- 内核二进制放 `kernels/<id>/`，配置放 `kernels/<id>/config.*`；`config.json` 里的路径一律相对本目录。
- PAC 服务由 `pac.py` 提供（`127.0.0.1:8767`），内容固定指向统一端口。

## 目录

| 路径 | 作用 |
|---|---|
| `server.py` | HTTP 服务（静态资源 + `/api/*` + action 白名单） |
| `core.py` | 业务门面（配置、状态、内核、系统代理、更新、浏览器对象） |
| `lib/ports.py` | 端口改写的纯函数（可单测） |
| `pac.py` + `pac.template.js` | 分流 PAC 服务与域名表 |
| `nodes.py` | 订阅/分享链接 → sing-box 配置（节点池，可选） |
| `recover.py` | 开机/崩溃后的自恢复 |
| `panel.html` + `static/` | 前端 |
| `tests/` | 纯函数单测 |
| `smoke.py` | 冒烟检查（对外行为） |

## 测试

```bat
python -m unittest discover -s tests -v
python smoke.py
```

## 安全

- 节点凭据只存在 `runtime/pools/nodes.json` 与 `kernels/*/config.*`，**不入库**。
- 日志只记动作与来源标识，不写 URL 原文与凭据。
- 面板只绑定回环；未实现 TUN 模式，`tun_enabled` 会被拒绝。
- 端口被占用时只报错，**不杀任何进程**。

## 许可

MIT，见 `LICENSE`。

## 验收脚本

`tests/accept_cycle.py` 会真实启停内核 3 次、切换内核 2 次，并在结束时还原系统代理。
运行前确保面板在 8801，且你接受这几秒断外网：

```bat
python tests/accept_cycle.py
```
