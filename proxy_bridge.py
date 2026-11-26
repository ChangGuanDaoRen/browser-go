# -*- coding: utf-8 -*-
"""proxy_bridge.py - 让 browser-agent 的授权卡能开关 go 内核的一次性桥。

调用方：browser-agent/agent-control/services.json 里的 `go-proxy` 服务。
授权校验不在本脚本——由 agent-control 的 service_ctl.py / daemon.py 用 grant.json
验卡（卡绑定调试浏览器窗口的 CDP 会话 UUID，窗口一关就失效）。本脚本只是一条第 3 方
命令，跑完即退出，不监听端口、不签发授权、不常驻。

原理：两个调试浏览器启动时都固定加载 http://127.0.0.1:8767/proxy.pac，PAC 对国外
域名返回 "PROXY 127.0.0.1:17890; DIRECT"。所以 17890 上有内核 = 走代理，没有 =
DIRECT 兜底。起/停这一个内核，就是 Agent 的「是否代理」开关，不需要打开 go 面板。

刻意不做的三件事（避免与 go 面板抢状态）：
  * 不改 HKCU 系统代理（ProxyEnable / AutoConfigURL）；
  * 不拉起、不回收 proxy.objects 里的浏览器对象；
  * 不改 proxy.active_objects / proxy.scope（面板上的高亮选择）。

安全：只输出 preset id / pid / 端口等元信息，绝不打印或记录节点字段。

用法：
  pythonw proxy_bridge.py start
  python  proxy_bridge.py stop
  python  proxy_bridge.py status
"""
from __future__ import annotations

import json
import socket
import sys
from pathlib import Path

try:
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
except Exception:
    pass

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import core  # noqa: E402


def port_up(port):
    s = socket.socket()
    s.settimeout(0.4)
    try:
        s.connect(("127.0.0.1", int(port)))
        return True
    except Exception:
        return False
    finally:
        s.close()


def out(payload, code=0):
    print(json.dumps(payload, ensure_ascii=False))
    return code


def cmd_start():
    C = core.Core()
    port = int((C.config.get("proxy") or {}).get("unified_port") or 17890)
    if port_up(port):
        return out({"ok": True, "state": "already-running", "port": port,
                    "detail": "17890 已在监听（可能由 go 面板启动），不重复启动、不接管"})
    r = C.agent_start()
    if not r.get("ok"):
        return out({"ok": False, "error": r.get("error")}, 1)
    return out({"ok": True, "state": "started", "port": r.get("port"),
                "pid": r.get("pid"), "preset": C.st.get("kernel_preset")})


def cmd_stop():
    marker = core.RUNTIME / "agent-bridge.json"
    pid = None
    try:
        pid = json.loads(marker.read_text(encoding="utf-8")).get("pid")
    except Exception:
        pass
    C = core.Core()
    return out(C.agent_stop(expect_pid=pid))


def cmd_status():
    C = core.Core()
    port = int((C.config.get("proxy") or {}).get("unified_port") or 17890)
    kpid = C.st.get("kernel_pid")
    marker = core.RUNTIME / "agent-bridge.json"
    owned = None
    try:
        owned = json.loads(marker.read_text(encoding="utf-8")).get("pid")
    except Exception:
        pass
    return out({
        "ok": True,
        "port": port,
        "port_open": port_up(port),
        "kernel_pid": kpid,
        "kernel_alive": bool(kpid) and core.proc_info(kpid)[1],
        "bridge_owned_pid": owned,
        "preset": C.st.get("kernel_preset"),
        "system_proxy_modified": bool(C.st.get("system_proxy_modified")),
        "active_objects": C.config.get("proxy", {}).get("active_objects") or [],
    })


def main():
    cmd = (sys.argv[1] if len(sys.argv) > 1 else "status").lower()
    if cmd == "start":
        return cmd_start()
    if cmd == "stop":
        return cmd_stop()
    if cmd == "status":
        return cmd_status()
    return out({"ok": False, "error": "用法: proxy_bridge.py start|stop|status"}, 2)


if __name__ == "__main__":
    sys.exit(main())
