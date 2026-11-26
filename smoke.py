#!/usr/bin/env python3
"""smoke.py — browser-go 冒烟检查（只读，不改任何配置/进程）

用途：重构前的安全网。每次改代码后跑一遍，确认对外行为没坏。
    python smoke.py
退出码：0 全过；1 有 FAIL。

检查项：
  1. 源码可编译（py_compile）
  2. config.json 结构与端口
  3. state.json 与内核进程一致性
  4. PAC 服务内容（8767）
  5. 面板 API（8801）
  6. 统一端口（17890）是否在听
"""
from __future__ import annotations

import json
import py_compile
import socket
import sys
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
UNIFIED = 17890
PAC_PORT = 8767
PANEL_PORT = 8801

results: list[tuple[bool, str]] = []


def ok(cond: bool, msg: str, detail: str = "") -> None:
    results.append((bool(cond), msg + (f" — {detail}" if detail and not cond else "")))


def read_json(p: Path):
    return json.loads(p.read_text(encoding="utf-8-sig"))


def main() -> int:
    # 1) 编译
    for f in ("core.py", "server.py", "nodes.py", "recover.py", "proxy_bridge.py"):
        p = HERE / f
        if not p.is_file():
            ok(False, f"缺少 {f}")
            continue
        try:
            py_compile.compile(str(p), doraise=True)
            ok(True, f"编译 {f}")
        except Exception as e:  # noqa: BLE001
            ok(False, f"编译 {f}", str(e))

    # 1b) PAC 资产
    add = ok
    add((HERE / "pac.py").is_file(), "pac.py 存在")
    add((HERE / "pac.template.js").is_file(), "pac.template.js 存在")
    if (HERE / "pac.py").is_file():
        try:
            py_compile.compile(str(HERE / "pac.py"), doraise=True)
            add(True, "编译 pac.py")
        except Exception as e:  # noqa: BLE001
            add(False, "编译 pac.py", str(e))

    # 2) 配置
    try:
        cfg = read_json(HERE / "config.json")
        kernels = cfg.get("kernels", [])
        ids = {k.get("id") for k in kernels}
        ok(len(kernels) >= 5, "config.kernels 数量", f"实际 {len(kernels)}")
        ok(cfg.get("proxy", {}).get("unified_port") == UNIFIED, "统一端口 = 17890")
        tmpl = cfg.get("templates", [])
        bad = [t.get("preset_id") for t in tmpl if t.get("preset_id") not in ids]
        ok(not bad, "templates 的 preset_id 都能对上 kernels", str(bad))
        ok(all(k.get("exe") for k in kernels), "每个内核都有 exe")
    except Exception as e:  # noqa: BLE001
        ok(False, "读取 config.json", str(e))

    # 3) 状态
    try:
        st = read_json(HERE / "runtime" / "state.json")
        pid = st.get("kernel_pid")
        if pid:
            alive = False
            try:
                import ctypes

                h = ctypes.windll.kernel32.OpenProcess(0x1000, False, int(pid))
                if h:
                    code = ctypes.c_ulong()
                    ctypes.windll.kernel32.GetExitCodeProcess(h, ctypes.byref(code))
                    ctypes.windll.kernel32.CloseHandle(h)
                    alive = code.value == 259  # STILL_ACTIVE
            except Exception:  # noqa: BLE001
                alive = False
            ok(alive, f"state.kernel_pid={pid} 对应进程存活")
        else:
            ok(True, "state.kernel_pid 为空（内核未启动，正常）")
        if "system_proxy_modified" not in st:
            ok(False, "state 缺 system_proxy_modified 标志")
        else:
            ok(True, "state.system_proxy_modified 存在")
    except Exception as e:  # noqa: BLE001
        ok(False, "读取 runtime/state.json", str(e))

    # 4) PAC
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{PAC_PORT}/proxy.pac", timeout=5) as r:
            body = r.read().decode("utf-8", "replace")
        ok(r.status == 200, "PAC 8767 返回 200")
        ok(f"PROXY 127.0.0.1:{UNIFIED}" in body, "PAC 含统一端口 17890")
        ok("FindProxyForURL" in body, "PAC 含 FindProxyForURL")
    except Exception as e:  # noqa: BLE001
        ok(False, "PAC 服务（8767）", str(e))

    # 5) 面板
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{PANEL_PORT}/api/state", timeout=5) as r:
            data = json.loads(r.read().decode("utf-8"))
        ok(data.get("ok") is True, "面板 /api/state ok=true")
        ok("state" in data and "preset" in data["state"], "面板返回 state.preset")
    except Exception as e:  # noqa: BLE001
        ok(False, "面板 8801", str(e))

    # 6) 统一端口（内核没启动时跳过，不算失败）
    kernel_expected = False
    try:
        kernel_expected = bool(read_json(HERE / "runtime" / "state.json").get("kernel_pid"))
    except Exception:  # noqa: BLE001
        pass
    if not kernel_expected:
        print("SKIP  17890（内核未启动，按设计不检查）")
    else:
        s = socket.socket()
        s.settimeout(1.5)
        try:
            s.connect(("127.0.0.1", UNIFIED))
            ok(True, "17890 可连接")
        except Exception:  # noqa: BLE001
            ok(False, "17890 不可连接（内核在跑但端口不通）")
        finally:
            s.close()

    # 汇总
    fails = [m for good, m in results if not good]
    for good, m in results:
        print(("PASS  " if good else "FAIL  ") + m)
    print(f"\n{len(results) - len(fails)} PASS / {len(fails)} FAIL")
    return 0 if not fails else 1


if __name__ == "__main__":
    sys.exit(main())
