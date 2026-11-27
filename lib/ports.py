""" ports.py — 端口改写的纯函数（无副作用，可单测）

这里只做文本/JSON 的端口替换，不碰文件、不碰进程。
core.py 的 _rewrite_* / _set_port_by_path / _replace_port_in_value 都委托到这里。
"""
from __future__ import annotations

import json
import re

# 只改「本地监听」键。裸 port 在 outbound 里常是远端服务器端口，改了会破坏节点。
YAML_PORT_RE = re.compile(
    r"^(\s*(?:mixed-port|socks-port|http-port|redir-port|tproxy-port|listen-port|listen_port)\s*:\s*)(\d+)(\s*)$",
    re.IGNORECASE | re.MULTILINE,
)
JSON_TOP_PORT_KEYS = ("mixed-port", "socks-port", "http-port", "listen-port")
JSON_INBOUND_PORT_KEYS = ("port", "listen_port")
# 本地监听值常见的两种写法：整数端口，或 host:port / scheme://host:port 字符串。
PORT_IN_VALUE_RE = re.compile(r""":(\d{2,5})(\s*["']?\s*)$""")


def replace_port_in_value(v, port):
    """把本地监听值里的端口换成统一端口；不认识的值返回 None。"""
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        return port
    if isinstance(v, str):
        # YAML 里取出来的是字符串：纯数字（port: 1080）也要能改
        if v.strip().isdigit():
            return str(port)
        m = PORT_IN_VALUE_RE.search(v)
        if not m:
            return None
        return v[: m.start(1)] + str(port) + v[m.end(1):]
    return None


def set_port_by_path(text, dotted, port):
    """按点分路径改本地监听端口，兼容 JSON 与 YAML，返回 (新文本, 变更说明)。"""
    keys = dotted.split(".")
    last = keys[-1]
    try:
        obj = json.loads(text)
    except Exception:
        obj = None
    if obj is not None:
        node = obj
        for k in keys[:-1]:
            if isinstance(node, list):
                node = node[int(k)]
            elif isinstance(node, dict):
                node = node[k if k in node else int(k)]
            else:
                raise KeyError(k)
        idx = int(last) if isinstance(node, list) else last
        old = node[idx]
        new = replace_port_in_value(old, port)
        if new is None:
            raise ValueError(f"值不是可识别的本地端口（{type(old).__name__}）")
        node[idx] = new
        m = PORT_IN_VALUE_RE.search(old) if isinstance(old, str) else None
        old_port = m.group(1) if m else str(old)
        return json.dumps(obj, ensure_ascii=False, indent=2), [f"{dotted}: {old_port} -> {port}"]
    pat = re.compile(r"^(\s*(?:-\s*)?" + re.escape(last) + r"\s*:\s*)([^\r\n]*)", re.MULTILINE)
    m = pat.search(text)
    if not m:
        return text, []
    new = replace_port_in_value(m.group(2), port)
    if new is None:
        return text, []
    oldp = PORT_IN_VALUE_RE.search(m.group(2))
    return (
        text[: m.start(2)] + new + text[m.end(2):],
        [f"{last}: {oldp.group(1) if oldp else '?'} -> {port}"],
    )


def rewrite_yaml_ports(text, port):
    changes = []

    def repl(m):
        changes.append(f"{m.group(1).strip()}{m.group(2)} -> {port}")
        return m.group(1) + str(port) + m.group(3)

    return YAML_PORT_RE.sub(repl, text), changes


def rewrite_json_ports(text, port):
    try:
        obj = json.loads(text)
    except Exception:
        return text, []
    changes = []
    if isinstance(obj, dict):
        for key in JSON_TOP_PORT_KEYS:
            if isinstance(obj.get(key), int):
                obj[key] = port
                changes.append(f"{key} -> {port}")
        ibs = obj.get("inbounds") or []
        # 同一时刻一个端口只能被一个入站占用：选中一个入站改成统一端口，
        # 其它入站**保留**，只把原本与它撞端口的那几个挪到相邻空闲端口。
        # （旧版直接删掉多余入站，会破坏本来就允许多入站的内核配置。）
        target = None
        for ib in ibs:
            if isinstance(ib, dict) and str(ib.get("protocol") or ib.get("type") or "").lower() in ("mixed", "http"):
                target = ib
                break
        if target is None:
            for ib in ibs:
                if isinstance(ib, dict):
                    target = ib
                    break
        if target is not None:
            old_port = target.get("port") if isinstance(target.get("port"), int) else None
            for key in JSON_INBOUND_PORT_KEYS:
                if isinstance(target.get(key), int):
                    target[key] = port
                    changes.append(f"inbounds.{key} -> {port}")
            used = {port}
            for ib in ibs:
                if ib is target or not isinstance(ib, dict):
                    continue
                p = ib.get("port")
                if not isinstance(p, int):
                    continue
                if p == port or (old_port is not None and p == old_port):
                    newp = p + 1
                    while newp in used:
                        newp += 1
                    ib["port"] = newp
                    used.add(newp)
                    proto = ib.get("protocol") or ib.get("type") or "?"
                    changes.append(f"inbounds 端口冲突挪位 {proto}@{p} -> {newp}（保留该入站）")
    if not changes:
        return text, []
    return json.dumps(obj, ensure_ascii=False, indent=2), changes


def rewrite_ports(text, port):
    """自动判断 JSON/YAML 后改写，返回 (新文本, 变更说明)。"""
    stripped = text.lstrip()
    if stripped.startswith("{") or stripped.startswith("["):
        return rewrite_json_ports(text, port)
    return rewrite_yaml_ports(text, port)
