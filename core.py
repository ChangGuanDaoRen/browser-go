"""go 控制面板的控制内核：进程、端口、配置事务、系统代理、快照。

只依赖 Python 3.13 标准库。所有写入都限制在本文件所在目录内。
用户原始配置文件只读，永不修改；启动时只在 runtime\\run\\ 生成改了端口的副本。
"""
from __future__ import annotations

import ctypes
import difflib
import hashlib
import json
import os
import re
import secrets
import shlex
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import deque
from ctypes import wintypes
from pathlib import Path

HERE = Path(__file__).resolve().parent
CONFIG_PATH = HERE / "config.json"
RUNTIME = HERE / "runtime"
ACTIVE = RUNTIME / "active"
RUN = RUNTIME / "run"
STAGING = RUNTIME / "staging"
SNAPSHOTS = RUNTIME / "snapshots"
STATE_PATH = RUNTIME / "state.json"
LOG_PATH = RUNTIME / "panel.log"
KERNEL_LOG = RUNTIME / "kernel.log"
# PAC 服务由本仓库自带（pac.py），不再依赖调试浏览器的目录。


def pythonw():
    """无窗口解释器：优先当前解释器旁的 pythonw.exe，没有就退回当前解释器。"""
    exe = Path(sys.executable)
    w = exe.with_name("pythonw.exe")
    return str(w if w.is_file() else exe)


# 搬家前的旧项目根（只用于把遗留的绝对路径映射到当前位置）。
_LEGACY_ROOTS = (
    ("d:\\browser\\browser-go", HERE),
)


def relocate_path(p):
    """把旧项目根下的绝对路径映射到当前目录；其它路径（用户自己的 exe）原样返回。"""
    s = str(p or "")
    low = s.lower()
    for old, new in _LEGACY_ROOTS:
        if low == old or low.startswith(old + "\\"):
            return str(new) + s[len(old):]
    return s


def resolve_path(p, base=None):
    """把配置里的路径解析成绝对路径。

    相对路径按 base（默认本目录）展开，绝对路径原样返回；旧项目根下的
    绝对路径先归位。config.json 里统一写 `kernels\\xray\\xray.exe` 这类
    相对路径，项目整体搬目录后仍然有效。
    """
    s = str(p or "").strip().strip('"').strip("'")
    if not s:
        return ""
    s = relocate_path(s)
    q = Path(os.path.expandvars(os.path.expanduser(s)))
    if q.is_absolute():
        return str(q)
    return str((base or HERE) / q)


# 节点池（阶段 4）：nodes.py 与本文件同目录，只用到它的纯标准库函数；
# 导入失败只影响「节点管理」页，内核 / 代理对象等既有功能不受影响。
try:
    import nodes as node_pool
except Exception as _exc:  # noqa: BLE001 - 缺文件 / 语法错都在这里降级
    node_pool = None
    _NODES_IMPORT_ERROR = f"{type(_exc).__name__}: {_exc}"

CREATE_NEW_PROCESS_GROUP = 0x00000200
CREATE_NO_WINDOW = 0x08000000
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
STILL_ACTIVE = 259
PROXY_KEY = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"

# 客户端分流 PAC：所有走系统代理 / 面板启动的浏览器都加载它，国内直连、国外→统一端口。
# 指向 browser-go 统一端口 17890，与具体内核无关；换内核无需改任何浏览器配置，也不用实时开关。
PAC_URL = "http://127.0.0.1:8767/proxy.pac"
PAC_SERVE = [pythonw(), str(HERE / "pac.py")]
PAC_CWD = str(HERE)

# 端口改写的纯函数在 lib/ports.py（可单测），这里只做导入别名。
from lib.ports import (  # noqa: E402
    YAML_PORT_RE,
    JSON_TOP_PORT_KEYS,
    JSON_INBOUND_PORT_KEYS,
    PORT_IN_VALUE_RE,
    replace_port_in_value as _replace_port_in_value,
    set_port_by_path as _set_port_by_path,
    rewrite_yaml_ports as _rewrite_yaml_ports_impl,
    rewrite_json_ports as _rewrite_json_ports_impl,
    rewrite_ports,
)


def _now():
    return time.strftime("%Y-%m-%d %H:%M:%S")


def _stamp():
    return time.strftime("%Y%m%d-%H%M%S")


def _safe(name):
    return re.sub(r"[^A-Za-z0-9_.-]", "_", str(name))[:64]


def _rotate_log(path: Path, max_bytes: int):
    """超过阈值就滚动成 <name>.1（只留一份），避免 kernel.log 无限增长。"""
    try:
        if path.exists() and path.stat().st_size > max_bytes:
            backup = path.with_name(path.name + ".1")
            if backup.exists():
                backup.unlink()
            path.replace(backup)
    except Exception:
        pass


def _write_json_atomic(path: Path, obj):
    """写 JSON 配置。Windows 上目标文件被编辑器或安全软件短暂持有时会拒绝
    os.replace（WinError 5），故带退避重试；仍失败则降级为就地覆写，避免
    面板保存配置时因瞬时占用整个失败并留下 .tmp 残留。
    """
    data = json.dumps(obj, ensure_ascii=False, indent=2)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(data, encoding="utf-8")
    last = None
    for delay in (0, 0.1, 0.2, 0.4, 0.8):
        if delay:
            time.sleep(delay)
        try:
            os.replace(tmp, path)
            return
        except PermissionError as e:
            last = e
    try:
        path.write_text(data, encoding="utf-8")
        tmp.unlink(missing_ok=True)
        return
    except Exception:
        raise PermissionError(
            f"写入 {path} 失败：目标文件可能被其他程序占用；"
            f"待写入内容保留在 {tmp}，可手动核对后覆盖"
        ) from last


def proc_info(pid):
    """返回 (exe 路径, 是否存活)。借鉴 agent-control 的 QueryFullProcessImageNameW 写法。"""
    k32 = ctypes.windll.kernel32
    h = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
    if not h:
        return None, False
    try:
        buf = ctypes.create_unicode_buffer(32768)
        size = wintypes.DWORD(32768)
        ok = k32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(size))
        exe = buf.value if ok else None
        code = wintypes.DWORD(0)
        alive = bool(k32.GetExitCodeProcess(h, ctypes.byref(code))) and code.value == STILL_ACTIVE
        return exe, alive
    finally:
        k32.CloseHandle(h)


def should_revive(st, kalive):
    """启动时是否要把上次的内核自愈起回（纯判定，便于单测）。

    三种情况不起回：内核还活着（不抢）、没有留下任何痕迹（本来就没开）、
    上次是主动退出（stop() 或关窗处理器写了 clean_exit=True）。
    被强杀 / 断电时 clean_exit 不会被写，仍然按「异常退出」恢复。
    """
    return (not kalive) and bool(st.get("system_proxy_modified") or st.get("kernel_pid"))         and not st.get("clean_exit")


def same_path(a, b):
    if not a or not b:
        return False
    return os.path.normcase(os.path.abspath(a)) == os.path.normcase(os.path.abspath(b))


# ------------------------------------------- 关窗即停内核（Job Object + 控制台事件）
# 目标：面板进程一死（点 X 关窗 / 崩溃 / 被 taskkill），内核与 PAC 服务跟着死。
# 做法：建一个带 JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE 的 Job，把内核与 PAC 子进程
# Assign 进去。job 句柄在面板进程内全局持有且**故意不关**：进程无论以哪种方式结束，
# 系统都会关闭它手上的句柄，句柄一关，job 里的进程就被连带杀掉。
# 拿不到 job 时只记一行日志并退回旧行为，绝不能让内核因此起不来。
#
# 只在面板进程（argv[0] 为 server.py）里生效：proxy_bridge.py、recover.py 这类短命
# 脚本同样会调 Core.start() 起内核，但它们自己马上就退出，若也持有 job 会把内核一起
# 带走（会弄坏 agent-control 的 go-proxy 服务）。非面板入口一律按旧行为。

_JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
_JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9
_CTRL_C_EVENT = 0
_CTRL_CLOSE_EVENT = 2

_JOB_HANDLE = None      # 面板存活期间一直持有，不 CloseHandle（关掉＝杀子进程）
_JOB_FAILED = ""        # 非空表示已降级，避免反复刷日志
_CORE_OWNER = None      # 关窗处理器要借面板的 Core 实例调 restore_proxy()
_CTRL_INSTALLED = False
_K32 = None             # kernel32 句柄缓存（WinDLL 实例方法不是线程安全的薄封装，
                        # 但这里只在启停与关窗时用，互斥由调用点保证）


class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_longlong),
        ("PerJobUserTimeLimit", ctypes.c_longlong),
        ("LimitFlags", wintypes.DWORD),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", wintypes.DWORD),
        ("Affinity", ctypes.c_size_t),          # ULONG_PTR
        ("PriorityClass", wintypes.DWORD),
        ("SchedulingClass", wintypes.DWORD),
    ]


class _IO_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("ReadOperationCount", ctypes.c_ulonglong),
        ("WriteOperationCount", ctypes.c_ulonglong),
        ("OtherOperationCount", ctypes.c_ulonglong),
        ("ReadTransferCount", ctypes.c_ulonglong),
        ("WriteTransferCount", ctypes.c_ulonglong),
        ("OtherTransferCount", ctypes.c_ulonglong),
    ]


class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
        ("IoInfo", _IO_COUNTERS),
        ("ProcessMemoryLimit", ctypes.c_size_t),    # SIZE_T
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


def _job_log(msg):
    """模块级一行日志：只追加 panel.log，任何失败都吞掉（不能干扰启停）。"""
    try:
        with open(LOG_PATH, "a", encoding="utf-8") as f:
            f.write(f"{_now()} | {msg}\n")
    except Exception:
        pass


def _k32():
    """取带 last_error 的 kernel32，并按 64 位 Windows 补齐四个函数的原型。"""
    global _K32
    if _K32 is None:
        k = ctypes.WinDLL("kernel32", use_last_error=True)
        k.CreateJobObjectW.restype = wintypes.HANDLE
        k.CreateJobObjectW.argtypes = [wintypes.LPVOID, wintypes.LPCWSTR]
        k.SetInformationJobObject.restype = wintypes.BOOL
        k.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int,
                                              wintypes.LPVOID, wintypes.DWORD]
        k.AssignProcessToJobObject.restype = wintypes.BOOL
        k.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
        k.SetConsoleCtrlHandler.restype = wintypes.BOOL
        k.SetConsoleCtrlHandler.argtypes = [ctypes.c_void_p, wintypes.BOOL]
        k.CloseHandle.restype = wintypes.BOOL
        k.CloseHandle.argtypes = [wintypes.HANDLE]
        _K32 = k
    return _K32


def _job_enabled():
    """只有面板进程（server.py）建 job、装关窗处理器。详见本段开头的说明。"""
    try:
        import sys as _sys     # 局部导入：顶层 import 面不动
        return Path(_sys.argv[0] or "").name.lower() == "server.py"
    except Exception:
        return False


def _ctrl_exit_now():
    """关窗处理器最后一步：立刻退出，交给系统关闭 job 句柄。单独成层便于测试打桩。"""
    os._exit(0)


def _console_ctrl(event):
    """控制台事件处理器。

    只处理 CTRL_CLOSE_EVENT（点 X 关窗）：先把系统代理还原（纯 HKCU 写，无网络、
    无 sleep），再立刻退出——进程一退 job 句柄就关，内核与 PAC 跟着死。
    Windows 给关窗事件的宽限只有约 5 秒，所以这里力求 3 秒内走完。
    CTRL_C_EVENT 返回 0，交回 KeyboardInterrupt 原有路径，Ctrl+C 行为不变。
    """
    if int(event) != _CTRL_CLOSE_EVENT:
        return 0
    try:
        owner = _CORE_OWNER
        if owner is not None:
            owner.restore_proxy()   # 不取 self.lock，可在事件线程里安全调用
            owner.mark_clean_exit()  # 主动关窗 = 真的关，下次启动不再自愈起回
    except Exception:
        pass
    _ctrl_exit_now()
    return 1


_CTRL_ROUTINE = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.DWORD)(_console_ctrl)


def _install_console_ctrl():
    """注册关窗处理器；幂等。失败只记一行，不影响启停内核。"""
    global _CTRL_INSTALLED
    if _CTRL_INSTALLED:
        return True
    try:
        if _k32().SetConsoleCtrlHandler(ctypes.cast(_CTRL_ROUTINE, ctypes.c_void_p), True):
            _CTRL_INSTALLED = True
            return True
        _job_log(f"关窗处理器注册失败（WinError {ctypes.get_last_error()}），"
                 f"关窗时只靠 job 兜底停内核，系统代理需手动还原")
    except Exception as e:
        _job_log(f"关窗处理器注册异常：{e}")
    return False


def _job_handle():
    """懒建 job（KILL_ON_JOB_CLOSE）并常驻持有；失败一次后不再重试，只记一行原因。"""
    global _JOB_HANDLE, _JOB_FAILED
    if _JOB_HANDLE is not None:
        return _JOB_HANDLE
    if _JOB_FAILED:
        return None
    try:
        k = _k32()
        h = k.CreateJobObjectW(None, None)
        if not h:
            raise OSError(ctypes.get_last_error(), "CreateJobObjectW 失败")
        info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        info.BasicLimitInformation.LimitFlags = _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if not k.SetInformationJobObject(h, _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
                                        ctypes.byref(info), ctypes.sizeof(info)):
            err = ctypes.get_last_error()
            k.CloseHandle(h)
            raise OSError(err, "SetInformationJobObject 失败")
        _JOB_HANDLE = h         # 不关：句柄随面板进程结束自动关闭＝连带杀子进程
        return h
    except Exception as e:
        _JOB_FAILED = str(e)
        _job_log(f"job 不可用，降级为旧行为（关窗口不会自动停内核）：{e}")
        return None


def _job_assign(proc, label, owner=None):
    """把刚起的子进程放进面板 job。任何异常都只记一行日志，绝不抛出。"""
    global _CORE_OWNER
    try:
        if owner is not None and _CORE_OWNER is None:
            _CORE_OWNER = owner
        if not _job_enabled():
            return False
        _install_console_ctrl()
        h = _job_handle()
        if not h:
            return False
        if _k32().AssignProcessToJobObject(h, int(proc._handle)):
            return True
        _job_log(f"{label}未加入 job（WinError {ctypes.get_last_error()}），"
                 f"该进程不会随面板退出")
    except Exception as e:
        _job_log(f"{label}加入 job 异常：{e}")
    return False


class Core:
    def __init__(self):
        for d in (ACTIVE, RUN, STAGING, SNAPSHOTS):
            d.mkdir(parents=True, exist_ok=True)
        self.lock = threading.RLock()
        self.logs = deque(maxlen=300)
        self.pending = {}
        self.probe_result = None  # 最近一次「出口探测」结果，仅内存保存，不落 state.json
        self._log_handle = None
        self.config = self._load_config()
        self.st = self._load_state()
        self._cleanup_runtime()
        self._migrate_proxy_objects()
        self._clear_stale_fetch_errors()
        # 上次异常退出（强杀 / 直接关窗口，finally 没机会跑）且内核已不在时：
        # 先按 state.json 里记住的预设把内核自己起回来（只试一次，不无限重试）——
        # 面板是「内核的宿主」，重启面板不该等于断网；起回来后 active_objects 原样保留，
        # 由 start() 内部的 _apply_scope 重新挂系统代理（PAC）。
        # 起不动（预设已删 / exe 缺失 / 端口被别人占 / 配置校验不过）才降级：
        # 还原系统代理 + 代理对象切回「关闭」，并把失败原因写进日志。
        # 内核作为孤儿仍存活时不碰，那种情况 _migrate_proxy_objects() 刚按 active_objects 重建过作用域。
        kpid = self.st.get("kernel_pid")
        kalive = bool(kpid) and proc_info(kpid)[1]
        if should_revive(self.st, kalive):
            why = ""
            preset = str(self.st.get("kernel_preset") or "").strip()
            if not preset:
                why = "state.json 里没有记住内核预设"
            elif not self._preset(preset):
                why = f"预设 {preset} 已不在 kernels 里"
            else:
                try:
                    r = self.start(preset) or {}
                except Exception as e:      # start() 正常只返回 dict，这里兜极端异常
                    r = {"ok": False, "error": f"{type(e).__name__}: {e}"}
                if r.get("ok"):
                    self.log(f"上次异常退出，已自动把内核 {preset} 起回（pid={r.get('pid')}，端口 {r.get('port')}）")
                    if self.st.get("system_proxy_modified"):
                        self._repair_pac_after_revive(int(r.get("port") or 17890))
                else:
                    why = str(r.get("error") or "未知原因")
            if why:
                if self.st.get("system_proxy_modified"):
                    self.restore_proxy()
                self._clear_active_objects("上次未正常退出且内核已停止")
                self.log(f"检测到上次异常退出且内核已停止，已还原系统代理并把代理对象切回「关闭」（自动起回失败：{why}）")

    # ---------------------------------------------------------------- 基础

    def _load_config(self):
        with open(CONFIG_PATH, "r", encoding="utf-8") as f:
            return json.load(f)

    def _clear_stale_fetch_errors(self):
        """启动自愈：旧版 urlopen 全局 opener 被污染时留下的 "no host given"
        是历史脏数据；_fetch 改用显式 opener 后不该再让矩阵继续显示它。
        只清内存、不写盘，避免与仍在运行的旧面板进程互相覆盖。
        """
        for s in self.config.get("sources", []):
            if "no host given" in str(s.get("last_error") or ""):
                s["last_error"] = ""
                s["status"] = "未验证"

    def _migrate_proxy_objects(self):
        """旧版只有单个 proxy.browser.path + scope；迁移到「代理对象」模型。

        不擅自覆盖用户已填的值，只在缺省时补默认；browser.path 无效则忽略。
        迁移后若内核正在运行，立即按 active_objects 对齐作用对象，让 system/浏览器真正生效。
        """
        px = self.config.setdefault("proxy", {})
        changed = False
        objs = px.get("objects")
        if not isinstance(objs, list):
            objs = []
            for b in px.get("browsers") or []:
                p = str(b.get("path") or "").strip()
                if p and Path(p).is_file():
                    objs.append({"id": str(b.get("id") or _safe(Path(p).stem)),
                                 "name": str(b.get("label") or Path(p).stem),
                                 "kind": "browser", "path": p,
                                 "profile": "", "proxy_server": "", "extra_args": "",
                                 "home_url": "about:blank"})
            px["objects"] = objs
            changed = True
        active = px.get("active_objects")
        if not isinstance(active, list):
            scope = str(px.get("scope", "none"))
            if scope == "system":
                active = ["system"]
            elif scope == "browser":
                bp = str((px.get("browser") or {}).get("path") or "").strip()
                hit = next((o for o in objs if same_path(o.get("path", ""), bp)), None)
                if not hit and bp and Path(bp).is_file():
                    oid = "obj-" + _stamp()
                    objs.append({"id": oid, "name": Path(bp).name, "kind": "browser",
                                 "path": bp, "profile": "", "proxy_server": "",
                                 "extra_args": "", "home_url": "about:blank"})
                    hit = objs[-1]
                    changed = True
                active = [hit["id"]] if hit else []
            else:
                active = []
            px["active_objects"] = active
            changed = True
        obj_ids = {o.get("id") for o in objs}
        new_active = [a for a in active if a in ("system", "none") or a in obj_ids]
        if new_active != active:
            px["active_objects"] = new_active
            changed = True
        if changed:
            self.save_config(self.config)
        kpid = self.st.get("kernel_pid")
        if kpid and proc_info(kpid)[1]:
            try:
                self._apply_scope(int(px.get("unified_port", 17890)),
                                  str(self.st.get("protocol") or "mixed"))
            except Exception as e:
                self.log("迁移后对齐作用对象失败：" + str(e))

    def _load_state(self):
        base = {
            "kernel_pid": None, "kernel_exe": "", "kernel_cmd": [], "kernel_preset": "",
            "browser_pid": None, "browser_exe": "",
            "run_copy": "", "started_at": "", "config_source": "", "config_sha256": "",
            "port_changes": [], "port_warning": "",
            "system_proxy_modified": False,
            "proxy_original": {"enable": 0, "server": "", "autoconfig": ""},
        }
        try:
            with open(STATE_PATH, "r", encoding="utf-8") as f:
                base.update(json.load(f))
        except Exception:
            pass
        # 项目搬过目录时，运行态里记的旧绝对路径会失效（导致内核杀不掉、
        # 临时副本清不掉）。这里只映射两个项目根，其它路径不动。
        for key in ("kernel_exe", "run_copy", "browser_exe", "browser_profile"):
            if base.get(key):
                base[key] = relocate_path(base[key])
        if isinstance(base.get("kernel_cmd"), list):
            base["kernel_cmd"] = [relocate_path(x) for x in base["kernel_cmd"]]
        if isinstance(base.get("browser_pids"), list):
            for b in base["browser_pids"]:
                if isinstance(b, dict):
                    for key in ("exe", "profile"):
                        if b.get(key):
                            b[key] = relocate_path(b[key])
        return self._validate_state(base)

    def _validate_state(self, st):
        """把 state.json 里类型不对/缺失的字段修回默认值，避免一处坏数据拖垮整个面板。"""
        if not isinstance(st, dict):
            st = {}
        if not isinstance(st.get("kernel_pid"), (int, type(None))):
            st["kernel_pid"] = None
        for key in ("run_copy", "started_at", "config_source", "config_sha256", "port_warning"):
            if not isinstance(st.get(key), str):
                st[key] = ""
        for key in ("port_changes", "browser_pids"):
            if not isinstance(st.get(key), list):
                st[key] = []
        orig = st.get("proxy_original")
        if not isinstance(orig, dict):
            orig = {}
        orig.setdefault("enable", 0)
        orig.setdefault("server", "")
        orig.setdefault("autoconfig", "")
        st["proxy_original"] = orig
        st["system_proxy_modified"] = bool(st.get("system_proxy_modified"))
        return st

    def _cleanup_runtime(self):
        """清掉过期的临时产物：staging 超过 1 天、run 副本超过 3 天（当前在用的除外）。"""
        now = time.time()
        keep = {str(self.st.get("run_copy") or "")}
        try:
            for p in STAGING.glob("*"):
                if p.is_file() and now - p.stat().st_mtime > 86400:
                    p.unlink()
        except Exception:
            pass
        try:
            for p in RUN.glob("*"):
                if str(p) in keep:
                    continue
                if p.is_file() and now - p.stat().st_mtime > 3 * 86400:
                    p.unlink()
        except Exception:
            pass

    def _save_state(self):
        _write_json_atomic(STATE_PATH, self.st)

    def mark_clean_exit(self):
        """关窗处理器专用：把「主动退出」写进 state。

        自愈逻辑（__init__ 里）只看 kernel_pid 与 system_proxy_modified，无法区分
        「被强杀」和「用户点 X 关窗」。这个标记补上这一位：主动关 = 真的关，
        下次启动不自动起回内核；被强杀时标记不会被写，仍然自动恢复。
        """
        try:
            self.st["clean_exit"] = True
            self._save_state()
        except Exception:
            pass

    def log(self, msg):
        """只记动作与来源标识，不写 URL 原文、节点内容或凭据。"""
        line = f"{_now()} | {msg}"
        self.logs.append(line)
        try:
            with open(LOG_PATH, "a", encoding="utf-8") as f:
                f.write(line + "\n")
        except Exception:
            pass

    def log_tail(self, n=80):
        return list(self.logs)[-int(n):]

    def ensure_lan_auth(self):
        """开放 LAN（绑 0.0.0.0）时必须带令牌，否则局域网内任何人能操作面板。

        没开认证就生成一个并落盘，返回 (token, created)。只在面板启动时调用。
        """
        svc = self.config.get("service") or {}
        if svc.get("auth_enabled") and svc.get("auth_token"):
            return svc.get("auth_token"), False
        token = secrets.token_urlsafe(24)
        cfg = json.loads(json.dumps(self.config))
        cfg.setdefault("service", {})
        cfg["service"]["auth_enabled"] = True
        cfg["service"]["auth_token"] = token
        self.save_config(cfg)
        self.log("allow_lan=true：已自动开启面板令牌认证")
        return token, True

    def save_config(self, new_cfg):
        if not isinstance(new_cfg, dict):
            return {"ok": False, "error": "配置必须是对象"}
        svc = new_cfg.get("service") or {}
        if not isinstance(svc.get("port"), int) or not (1 <= svc["port"] <= 65535):
            return {"ok": False, "error": "服务端口必须是 1-65535 的整数"}
        px = new_cfg.get("proxy") or {}
        up = px.get("unified_port")
        if not isinstance(up, int) or not (1 <= up <= 65535):
            return {"ok": False, "error": "统一代理端口必须是 1-65535 的整数"}
        if svc["port"] == up:
            return {"ok": False, "error": "面板端口与统一代理端口不能相同"}
        if new_cfg.get("tun_enabled"):
            return {"ok": False, "error": "TUN 全局本版未实现"}
        # 备份优先：改配置前留一份带时间戳的快照。
        shutil.copy2(CONFIG_PATH, SNAPSHOTS / f"config-{_stamp()}.json")
        _write_json_atomic(CONFIG_PATH, new_cfg)
        try:
            self._trim_snapshots()
        except Exception:
            pass
        self.config = new_cfg
        self.log("config.json 已更新（已备份旧版）")
        return {"ok": True}

    # ---------------------------------------------------------------- 端口

    @staticmethod
    def port_open(port, timeout=0.5):
        """回环探测用小超时：本机已关闭端口要等超时才失败，超时大会拖慢每次自检。"""
        s = socket.socket()
        s.settimeout(timeout)
        try:
            s.connect(("127.0.0.1", int(port)))
            return True
        except Exception:
            return False
        finally:
            s.close()

    @staticmethod
    def port_owner(port):
        """查谁占着端口，只用于提示，绝不 kill。"""
        try:
            r = subprocess.run(["netstat", "-ano", "-p", "TCP"],
                               capture_output=True, timeout=6)
            text = r.stdout.decode("gbk", errors="replace")
            for line in text.splitlines():
                parts = line.split()
                if len(parts) >= 5 and parts[3].upper() == "LISTENING":
                    if parts[1].endswith(":" + str(port)):
                        pid = int(parts[4])
                        exe, _ = proc_info(pid)
                        return {"pid": pid, "exe": exe or "未知"}
        except Exception:
            pass
        return {"pid": None, "exe": "未知"}

    # ---------------------------------------------------------------- 配置副本

    def _preset(self, preset_id):
        for k in self.config.get("kernels", []):
            if k.get("id") == preset_id:
                return k
        return None

    def _active_path(self, preset):
        ext = Path(preset.get("config_path") or preset.get("target_file") or "config.txt").suffix or ".txt"
        return ACTIVE / f"{_safe(preset['id'])}{ext}"

    def _ensure_active(self, preset):
        ap = self._active_path(preset)
        if ap.exists():
            return ap
        src = resolve_path(preset.get("config_path"))
        if src and Path(src).is_file():
            shutil.copy2(src, ap)  # 只读源文件；原始配置永不修改
            self.log(f"从本地配置初始化生效副本 preset={preset['id']}")
            return ap
        return None

    @staticmethod
    def _rewrite_yaml_ports(text, port):
        return _rewrite_yaml_ports_impl(text, port)

    @staticmethod
    def _rewrite_json_ports(text, port):
        return _rewrite_json_ports_impl(text, port)

    def _make_port_copy(self, preset, port):
        ap = self._ensure_active(preset)
        if ap is None:
            return None, [], "没有生效配置：请在面板粘贴/编辑配置，或填写本地配置路径"
        text = ap.read_text(encoding="utf-8", errors="replace")
        custom = (preset.get("port_path") or "").strip()
        if custom:
            try:
                text, changes = _set_port_by_path(text, custom, port)
            except Exception as e:
                return None, [], f"自定义端口路径 {custom} 无法应用：{e}"
            if not changes:
                return None, [], f"自定义端口路径 {custom} 未找到可改写的本地端口"
        else:
            text, changes = rewrite_ports(text, port)
        out = RUN / f"{_stamp()}-{_safe(preset['id'])}{ap.suffix}"
        out.write_text(text, encoding="utf-8")
        warning = "" if changes else "未找到可改写的本地监听端口键；若端口未生效，请在预设里填 port_path 或用 {port} 参数"
        return out, changes, warning

    # ---------------------------------------------------------------- 系统代理

    @staticmethod
    def _read_proxy():
        import winreg
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, PROXY_KEY) as k:
                try:
                    en = int(winreg.QueryValueEx(k, "ProxyEnable")[0])
                except FileNotFoundError:
                    en = 0
                try:
                    sv = str(winreg.QueryValueEx(k, "ProxyServer")[0])
                except FileNotFoundError:
                    sv = ""
                try:
                    ac = str(winreg.QueryValueEx(k, "AutoConfigURL")[0])
                except FileNotFoundError:
                    ac = ""
                return en, sv, ac
        except Exception:
            return 0, "", ""

    @staticmethod
    def _write_proxy(enable, server, autoconfig=None):
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, PROXY_KEY, 0, winreg.KEY_ALL_ACCESS) as k:
            winreg.SetValueEx(k, "ProxyEnable", 0, winreg.REG_DWORD, int(enable))
            winreg.SetValueEx(k, "ProxyServer", 0, winreg.REG_SZ, str(server))
            if autoconfig is not None:
                if autoconfig:
                    winreg.SetValueEx(k, "AutoConfigURL", 0, winreg.REG_SZ, str(autoconfig))
                else:
                    try:
                        winreg.DeleteValue(k, "AutoConfigURL")
                    except FileNotFoundError:
                        pass

    def system_proxy_set(self, port):
        en, sv, ac = self._read_proxy()
        self.st["proxy_original"] = {"enable": en, "server": sv, "autoconfig": ac}
        # 用 PAC 分流代替「全量代理」：国内直连、国外→统一端口 17890、内核宕机兜底直连。
        self._write_proxy(1, "", self._pac_url())
        self.st["system_proxy_modified"] = True
        self._save_state()
        self.log("系统代理已由本项目改为 PAC 分流（国内直连/国外走统一端口）；原值已记录")

    def restore_proxy(self):
        if not self.st.get("system_proxy_modified"):
            return {"ok": True, "restored": False}
        orig = self.st.get("proxy_original") or {"enable": 0, "server": "", "autoconfig": ""}
        try:
            self._write_proxy(orig.get("enable", 0), orig.get("server", ""),
                              orig.get("autoconfig", ""))
            self.st["system_proxy_modified"] = False
            self._save_state()
            self.log("系统代理已还原为原始值")
            return {"ok": True, "restored": True}
        except Exception as e:
            self.log(f"系统代理还原失败：{e}")
            return {"ok": False, "error": str(e)}

    def _repair_pac_after_revive(self, port):
        """自愈起回内核后，若 HKCU 已不再指向本项目 PAC（例如中途被别的工具改过），重新挂上。

        重挂之前先记住 proxy_original：system_proxy_set() 会把「当前值」写成 origin，
        若此时 HKCU 已经被改乱，origin 就会被污染，之后 restore 会还原成错的值。
        """
        try:
            en, sv, ac = self._read_proxy()
        except Exception:
            return
        if int(en or 0) == 1 and str(ac or "") == self._pac_url():
            return
        keep = self.st.get("proxy_original")
        try:
            self.system_proxy_set(port)
        finally:
            if keep:
                self.st["proxy_original"] = keep
                self._save_state()
        self.log("系统代理没有指向本项目 PAC，已重新挂上（proxy_original 保持原记录）")

    def _pac_url(self):
        return str((self.config.get("proxy") or {}).get("pac_url") or PAC_URL)

    def _pac_hostport(self):
        """PAC 服务的主机:端口（用于判断系统代理是否经本项目 PAC 生效）。"""
        pac = self._pac_url()
        if "://" in pac:
            return pac.split("://", 1)[1].split("/", 1)[0]
        return "127.0.0.1:8767"

    def _ensure_pac(self):
        """确保分流 PAC 服务（默认 8767）在跑；不在则脱离式拉起，不依赖任何窗口或 daemon。

        所有浏览器与系统代理都加载这个 PAC（国内直连、国外→统一端口 17890、兜底直连），
        所以它是「全量分流、不实时开关」的基石。daemon 当前未必在跑，这里自愈。
        """
        url = self._pac_url()
        try:
            _u = urllib.parse.urlparse(url)
            host = _u.hostname or "127.0.0.1"
            p = _u.port or 8767
        except Exception:
            host, p = "127.0.0.1", 8767
        s = socket.socket(); s.settimeout(1)
        try:
            s.connect((host, p)); return True
        except Exception:
            pass
        finally:
            s.close()
        try:
            pac_proc = subprocess.Popen(PAC_SERVE, cwd=PAC_CWD,
                             creationflags=CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW,
                             close_fds=True, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            _job_assign(pac_proc, "PAC 服务", self)
            self.log(f"PAC 服务未监听 {host}:{p}，已脱离式拉起 serve-pac")
            for _ in range(20):
                time.sleep(0.3)
                s = socket.socket(); s.settimeout(1)
                try:
                    s.connect((host, p)); return True
                except Exception:
                    pass
                finally:
                    s.close()
            return False
        except Exception as e:
            self.log(f"PAC 自愈拉起失败：{e}")
            return False

    # ---------------------------------------------------------------- 启停

    def _kill_owned(self, pid_key, exe_key, label):
        pid = self.st.get(pid_key)
        if not pid:
            return
        cur_exe, alive = proc_info(pid)
        if alive and not same_path(cur_exe, self.st.get(exe_key)):
            self.log(f"拒绝回收 {label}：PID {pid} 的 exe 与启动记录不一致")
            self.st[pid_key] = None
            self._save_state()
            return
        if alive:
            try:
                subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"],
                               capture_output=True, timeout=10)
                self.log(f"已停止 {label} pid={pid}")
            except Exception as e:
                self.log(f"停止 {label} 失败：{e}")
        self.st[pid_key] = None
        self.st[exe_key] = ""
        self._save_state()

    def _kill_owned_pid(self, pid, label, expect_exe=None):
        """只杀确实是本面板拉起的进程：先比映像路径，杀完回读。

        只按 PID 调 taskkill 有两个坑：PID 被系统复用时误杀无关进程；
        taskkill 失败（进程已退出 / 权限不足）时状态被提前清掉。
        """
        if not pid:
            return
        exe, alive = proc_info(pid)
        if not alive:
            return
        if expect_exe and not same_path(exe, expect_exe):
            self.log(f"跳过 {label} pid={pid}：进程映像不符（实际 {exe or '未知'}），不杀")
            return
        try:
            subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"],
                           capture_output=True, timeout=10)
        except Exception as e:
            self.log(f"停止 {label} 失败：{e}")
            return
        exe2, alive2 = proc_info(pid)
        if alive2:
            self.log(f"停止 {label} 未生效：pid={pid} 仍在运行")
        else:
            self.log(f"已停止 {label} pid={pid}")

    def _apply_scope(self, port, protocol):
        """按 proxy.active_objects 把统一端口挂到「被代理对象」上（多对象）。

        start() 与 set_active_objects() 共用：幂等 reconcile —— 已经运行的浏览器进程保留，
        缺少的按对象配置拉起，多出来的回收；系统全局 HKCU 单独按是否包含 "system" 处理。
        返回 (proxy_server, warning)。
        """
        px = self.config["proxy"]
        active = list(px.get("active_objects") or [])
        objs = {o.get("id"): o for o in (px.get("objects") or [])}
        # 保活分流 PAC：只要有任何对象要被代理（system 或浏览器对象），就确保 8767 在跑。
        if any(a not in ("none",) for a in active):
            self._ensure_pac()
        proxy_server = self._default_proxy_server(port, protocol)
        warnings = []
        # 1) 系统全局 HKCU：在 active 里就设，不在就确保已还原
        if "system" in active:
            if str(protocol).lower() in ("socks5", "socks"):
                warnings.append("当前内核只提供 SOCKS5，系统全局 HKCU 走 HTTP；未修改系统代理")
            elif not self.st.get("system_proxy_modified"):
                try:
                    self.system_proxy_set(port)
                except Exception as e:
                    warnings.append(f"系统代理设置失败：{e}")
        elif self.st.get("system_proxy_modified"):
            self.restore_proxy()
        # 2) 浏览器对象：回收不再激活的，拉起新增的，保留已在跑的
        existing = self.st.get("browser_pids") or []
        keep = []
        for b in existing:
            if b.get("obj_id") in active and proc_info(b.get("pid"))[1]:
                keep.append(b)
            else:
                self._kill_owned_pid(b.get("pid"), b.get("name") or "浏览器", b.get("exe"))
        for oid in active:
            if oid in ("system", "none"):
                continue
            o = objs.get(oid)
            if not o:
                continue
            if any(b.get("obj_id") == oid for b in keep):
                continue  # 已在跑
            bp = str(o.get("path") or "").strip().strip('"')
            if not bp or not Path(bp).is_file():
                warnings.append(f"对象「{o.get('name', oid)}」的浏览器 exe 不存在，跳过")
                continue
            # profile-first：每个对象有自己固定的 profile 目录，启动即带 --user-data-dir，
            # 代理经 --proxy-server 写入该 profile 会话，与其他对象互不干扰。
            profile = str(o.get("profile") or "").strip()
            if not profile:
                profile = str(RUNTIME / "browser-profiles" / _safe(oid))
            try:
                Path(profile).mkdir(parents=True, exist_ok=True)
            except Exception as e:
                warnings.append(f"对象「{o.get('name', oid)}」profile 创建失败：{e}")
                continue
            obj_ps = str(o.get("proxy_server") or "").strip()
            # 真身 profile 守卫：profile 指向 runtime 之外的目录（如日常浏览器 User Data）
            # 且同名 exe 已有非本面板进程在跑时，新实例的参数会被旧实例接管而忽略，
            # 表现为「代理已开但浏览器没走代理」。此时不硬拉，提示先退出日常浏览器。
            if not str(Path(profile).resolve()).startswith(str(RUNTIME.resolve())) \
                    and self._exe_running_unowned(bp, keep):
                warnings.append(f"对象「{o.get('name', oid)}」的 profile 正被在跑的日常浏览器占用；"
                                f"请先完全退出该浏览器再点卡片，否则代理参数会被忽略")
                continue
            # 默认对象走 PAC 分流（国内直连/国外→统一端口）；对象显式设了 proxy_server 才直连代理。
            if obj_ps:
                bargs = [bp, f"--user-data-dir={profile}", f"--proxy-server={obj_ps}",
                         "--no-first-run", "--no-default-browser-check"]
            else:
                bargs = [bp, f"--user-data-dir={profile}",
                         f"--proxy-pac-url={self._pac_url()}",
                         "--no-first-run", "--no-default-browser-check"]
            extra = str(o.get("extra_args") or "").strip()
            if extra:
                bargs += shlex.split(extra, posix=False)
            bargs.append(str(o.get("home_url") or "about:blank").strip() or "about:blank")
            try:
                proc = subprocess.Popen(bargs, creationflags=CREATE_NEW_PROCESS_GROUP)
                keep.append({"pid": proc.pid, "obj_id": oid, "name": o.get("name", oid),
                             "exe": bp, "profile": profile,
                             "proxy": obj_ps or ("PAC:" + self._pac_url())})
                self.log(f"已为对象「{o.get('name', oid)}」拉起浏览器 pid={proc.pid} profile={profile}")
            except Exception as e:
                warnings.append(f"对象「{o.get('name', oid)}」启动失败：{e}")
        self.st["browser_pids"] = keep
        self._save_state()
        return proxy_server, "；".join(warnings)

    def _exe_running_unowned(self, exe, keep):
        """同名 exe 是否有「非本面板拉起」的存活进程（tasklist + proc_info 交叉确认）。"""
        name = Path(exe).name
        try:
            out = subprocess.run(
                ["tasklist", "/FO", "CSV", "/NH", "/FI", f"IMAGENAME eq {name}"],
                capture_output=True, text=True, timeout=8).stdout
        except Exception:
            return False
        owned = {b.get("pid") for b in keep}
        for line in out.splitlines():
            m = re.match(r'"([^"]*)","(\d+)"', line.strip())
            if not m:
                continue
            pid = int(m.group(2))
            if pid in owned:
                continue
            p, alive = proc_info(pid)
            if alive and same_path(p, exe):
                return True
        return False

    def start(self, preset_id, apply_scope=True):
        """启动内核。apply_scope=False 为 agent-control 桥接模式：只起内核 + 保活 PAC，
        不改系统代理、不拉起/回收浏览器对象、不改 active_objects。"""
        with self.lock:
            preset = self._preset(preset_id)
            if not preset:
                return {"ok": False, "error": f"找不到内核预设 {preset_id}"}
            exe = resolve_path(preset.get("exe"))
            if not exe or not Path(exe).is_file():
                return {"ok": False, "error": "内核 exe 路径未填或文件不存在；默认预设应位于 kernels\\ 内，请在面板核对路径"}
            port = int(preset.get("port") or self.config["proxy"]["unified_port"])
            protocol = (preset.get("protocol") or "mixed").lower()
            if protocol == "internal":
                return {"ok": False, "error": "该内核没有外部配置文件，监听端口由程序内部决定，无法纳入统一端口；请单独启动使用"}
            if self.st.get("kernel_pid") and proc_info(self.st["kernel_pid"])[1]:
                return {"ok": False, "error": "已有内核在运行，请先停止或切换"}
            if self.port_open(port):
                owner = self.port_owner(port)
                return {"ok": False, "error": f"端口 {port} 已被占用（pid={owner['pid']}, exe={owner['exe']}）；按约定拒绝启动、不自动杀进程"}
            run_copy, changes, warning = self._make_port_copy(preset, port)
            if run_copy is None:
                return {"ok": False, "error": warning}
            template = preset.get("args_template") or "-c {config}"
            work_dir = resolve_path(preset.get("work_dir")) or str(Path(exe).parent)
            cmd_text = template.format(port=port, config=str(run_copy), dir=work_dir)
            args = [p.strip('"').strip("'") for p in shlex.split(cmd_text, posix=False)]
            # mieru 这类内核要先 apply config 再 start，两步拆分由预设声明。
            for pre in preset.get("prepare_commands") or []:
                pre_text = str(pre).format(port=port, config=str(run_copy), dir=work_dir, exe=exe)
                pre_args = [p.strip('"').strip("'") for p in shlex.split(pre_text, posix=False)]
                try:
                    done = subprocess.run(pre_args, cwd=work_dir, capture_output=True,
                                          timeout=20, creationflags=CREATE_NO_WINDOW)
                except Exception as e:
                    return {"ok": False, "error": f"预置命令执行失败：{e}"}
                if done.returncode != 0:
                    return {"ok": False, "error": f"预置命令返回码 {done.returncode}，内核未启动"}
                self.log(f"预置命令已执行 preset={preset_id}")
            try:
                if getattr(self, "_log_handle", None):
                    try:
                        self._log_handle.close()
                    except Exception:
                        pass
                _rotate_log(KERNEL_LOG, 20 * 1024 * 1024)
                self._log_handle = open(KERNEL_LOG, "ab")
                proc = subprocess.Popen(
                    [exe] + args, cwd=work_dir,
                    stdout=self._log_handle, stderr=subprocess.STDOUT,
                    creationflags=CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW,
                )
                _job_assign(proc, "内核", self)
            except Exception as e:
                return {"ok": False, "error": f"启动内核失败：{e}"}
            # 启停不应抹掉「这份配置是从哪个源站/槽位拉来的」。按预设记录优先，
            # 功能上线前的历史 commit 用反查补齐，都没有才如实标成本地副本。
            apath = self._active_path(preset)
            sha = hashlib.sha256(apath.read_bytes()).hexdigest()
            by_preset = self.st.get("config_sources") or {}
            src = by_preset.get(preset_id) or self._legacy_source_map().get(preset_id)
            if not src:
                src = "local://active/" + apath.name
            self.st.update({
                "kernel_pid": proc.pid, "kernel_exe": exe, "kernel_cmd": [exe] + args,
                "kernel_preset": preset_id, "run_copy": str(run_copy), "started_at": _now(),
                "protocol": protocol,
                "config_source": src,
                "config_sha256": sha,
                "port_changes": changes, "port_warning": warning,
                "clean_exit": False,
            })
            self._save_state()
            self.log(f"启动内核 preset={preset_id} pid={proc.pid} port={port} 端口改写={len(changes)} 处")
            if apply_scope:
                proxy_server, scope_warning = self._apply_scope(port, protocol)
                warnings = "；".join(w for w in (warning, scope_warning) if w)
            else:
                # 桥接模式：PAC 里国外流量本来就指向 17890，内核在=代理开、内核停=DIRECT 兜底。
                # 因此不需要（也不应该）碰 HKCU 系统代理或面板的代理对象选择。
                self._ensure_pac()
                proxy_server = self._default_proxy_server(port, protocol)
                warnings = warning
            if warnings:
                self.log(f"启动提示 preset={preset_id}: {warnings}")
            return {"ok": True, "pid": proc.pid, "port": port, "protocol": protocol,
                    "proxy_server": proxy_server,
                    "port_changes": changes, "port_warning": warnings,
                    "config_sha256": self.st["config_sha256"]}

    def stop(self):
        with self.lock:
            # 顺序固定：还原系统代理 -> 停所有浏览器对象 -> 停内核 -> 收临时配置副本
            self.restore_proxy()
            for b in (self.st.get("browser_pids") or []):
                self._kill_owned_pid(b.get("pid"), b.get("name") or "浏览器", b.get("exe"))
            self.st["browser_pids"] = []
            self.st["browser_profile"] = ""
            self.st["browser_proxy"] = ""
            self.st["browser_started_at"] = ""
            self._kill_owned("kernel_pid", "kernel_exe", "内核")
            p = Path(self.st.get("run_copy") or "")
            if p.parent.resolve() == RUN.resolve() and p.is_file():
                p.unlink()  # 只删本面板本次生成的副本
                self.log(f"已清理临时配置副本 {p.name}")
            self.st["run_copy"] = ""
            self.st["started_at"] = ""
            self.st["port_changes"] = []
            self.st["port_warning"] = ""
            self.st["clean_exit"] = True
            self._save_state()
            self.log("停止完成")
            return {"ok": True}

    def all_off(self):
        r = self.stop()
        r["all_off"] = True
        return r

    # ---------------------------------------------------------------- agent-control 桥接
    # 背景：调试浏览器固定加载 8767 的 PAC，PAC 对国外域名返回
    # "PROXY 127.0.0.1:17890; DIRECT"。所以「17890 上有没有内核」就是
    # Agent 的「是否代理」开关：有内核=走代理，没内核=DIRECT 兜底。
    # 桥接只负责这一起一停，刻意不碰 HKCU 系统代理、不碰面板拉起的浏览器、
    # 不碰 proxy.active_objects，避免与 go 面板互相抢状态。

    def agent_start(self, preset_id=None):
        """按面板里记住的内核偏好起 17890，并写下本次桥接的归属标记。"""
        preset = preset_id or self._selected_kernel_id()
        r = self.start(preset, apply_scope=False)
        if r.get("ok"):
            try:
                (RUNTIME / "agent-bridge.json").write_text(json.dumps({
                    "pid": r["pid"], "preset": preset, "port": r["port"],
                    "started_at": _now(), "by": "agent-control",
                }, ensure_ascii=False, indent=2), encoding="utf-8")
            except Exception as e:
                self.log(f"写桥接归属标记失败：{e}")
        return r

    def agent_stop(self, expect_pid=None):
        """只停「本次桥接启动」的那个内核；不是自己起的一律不动。"""
        with self.lock:
            marker = RUNTIME / "agent-bridge.json"
            rec = {}
            try:
                rec = json.loads(marker.read_text(encoding="utf-8"))
            except Exception:
                pass
            want = expect_pid if expect_pid is not None else rec.get("pid")
            cur = self.st.get("kernel_pid")
            if not cur or not proc_info(cur)[1]:
                self.st.update({"kernel_pid": None, "kernel_exe": "", "run_copy": "",
                                "started_at": "", "port_changes": [], "port_warning": ""})
                self._save_state()
                try:
                    marker.unlink(missing_ok=True)
                except Exception:
                    pass
                return {"ok": True, "state": "already-gone"}
            if want and int(cur) != int(want):
                return {"ok": True, "state": "not-owned",
                        "detail": "当前内核不是本次桥接启动的（可能已被面板接管），未做任何处理"}
            self._kill_owned("kernel_pid", "kernel_exe", "内核（桥接）")
            p = Path(self.st.get("run_copy") or "")
            if p.parent.resolve() == RUN.resolve() and p.is_file():
                p.unlink()
            self.st.update({"run_copy": "", "started_at": "",
                            "port_changes": [], "port_warning": ""})
            self._save_state()
            try:
                marker.unlink(missing_ok=True)
            except Exception:
                pass
            self.log("桥接停止完成（仅内核；系统代理 / 浏览器对象 / 代理选择均未改动）")
            return {"ok": True, "state": "stopped"}

    def _clear_active_objects(self, reason):
        """把「代理对象」的选择清空成「关闭」。只改选择，保留 objects 定义。

        面板进程退出（Ctrl+C / 异常恢复）时调用：stop() 已经停内核、还原系统代理、
        关掉面板拉起的浏览器；若不清选择，下次打开面板会把上次选中的对象仍高亮为
        「生效中」，与「其实什么都没在代理」的事实不符。幂等，可重复调用。
        """
        px = self.config.get("proxy") or {}
        if not px.get("active_objects"):
            return
        cfg = json.loads(json.dumps(self.config))
        cfg["proxy"]["active_objects"] = []
        cfg["proxy"]["scope"] = "none"
        try:
            self.save_config(cfg)
            self.log(f"{reason}：代理对象已清空为「关闭」（对象定义保留）")
        except Exception as e:
            self.log(f"清空代理对象失败：{e}")

    def shutdown(self):
        """服务退出时按记录回收、还原系统代理，并把代理对象切回「关闭」。

        幂等：server.py 同时注册了 atexit 和 finally，没有这道闸会跑两遍。
        只在这里清选择，不动 stop()：stop() 还被切内核、配置提交等内部流程复用，
        那些地方停内核是为了按原范围重建，清掉用户选择会破坏重建。
        """
        if getattr(self, "_shutdown_done", False):
            return
        self._shutdown_done = True
        self.stop()
        self._clear_active_objects("面板服务退出（Ctrl+C）")
        if getattr(self, "_log_handle", None):
            try:
                self._log_handle.close()
            except Exception:
                pass
            self._log_handle = None


    # ---------------------------------------------------------------- 点选切换：被代理对象 / 内核

    def _scan_cached(self):
        """本机浏览器只读扫描结果缓存 30 秒：state() 每 3 秒被调用，不该每次遍历磁盘。"""
        now = time.time()
        if now - getattr(self, "_scan_at", 0) < 30 and getattr(self, "_scan_items", None) is not None:
            return self._scan_items
        try:
            self._scan_items = self.browser_scan().get("items", [])
        except Exception:
            self._scan_items = []
        self._scan_at = now
        return self._scan_items

    def _browser_candidates(self):
        """把所有可代理的浏览器列全：go 内置候选 + 本机扫描结果，按路径去重。"""
        px = self.config.get("proxy") or {}
        items, seen = [], set()
        for b in px.get("browsers") or []:
            path = str(b.get("path") or "").strip()
            if not path or path.lower() in seen:
                continue
            seen.add(path.lower())
            items.append({
                "id": "browser:" + str(b.get("id") or _safe(Path(path).stem)),
                "label": str(b.get("label") or Path(path).stem),
                "kind": "browser", "path": path,
                "exists": Path(path).is_file(),
                "builtin": bool(b.get("builtin")),
            })
        for x in self._scan_cached():
            path = str(x.get("path") or "").strip()
            if not path or path.lower() in seen:
                continue
            seen.add(path.lower())
            items.append({
                "id": "browser:scan-" + _safe(Path(path).parent.name + "-" + Path(path).stem),
                "label": str(x.get("label") or Path(path).stem),
                "kind": "browser", "path": path, "exists": True, "builtin": False,
            })
        return items
    def targets(self):
        """当前所有可代理对象（含选中态与进程状态），供面板平铺展示、多选切换。

        对象来源：proxy.objects（具名浏览器对象）+ 两个特殊项：仅内核 / 系统全局 HKCU。
        active_objects 是一组 id，可同时激活多个浏览器对象，也可叠加 system。
        """
        px = self.config.get("proxy") or {}
        port = int(px.get("unified_port") or 17890)
        active = set(px.get("active_objects") or [])
        objs = px.get("objects") or []
        kpid = self.st.get("kernel_pid")
        kalive = bool(kpid) and proc_info(kpid)[1]
        bpids = {b.get("obj_id"): b for b in (self.st.get("browser_pids") or [])}
        cur_en, cur_sv, cur_ac = self._read_proxy()

        items = [
            {"id": "none", "kind": "none", "label": "仅内核（谁都不代理）", "path": "",
             "exists": True, "desc": f"只在 127.0.0.1:{port} 提供代理，不改浏览器也不改系统"},
            {"id": "system", "kind": "system", "label": "系统全局 HKCU", "path": "",
             "exists": True, "desc": f"所有读系统代理的程序 · ProxyEnable={cur_en} · "
                         + (f"经 AutoConfigURL(PAC) 分流生效：{cur_ac}" if cur_ac
                            else f"ProxyServer={cur_sv or '(空)'}")},
        ]
        for o in objs:
            oid = str(o.get("id") or "")
            path = str(o.get("path") or "").strip().strip('"')
            items.append({
                "id": oid, "kind": "browser", "label": str(o.get("name") or oid),
                "path": path, "exists": bool(path) and Path(path).is_file(),
                "profile": str(o.get("profile") or ""), "builtin": False,
                # 编辑弹窗要回填这些字段；缺了它们，改个名字就会把代理串/额外参数清空。
                "proxy_server": str(o.get("proxy_server") or ""),
                "extra_args": str(o.get("extra_args") or ""),
                "home_url": str(o.get("home_url") or "about:blank"),
                "desc": (path and str(Path(path).parent)) or "未配置路径",
            })

        for x in items:
            x["active"] = (x["id"] == "none" and len(active) == 0) or (x["id"] in active)
            if x["kind"] == "browser":
                b = bpids.get(x["id"])
                x["running"] = bool(b and proc_info(b.get("pid"))[1])
                x["pid"] = b.get("pid") if x["running"] else None
                x["profile"] = (b or {}).get("profile") or x.get("profile") or ""
                x["proxy"] = ((b or {}).get("proxy") or "") if x["running"] else ""
                x["fallback"] = False
            elif x["kind"] == "system":
                # 「已生效」看 HKCU 事实：系统代理当前是否指向本项目。本项目现在用 AutoConfigURL(PAC)
                # 分流（ProxyServer 在 PAC 模式下被清空），所以命中以下任一即视为已生效：
                #   · ProxyServer 指向统一端口（旧式全量代理残留），或
                #   · AutoConfigURL 指向本项目的 PAC(默认 8767)。
                # 内核死了由链路第 1 步与 next_action 如实报，不再让徽章替它背锅。
                hp = (cur_sv or "").strip()
                for pre in ("http://", "https://", "socks5://", "socks://"):
                    if hp.startswith(pre):
                        hp = hp[len(pre):]
                pac_hp = self._pac_hostport()  # 本项目 PAC 的 主机:端口，如 127.0.0.1:8767
                x["running"] = bool(cur_en) and (
                    hp.rstrip("/") == f"127.0.0.1:{port}"   # 旧式 ProxyServer 指向统一端口
                    or (cur_ac and pac_hp and pac_hp in cur_ac)  # AutoConfigURL 指向本项目 PAC
                )
                x["pid"] = None
                x["proxy"] = (self._default_proxy_server(port, self.st.get("protocol") or "mixed")
                              if x["running"] else "")
            else:  # none
                x["running"] = kalive
                x["pid"] = None
                x["proxy"] = ""
            x["state"] = "生效中" if x["active"] else ("运行中" if x["running"] else "未启用")

        cur_labels = [x["label"] for x in items if x["active"]]
        current_label = " · ".join(cur_labels) if cur_labels else "仅内核"
        return {"ok": True, "items": items, "active_objects": sorted(active),
                "kernel_running": kalive, "port": port,
                "current_label": current_label}

    def _selected_kernel_id(self):
        """内核页选中的内核（持久偏好，与「正在运行哪个」解耦）。

        优先 state.selected_kernel（kernel.select 写入）→ 上次启动的预设 → 首个可用内核。
        选择只是偏好：即使该内核当前不可用也如实返回，由起核环节报错。
        """
        sel = self.st.get("selected_kernel") or self.st.get("kernel_preset")
        if sel and self._preset(sel):
            return sel
        for k in self.config.get("kernels", []):
            exe = resolve_path(k.get("exe"))
            if (exe and Path(exe).is_file()
                    and str(k.get("protocol") or "").lower() != "internal"
                    and self._active_info(k).get("exists")):
                return k.get("id", "")
        ks = self.config.get("kernels", [])
        return ks[0].get("id", "") if ks else ""

    def picks(self):
        """一屏所需的全部可点选项：被代理对象 + 内核，均由 go 自带配置推导。"""
        t = self.targets()
        kpid = self.st.get("kernel_pid")
        kalive = bool(kpid) and proc_info(kpid)[1]
        cur = self.st.get("kernel_preset") if kalive else ""
        rows = []
        for k in self.config.get("kernels", []):
            exe = resolve_path(k.get("exe"))
            ok = bool(exe) and Path(exe).is_file()
            internal = str(k.get("protocol") or "").lower() == "internal"
            info = self._active_info(k)
            rows.append({
                "id": k.get("id", ""), "label": k.get("label", "") or k.get("id", ""),
                "protocol": k.get("protocol", ""),
                "running": bool(kalive and cur == k.get("id")),
                "exe_ok": ok, "has_config": info.get("exists", False),
                "config_file": info.get("file", "—"), "config_size": info.get("size", 0),
                "usable": ok and not internal and info.get("exists", False),
                "note": ("无外部配置，端口由内核自定" if internal else
                         "exe 缺失" if not ok else
                         "缺少生效配置（可一键补齐）" if not info.get("exists") else
                         "go 自带配置已就绪"),
            })
        selected = self._selected_kernel_id()
        return {"ok": True, "targets": t["items"], "kernels": rows,
                "active_objects": t["active_objects"],
                "current_target_label": t["current_label"],
                "current_kernel": cur, "selected_kernel": selected,
                "kernel_running": kalive, "port": t["port"]}

    def switch_target(self, target_id):
        """兼容旧调用：单对象切换 = 把 active_objects 设为 [target_id]（none 清空）。"""
        tid = str(target_id or "")
        if tid == "none":
            ids = []
        elif tid == "system":
            ids = ["system"]
        else:
            objs = {o.get("id") for o in (self.config.get("proxy", {}).get("objects") or [])}
            if tid not in objs:
                return {"ok": False, "error": f"未知的代理目标 {tid}"}
            ids = [tid]
        return self.set_active_objects(ids)

    def set_active_objects(self, ids):
        """多选切换：把 active_objects 设为给定 id 集合，内核不重启（差异对齐）。"""
        ids = [str(x) for x in (ids or [])]
        px = self.config.get("proxy") or {}
        objs = {o.get("id"): o for o in (px.get("objects") or [])}
        norm = []
        for i in ids:
            if i == "none":
                norm = []  # 仅内核：清掉其它
                break
            if i == "system" or i in objs:
                if i not in norm:
                    norm.append(i)
        with self.lock:
            cfg = json.loads(json.dumps(self.config))
            cfg["proxy"]["active_objects"] = norm
            # 兼容旧字段：根据 active 反推 scope
            cfg["proxy"]["scope"] = ("system" if "system" in norm
                                     else (norm and "browser") or "none")
            r = self.save_config(cfg)
            if not r.get("ok"):
                return r
            kpid = self.st.get("kernel_pid")
            kalive = bool(kpid) and proc_info(kpid)[1]
        # 锁外：启停职责在本页。选了对象就把代理挂上去——
        # 内核没跑→起「内核页选中的核」；正在跑的核≠选中核→切到选中的；一致→直接挂代理。
        # start / switch_kernel 内部都会按已保存的 active_objects 应用作用域。
        warn = ""
        sel = self._selected_kernel_id()
        if norm and not kalive:
            if not sel:
                warn = "没有可用内核预设，无法自动启动内核"
            else:
                sr = self.start(sel)
                if not sr.get("ok"):
                    warn = "内核启动失败：" + (sr.get("error") or "")
                else:
                    kalive = True
        elif norm and kalive and sel and self.st.get("kernel_preset") != sel:
            sr = self.switch_kernel(sel)
            if not sr.get("ok"):
                warn = "切换到选中内核失败：" + (sr.get("error") or "")
            else:
                kalive = True
        if kalive:
            protocol = str(self.st.get("protocol") or "mixed")
            _, scope_warn = self._apply_scope(int(self.config["proxy"]["unified_port"]), protocol)
            if scope_warn:
                warn = (warn + "；" if warn else "") + scope_warn
        self.log(f"切换代理对象 -> {norm}（内核运行={kalive}）")
        return {"ok": True, "active_objects": norm, "kernel_running": kalive,
                "warning": warn}

    def object_add(self, obj):
        """新建一个具名代理对象（浏览器 + 独立 profile + 自定义名字）。"""
        if not isinstance(obj, dict):
            return {"ok": False, "error": "对象必须是对象"}
        name = str(obj.get("name") or "").strip()
        path = str(obj.get("path") or "").strip().strip('"')
        if not name:
            return {"ok": False, "error": "请填写对象名称（自定义命名）"}
        if not path or not Path(path).is_file():
            return {"ok": False, "error": "浏览器 exe 路径不存在，请选择一个有效的 exe"}
        oid = str(obj.get("id") or "").strip() or ("obj-" + _stamp())
        with self.lock:
            cfg = json.loads(json.dumps(self.config))
            objs = cfg.setdefault("proxy", {}).setdefault("objects", [])
            # _stamp() 只到秒：同秒连加会撞 id，自动加序号重试
            base, n = oid, 2
            while any(o.get("id") == oid for o in objs):
                oid = f"{base}-{n}"
                n += 1
            if any(o.get("name") == name for o in objs):
                return {"ok": False, "error": f"名称「{name}」已被占用"}
            objs.append({
                "id": oid, "name": name, "kind": "browser", "path": path,
                "profile": str(obj.get("profile") or "").strip(),
                "proxy_server": str(obj.get("proxy_server") or "").strip(),
                "extra_args": str(obj.get("extra_args") or "").strip(),
                "home_url": str(obj.get("home_url") or "about:blank").strip() or "about:blank",
            })
            self.save_config(cfg)
            self.log(f"新建代理对象 {name}（{oid}）path={path}")
            return {"ok": True, "id": oid, "name": name}

    def object_update(self, oid, patch):
        with self.lock:
            cfg = json.loads(json.dumps(self.config))
            objs = cfg.setdefault("proxy", {}).setdefault("objects", [])
            o = next((x for x in objs if x.get("id") == oid), None)
            if not o:
                return {"ok": False, "error": f"找不到对象 {oid}"}
            for k in ("name", "path", "profile", "proxy_server", "extra_args", "home_url"):
                if k in patch:
                    v = str(patch[k] or "").strip()
                    if k == "path" and v and not Path(v).is_file():
                        return {"ok": False, "error": "浏览器 exe 路径不存在"}
                    o[k] = v
            if not o.get("home_url"):
                o["home_url"] = "about:blank"
            self.save_config(cfg)
            self.log(f"更新代理对象 {oid}")
            return {"ok": True}

    def object_delete(self, oid):
        with self.lock:
            cfg = json.loads(json.dumps(self.config))
            objs = cfg.setdefault("proxy", {}).setdefault("objects", [])
            objs = [o for o in objs if o.get("id") != oid]
            cfg["proxy"]["objects"] = objs
            cfg["proxy"]["active_objects"] = [a for a in cfg["proxy"].get("active_objects", []) if a != oid]
            self.save_config(cfg)
            # 若正在运行，立即摘掉该对象的浏览器进程
            if any(b.get("obj_id") == oid for b in (self.st.get("browser_pids") or [])):
                self._apply_scope(int(cfg["proxy"]["unified_port"]),
                                  str(self.st.get("protocol") or "mixed"))
            self.log(f"删除代理对象 {oid}")
            return {"ok": True}

    def switch_kernel(self, preset_id):
        """点哪个内核就切到哪个：停旧内核、起新内核，代理对象保持不变。"""
        preset = self._preset(preset_id)
        if not preset:
            return {"ok": False, "error": f"找不到内核预设 {preset_id}"}
        exe = resolve_path(preset.get("exe"))
        if not exe or not Path(exe).is_file():
            return {"ok": False, "error": "该内核 exe 不存在，无法切换"}
        if str(preset.get("protocol") or "").lower() == "internal":
            return {"ok": False, "error": "该内核无外部配置、端口由程序内部决定，不纳入统一切换"}
        with self.lock:
            old = self.st.get("kernel_preset") or ""
            kpid = self.st.get("kernel_pid")
            was_alive = bool(kpid) and proc_info(kpid)[1]
            if was_alive:
                self.stop()  # 还原系统代理 / 关浏览器 / 停内核，随后由 start 按原范围重建
            r = self.start(preset_id)
            if not r.get("ok"):
                self.log(f"切换内核 {preset_id} 失败，尝试恢复 {old or '(无)'}")
                if was_alive and old:
                    self.start(old)
                return r
            self.log(f"切换内核 {old or '(无)'} -> {preset_id}（代理目标保持不变）")
            r["switched_from"] = old or ""
            return r

    def select_kernel(self, preset_id):
        """内核页点卡片＝只选中（持久化偏好），不启动 / 停止内核。

        启停由「代理对象」页负责：选对象时 set_active_objects 按这个选择起核或切核。
        """
        preset = self._preset(preset_id)
        if not preset:
            return {"ok": False, "error": f"找不到内核预设 {preset_id}"}
        with self.lock:
            self.st["selected_kernel"] = preset_id
            self._save_state()
        self.log(f"选中内核 {preset_id}（仅选择，未启停）")
        return {"ok": True, "selected_kernel": preset_id}

    def local_ensure(self):
        """「没有就自己造」：按 go 自带 kernels\\ 补齐生效配置与浏览器候选。

        不联网、不改用户填写的 proxy.browser.path、不写节点内容到日志。
        """
        cfg = json.loads(json.dumps(self.config))
        added_cfg, added_browser, missing = [], [], []
        for k in cfg.get("kernels", []):
            kid = str(k.get("id") or "")
            exe = resolve_path(k.get("exe"))
            if not exe or not Path(exe).is_file():
                missing.append(kid + "（exe 缺失）")
            if str(k.get("protocol") or "").lower() == "internal":
                continue
            ap = self._active_path(k)
            if ap.exists():
                continue
            src = resolve_path(k.get("config_path"))
            if src and Path(src).is_file():
                shutil.copy2(src, ap)
                added_cfg.append(ap.name)
                self.log(f"已用 go 自带配置补齐生效副本 preset={kid}")
            else:
                missing.append(kid + "（缺本地配置原件）")
        # 浏览器候选不写回 config.json：targets() 每次动态把本机扫描结果合并进来，
        # 既保证「都列出来」，也不擅改用户配置文件。
        cur = [str(b.get("path") or "").strip().lower()
               for b in (cfg["proxy"].get("browsers") or [])]
        for x in self._scan_cached():
            p = str(x.get("path") or "").strip()
            if not p or p.lower() in cur:
                continue
            cur.append(p.lower())
            added_browser.append(p)
        return {"ok": True, "added_config": added_cfg, "added_browser": added_browser,
                "missing": missing,
                "active_files": sorted(p.name for p in ACTIVE.iterdir() if p.is_file()),
                "browsers": len(cur)}

    def _pipeline(self):
        """把「哪个内核 → 哪个端口 → 哪份配置 → 代理给谁 → 出口通不通」串成一条链路。

        之前 state() 只是把字段摊平返回，面板上呈现为一堆零散状态项，用户看不出
        先启动了谁、代理到底作用在哪个浏览器还是系统全局。这里给出结构化步骤、
        一句人话总结和下一步建议，前端不需要自己拼字段。
        """
        px = self.config.get("proxy") or {}
        port = int(px.get("unified_port") or 17890)
        active = list(px.get("active_objects") or [])
        objs = {o.get("id"): o for o in (px.get("objects") or [])}
        kpid = self.st.get("kernel_pid")
        kalive = bool(kpid) and proc_info(kpid)[1]
        bpids = {b.get("obj_id"): b for b in (self.st.get("browser_pids") or [])}
        preset = self._preset(self.st.get("kernel_preset")) or {}
        protocol = str(self.st.get("protocol") or preset.get("protocol") or "")
        proxy_server = self._default_proxy_server(port, protocol)
        listening = self.port_open(port)
        try:
            owner = self.port_owner(port) if listening else {}
        except Exception:
            owner = {}
        cur_en, cur_sv, cur_ac = self._read_proxy()
        run_copy = str(self.st.get("run_copy") or "")
        active_info = self._active_info(preset) if preset else {"exists": False, "file": "—"}
        probe = self.probe_result or {}

        # 逐个作用对象：none / system / 浏览器对象（可同时多个）
        target_subs = []
        rows4 = []
        for oid in active:
            if oid == "none":
                continue
            if oid == "system":
                modified = bool(self.st.get("system_proxy_modified"))
                target_subs.append("系统全局 HKCU" + ("（已生效）" if modified else "（未生效）"))
                rows4.append(["系统全局 HKCU",
                              f"ProxyEnable={cur_en} · ProxyServer={cur_sv or '(空)'} · "
                              f"AutoConfigURL={cur_ac or '(空)'} · "
                              + ("本项目已设置(PAC分流)，停止时还原" if modified else "未被本项目设置")])
                continue
            o = objs.get(oid)
            b = bpids.get(oid)
            alive = bool(b and proc_info(b.get("pid"))[1])
            name = (o or {}).get("name") or oid
            if alive:
                target_subs.append(f"{name} · PID {b.get('pid')}")
                rows4.append([name, f"PID {b.get('pid')} · profile={b.get('profile')} · "
                                   f"代理={b.get('proxy')}"])
            else:
                target_subs.append(f"{name}（未运行）")
                rows4.append([name, (o or {}).get("path") or "—（配置的目标，尚未启动）"])
        if not target_subs:
            target_subs = ["无代理目标（仅内核）"]
            rows4 = [["代理对象", "无 · 内核在跑也不等于能上网；点「代理对象」页选择要代理的对象"]]

        scope_cn = " · ".join(target_subs)

        kernel = {
            "running": kalive, "preset": preset.get("id", ""),
            "label": preset.get("label", "") or preset.get("id", ""),
            "pid": kpid if kalive else None,
            "exe": str(self.st.get("kernel_exe") or ""),
            "cmd": " ".join(self.st.get("kernel_cmd") or []),
            "started_at": self.st.get("started_at") or "",
            "protocol": protocol,
        }
        port_obj = {"number": port, "listening": listening,
                    "owner_pid": (owner or {}).get("pid"),
                    "owner_exe": (owner or {}).get("exe", ""),
                    "proxy_server": proxy_server}
        config_obj = {
            "active_file": active_info.get("file", "—"),
            "active_exists": active_info.get("exists", False),
            "sha256": (self.st.get("config_sha256") or "")[:16],
            "source": self.st.get("config_source") or "",
            "run_copy": Path(run_copy).name if run_copy else "",
            "port_changes": self.st.get("port_changes") or [],
            "warning": self.st.get("port_warning") or "",
        }
        outlet_short = ("出口 HTTP " + str(probe.get("http", "?"))) if probe else "出口未探测"
        any_browser_up = any(proc_info(b.get("pid"))[1] for b in bpids.values())
        system_up = ("system" in active and self.st.get("system_proxy_modified"))
        link_ok = kalive and bool(active) and (system_up or any_browser_up)

        steps = [
            {"n": 1, "key": "kernel", "title": "内核", "tone": "ok" if kalive else "off",
             "main": kernel["label"] or "未启动",
             "sub": f"PID {kpid}" if kalive else "尚未启动",
             "rows": [["预设 id", kernel["preset"] or "—"],
                      ["exe", kernel["exe"] or "—"],
                      ["入站协议", protocol or "—"],
                      ["启动时间", kernel["started_at"] or "—"],
                      ["完整命令行", kernel["cmd"] or "—"]]},
            {"n": 2, "key": "port", "title": "统一端口", "tone": "ok" if listening else "off",
             "main": f"127.0.0.1:{port}", "sub": "监听中" if listening else "未监听",
             "rows": [["占用进程", f"PID {(owner or {}).get('pid', '—')}" if listening else "—"],
                      ["代理地址", proxy_server],
                      ["所有内核共用", "是（切换内核不用重配浏览器）"]]},
            {"n": 3, "key": "config", "title": "生效配置", "tone": "ok" if active_info.get("exists") else "off",
             "main": config_obj["active_file"], "sub": "sha " + (config_obj["sha256"] or "—")[:12],
             "rows": [["来源", config_obj["source"] or "—"],
                      ["端口副本", config_obj["run_copy"] or "未生成"],
                      ["端口改写", "；".join(config_obj["port_changes"]) or "无"],
                      ["启动提示", config_obj["warning"] or "无"]]},
            {"n": 4, "key": "target", "title": "代理对象",
             "tone": "ok" if link_ok else "warn",
             "main": ("无代理对象" if not [a for a in active if a != "none"]
                      else f"{len([a for a in active if a != 'none'])} 个对象"),
             "sub": ("仅内核，谁都不代理" if not active else "点击「代理对象」页增删或切换"),
             "rows": [["统一代理地址", proxy_server]] + rows4},
            {"n": 5, "key": "outlet", "title": "出口",
             "tone": "ok" if probe.get("ok") else ("warn" if probe else "off"),
             "main": outlet_short, "sub": (probe.get("body") or probe.get("at") or "尚未探测"),
             "rows": [["HTTP 状态", probe.get("http", "—")],
                      ["出口 IP / 正文", (probe.get("body") or "—")[:60]],
                      ["耗时", f"{probe.get('sec', '—')} s"],
                      ["判定客户端", probe.get("client", "—")],
                      ["探测时间", probe.get("at", "—")]]},
        ]

        if not kalive:
            next_action = ("到「代理对象」页点选要代理的对象，即可启动当前选中的内核。"
                           "所有内核共用 127.0.0.1:%d，换内核不用重配浏览器。" % port)
        elif not active:
            next_action = "当前「仅内核」，没有任何程序走代理。点「代理对象」页选择浏览器或系统全局立即切换。"
        elif not link_ok:
            next_action = "已选代理对象但链路未真正生效：浏览器未启动请点卡片重新拉起；系统全局请确认 HKCU 是否已被本项目设置。"
        elif not probe:
            next_action = "链路已建立，但还没验过出口。点「测出口」联网一次看真实结果（不后台轮询）。"
        elif probe.get("ok"):
            next_action = "链路已通：内核 → 统一端口 → " + scope_cn + " → " + outlet_short + "。"
        else:
            next_action = "出口探测未成功，先看第 5 步的错误信息，再检查内核日志与节点配置。"

        chain_text = " → ".join([
            (kernel["label"] or "未启动内核") + (f" (PID {kpid})" if kalive else ""),
            f"127.0.0.1:{port}",
            scope_cn,
            outlet_short,
        ])
        return {
            "running": kalive, "scope": scope_cn, "scope_cn": scope_cn,
            "kernel": kernel, "port": port_obj, "config": config_obj, "outlet": probe,
            "steps": steps, "chain_text": chain_text, "next_action": next_action,
        }

    def state(self):
        pid = self.st.get("kernel_pid")
        alive = bool(pid) and proc_info(pid)[1]
        # 内核进程已死（Ctrl+C / 外部杀掉）：还原系统代理并把代理对象切回「关闭」，
        # 避免面板仍把上次选中的对象高亮成「生效中」而其实什么都没在代理。
        # 清空 kernel_pid 让这里只触发一次；stop() 正常停止时本来就会清 pid，不受影响。
        if not alive and pid:
            if self.st.get("system_proxy_modified"):
                self.restore_proxy()
            self._clear_active_objects("内核进程已退出")
            self.st["kernel_pid"] = None
            self.st["kernel_exe"] = ""
            self._save_state()
            self.log(f"内核进程 pid={pid} 已不存在，系统代理已还原、代理对象切回「关闭」")
        bpid = self.st.get("browser_pid")
        balive = bool(bpid) and proc_info(bpid)[1]
        px = self.config.get("proxy") or {}
        cur_browser = px.get("browser") or {}
        bpath = str(cur_browser.get("path") or "")
        cur_en, cur_sv, cur_ac = self._read_proxy()
        return {
            "service": "online",
            "kernels_running": 1 if alive else 0,
            "pid": pid if alive else None,
            "port": (self._preset(self.st.get("kernel_preset")) or {}).get("port")
                    or self.config["proxy"]["unified_port"],
            "unified_port": self.config["proxy"]["unified_port"],
            "preset": self.st.get("kernel_preset") or "",
            "protocol": self.st.get("protocol") or "",
            "config_source": self.st.get("config_source") or "",
            "config_sha256": self.st.get("config_sha256") or "",
            "started_at": self.st.get("started_at") or "",
            "port_changes": self.st.get("port_changes") or [],
            "port_warning": self.st.get("port_warning") or "",
            "scope": px.get("scope", "none"),
            "system_proxy_modified": bool(self.st.get("system_proxy_modified")),
            "proxy_original": self.st.get("proxy_original") or {},
            "proxy_current": {"enable": cur_en, "server": cur_sv},
            "service_bind": self.config["service"].get("bind"),
            "service_port": self.config["service"].get("port"),
            # 逐内核状态、浏览器状态、源站状态、最近一次出口探测（均为第二/三轮补全）
            "kernels": self._kernel_rows(),
            "sources": self.source_summary(),
            "template_count": len(self.config.get("templates", [])),
            "browser_pids": self.st.get("browser_pids") or [],
            "browser_running": any(proc_info(b.get("pid"))[1]
                                  for b in (self.st.get("browser_pids") or [])),
            "probe": self.probe_result,
            # 一条能直接读懂的完整运行链路（哪个内核 / 哪个端口 / 代理给谁 / 出口通不通）
            "pipeline": self._pipeline(),
            # 一屏可点选的全部被代理对象与内核，均由 go 自带配置推导
            "picks": self.picks(),
        }

    # ---------------------------------------------------------------- 配置内容

    def config_text(self, preset_id):
        preset = self._preset(preset_id)
        if not preset:
            return {"ok": False, "error": "预设不存在"}
        ap = self._ensure_active(preset)
        return {"ok": True, "text": ap.read_text(encoding="utf-8", errors="replace") if ap else ""}

    def config_save_text(self, preset_id, text):
        preset = self._preset(preset_id)
        if not preset:
            return {"ok": False, "error": "预设不存在"}
        with self.lock:
            ap = self._active_path(preset)
            if ap.exists():
                shutil.copy2(ap, SNAPSHOTS / f"{_stamp()}-{_safe(preset_id)}-manual{ap.suffix}")
            ap.write_text(str(text), encoding="utf-8")
            sha = hashlib.sha256(ap.read_bytes()).hexdigest()
            self.st["config_source"] = "manual://panel-edit"
            self.st.setdefault("config_sources", {})[preset_id] = "manual://panel-edit"
            self.st["config_sha256"] = sha
            self._save_state()
            self.log(f"面板内编辑已保存 preset={preset_id} sha256={sha[:16]}")
            return {"ok": True, "sha256": sha}

    # ---------------------------------------------------------------- 更新事务

    def _build_url(self, template, slot):
        src = next((s for s in self.config.get("sources", [])
                    if s.get("id") == template.get("source_id")), None)
        if not src:
            raise ValueError("配置源不存在")
        if not src.get("enabled", True):
            raise ValueError("配置源已停用")
        path = template["path_pattern"].format(
            channel=template["channel"], n=slot, file=template["target_file"])
        return src, src["base_url"].rstrip("/") + "/" + path.lstrip("/")

    def _validate(self, text, target_file):
        u = self.config.get("update") or {}
        size = len(text.encode("utf-8", errors="replace"))
        if size < int(u.get("min_size", 64)) or size > int(u.get("max_size", 2097152)):
            return False, f"大小 {size} B 不在允许范围"
        low = text.lstrip().lower()
        if low.startswith("<") or "<html" in low[:400] or "<!doctype" in low[:400]:
            return False, "返回的是 HTML 错误页，不是配置"
        if target_file.endswith(".json"):
            try:
                obj = json.loads(text)
            except Exception as e:
                return False, f"JSON 无法解析：{e}"
            if not isinstance(obj, (dict, list)):
                return False, "JSON 顶层不是对象或数组"
        else:
            # YAML 宽松校验：shadowquic 是 inbound/outbound 开头的合法 YAML，
            # 不能只认 proxies: 这类 clash 专用键。
            if not re.search(r"(?m)^\s*[A-Za-z_][\w-]*\s*:", text) and not re.search(r"(?m)^\s*-\s", text):
                return False, "配置格式无法识别"
            # 公共源偶发把两份配置拼进同一个文件（顶层键整组重复）。YAML 不允许
            # 同级重复键，clash/meta 会 Parse config error 且启动失败；零依赖环境
            # 下用顶层键去重做轻量拦截，避免坏配置被 prepare/commit 写入 active/。
            top = re.findall(r"(?m)^([A-Za-z_][\w-]*)\s*:", text)
            if len(top) != len(set(top)):
                dups = sorted({k for k in top if top.count(k) > 1})
                return False, f"YAML 顶层键重复（{len(dups)} 个）：疑似多份配置拼接"
        return True, ""

    @staticmethod
    def _port_alive(host, port, timeout=0.5):
        s = socket.socket()
        s.settimeout(timeout)
        try:
            s.connect((host, int(port)))
            return True
        except Exception:
            return False
        finally:
            s.close()

    def _fetch(self, template_id, slot):
        tpl = next((t for t in self.config.get("templates", [])
                    if t.get("id") == template_id), None)
        if not tpl:
            raise ValueError("路径模板不存在")
        if not tpl.get("enabled", True):
            raise ValueError("路径模板已停用")
        src, url = self._build_url(tpl, int(slot))
        ctx = None
        if not src.get("verify_tls", True):
            ctx = ssl._create_unverified_context()
        # 不用 urlopen 的全局 opener：系统代理切到 PAC 时 HKCU 的 ProxyServer 会被
        # 写成空串，Windows 的 getproxies_registry() 于是给出 https:// 这种没有 host
        # 的代理，urllib 报 "no host given"；全局 opener 一旦这样建起来就不会重建，
        # 面板重启前所有测试/拉取会一直失败。这里每次显式自建 opener，屏蔽环境
        # 变量与注册表代理发现，只在本项目内核在跑时才按需挂统一端口。
        port = int((self.config.get("proxy") or {}).get("unified_port", 17890))
        attempts = [("直连", {})]
        if self._port_alive("127.0.0.1", port):
            addr = f"http://127.0.0.1:{port}"
            attempts.append(("统一端口", {"http": addr, "https": addr}))
        errors = []
        status, data = 0, b""
        for name, proxies in attempts:
            handlers = [urllib.request.ProxyHandler(proxies)]
            if ctx is not None:
                handlers.append(urllib.request.HTTPSHandler(context=ctx))
            opener = urllib.request.build_opener(*handlers)
            # 每次新建 Request：ProxyHandler 会改写 req 的 host / _tunnel_host。
            req = urllib.request.Request(url, headers={"User-Agent": "go-panel/1"})
            try:
                with opener.open(req, timeout=15) as r:
                    status, data = r.status, r.read()
                break
            except urllib.error.HTTPError as e:
                raise ValueError(f"HTTP {e.code}" + ("（限流，非永久失效）" if e.code == 429 else ""))
            except Exception as e:
                errors.append(f"{name}：{e}")
        else:
            raise ValueError("请求失败（" + "；".join(errors) + "）")
        if status != 200:
            raise ValueError(f"HTTP {status}")
        text = data.decode("utf-8", errors="replace")
        ok, why = self._validate(text, tpl["target_file"])
        if not ok:
            raise ValueError(why)
        label = f"{src['id']}/{tpl['id']}/slot{slot}"
        return tpl, src, label, text

    def _mark_source(self, source_id, ok, err=""):
        changed = False
        for s in self.config.get("sources", []):
            if s.get("id") == source_id:
                s["status"] = "可用" if ok else ("限流" if "429" in err else "失败")
                s["last_ok"] = _now() if ok else s.get("last_ok", "")
                s["last_error"] = "" if ok else err
                changed = True
        if changed:
            try:
                shutil.copy2(CONFIG_PATH, CONFIG_PATH.with_name("config.json.bak"))
                _write_json_atomic(CONFIG_PATH, self.config)
            except Exception:
                pass

    def source_test(self, template_id, slot):
        try:
            _tpl, src, label, text = self._fetch(template_id, slot)
            self._mark_source(src["id"], True)
            self.log(f"源站测试成功 source={label} size={len(text.encode('utf-8'))}")
            return {"ok": True, "label": label, "size": len(text.encode("utf-8")),
                    "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest()}
        except Exception as e:
            self.log(f"源站测试失败 template={template_id} slot={slot} 原因={e}")
            return {"ok": False, "error": str(e)}

    def prepare_fetch(self, template_id, slot, preset_id):
        """两阶段事务第一段：只下载到 staging，不覆盖任何生效配置。"""
        preset = self._preset(preset_id)
        if not preset:
            return {"ok": False, "error": "预设不存在"}
        try:
            tpl, src, label, text = self._fetch(template_id, slot)
        except Exception as e:
            tpl = next((t for t in self.config.get("templates", [])
                        if t.get("id") == template_id), None)
            self._mark_source(tpl.get("source_id", "") if tpl else "", False, str(e))
            self.log(f"拉取失败 template={template_id} slot={slot} 原因={e}（未覆盖本地配置）")
            return {"ok": False, "error": str(e), "committed": False}
        self._mark_source(src["id"], True)
        staging = STAGING / f"{_stamp()}-{_safe(preset_id)}{Path(tpl['target_file']).suffix or '.txt'}"
        staging.write_text(text, encoding="utf-8")
        ap = self._active_path(preset)
        old = ap.read_text(encoding="utf-8", errors="replace") if ap.exists() else ""
        diff = "".join(difflib.unified_diff(
            old.splitlines(True), text.splitlines(True),
            fromfile="当前生效配置", tofile="待落盘配置"))
        token = secrets.token_hex(16)
        self.pending[token] = {
            "preset_id": preset_id, "staging": str(staging),
            "label": label, "created": time.time(),
        }
        self.log(f"prepare 完成 source={label} 生成 diff，等待用户确认")
        return {"ok": True, "token": token, "diff": diff, "source": label,
                "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
                "size": len(text.encode("utf-8"))}

    def commit(self, token):
        """两阶段事务第二段：必须持 prepare 返回的一次性令牌才落盘。"""
        with self.lock:
            info = self.pending.pop(token, None)
            if not info:
                return {"ok": False, "error": "确认令牌无效或已使用"}
            staging = Path(info["staging"])
            if not staging.is_file():
                return {"ok": False, "error": "暂存文件已失效，请重新拉取"}
            preset = self._preset(info["preset_id"])
            if not preset:
                return {"ok": False, "error": "预设已不存在"}
            ap = self._active_path(preset)
            # 顺序：停内核 -> 备份 -> 落盘 -> 记 hash 与来源
            if self.st.get("kernel_pid") and proc_info(self.st["kernel_pid"])[1]:
                self.stop()
            if ap.exists():
                shutil.copy2(ap, SNAPSHOTS / f"{_stamp()}-{_safe(preset['id'])}{ap.suffix}")
            os.replace(staging, ap)
            sha = hashlib.sha256(ap.read_bytes()).hexdigest()
            self.st["config_source"] = "fetch://" + info["label"]
            self.st["config_sha256"] = sha
            self.st.setdefault("config_sources", {})[preset["id"]] = "fetch://" + info["label"]
            self._save_state()
            self._trim_snapshots()
            self.log(f"commit 完成 source={info['label']} sha256={sha[:16]}")
            return {"ok": True, "sha256": sha, "source": info["label"],
                    "need_restart": True}

    def _trim_snapshots(self):
        keep = int((self.config.get("snapshots") or {}).get("keep", 10))
        files = sorted(SNAPSHOTS.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True)
        for p in files[keep:]:
            if p.is_file() and p.parent.resolve() == SNAPSHOTS.resolve():
                p.unlink()

    def set_scope(self, scope, browser=None):
        if scope not in ("none", "browser", "system"):
            return {"ok": False, "error": "代理范围只能是 none / browser / system（TUN 本版置灰）"}
        cfg = json.loads(json.dumps(self.config))
        cfg["proxy"]["scope"] = scope
        if browser:
            cfg["proxy"]["browser"].update(browser)
        return self.save_config(cfg)

    # ---------------------------------------------------------------- 全景矩阵

    def _active_info(self, preset):
        ap = self._active_path(preset)
        try:
            if not ap.is_file():
                return {"exists": False, "file": ap.name, "size": 0, "sha256": "", "mtime": ""}
            st = ap.stat()
            return {
                "exists": True, "file": ap.name, "size": st.st_size,
                "sha256": hashlib.sha256(ap.read_bytes()).hexdigest()[:16],
                "mtime": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(st.st_mtime)),
            }
        except Exception:
            return {"exists": False, "file": ap.name, "size": 0, "sha256": "", "mtime": ""}

    def source_summary(self):
        return [{
            "id": s.get("id", ""), "label": s.get("label", ""),
            "status": s.get("status", "未验证"),
            "last_ok": s.get("last_ok", ""), "last_error": s.get("last_error", ""),
            "enabled": bool(s.get("enabled", True)),
        } for s in self.config.get("sources", [])]

    def _legacy_source_map(self):
        """兼容本功能上线前的 commit：那时只记了全局 config_source，没按预设分记。
        从 fetch://<source>/<template_id>/slot<n> 反查模板绑定，给对应内核补一个来源。"""
        gcs = self.st.get("config_source") or ""
        if not gcs.startswith("fetch://"):
            return {}
        parts = gcs[len("fetch://"):].split("/")
        tid = parts[1] if len(parts) > 1 else ""
        t = next((x for x in self.config.get("templates", []) if x.get("id") == tid), None)
        return {t["preset_id"]: gcs} if t and t.get("preset_id") else {}

    def _kernel_rows(self):
        kpid = self.st.get("kernel_pid")
        alive = bool(kpid) and proc_info(kpid)[1]
        cur = self.st.get("kernel_preset")
        tpls = self.config.get("templates", [])
        by_preset = self.st.get("config_sources") or {}
        legacy = self._legacy_source_map()
        rows = []
        for k in self.config.get("kernels", []):
            ways = [t for t in tpls if t.get("preset_id") == k.get("id")]
            exe = resolve_path(k.get("exe"))
            rows.append({
                "id": k.get("id", ""), "label": k.get("label", ""),
                "protocol": k.get("protocol", ""), "port": k.get("port"),
                "running": bool(alive and cur == k.get("id")),
                "exe_ok": bool(exe) and Path(exe).is_file(),
                "has_config": bool(k.get("config_path")),
                "active": self._active_info(k),
                "source": by_preset.get(k.get("id")) or legacy.get(k.get("id")) or
                          "local://active/" + self._active_path(k).name,
                "ways": len(ways),
                "slots": sum(len(t.get("slots") or []) for t in ways),
            })
        return rows

    def update_matrix(self):
        """所有内核 × 所有更新方式的只读全景：不联网、不落盘、不打印 URL 到日志。"""
        sources = {s.get("id"): s for s in self.config.get("sources", [])}
        by_preset = self.st.get("config_sources") or {}
        legacy = self._legacy_source_map()
        kernels = []
        for k in self.config.get("kernels", []):
            ways = []
            for t in self.config.get("templates", []):
                if t.get("preset_id") != k.get("id"):
                    continue
                src = sources.get(t.get("source_id"), {})
                for slot in (t.get("slots") or []):
                    try:
                        _s, url = self._build_url(t, int(slot))
                    except Exception:
                        url = ""
                    ways.append({
                        "template_id": t.get("id", ""), "slot": int(slot),
                        "source_id": t.get("source_id", ""),
                        "source_label": src.get("label", ""),
                        "channel": t.get("channel", ""), "variant": t.get("variant", ""),
                        "target_file": t.get("target_file", ""),
                        "url": url,
                        "enabled": bool(t.get("enabled", True)) and bool(src.get("enabled", True)),
                        "source_status": src.get("status", "未验证"),
                        "last_ok": src.get("last_ok", ""),
                        "last_error": src.get("last_error", ""),
                    })
            kernels.append({
                "id": k.get("id", ""), "label": k.get("label", ""),
                "protocol": k.get("protocol", ""),
                "has_config": bool(k.get("config_path")),
                "active": self._active_info(k),
                "source": by_preset.get(k.get("id")) or legacy.get(k.get("id")) or
                          "local://active/" + self._active_path(k).name,
                "ways": ways,
            })
        return {
            "ok": True, "kernels": kernels, "sources": self.source_summary(),
            "template_count": len(self.config.get("templates", [])),
            "way_count": sum(len(k["ways"]) for k in kernels),
            "config_source": self.st.get("config_source") or "",
            "config_sha256": (self.st.get("config_sha256") or "")[:16],
        }

    # ---------------------------------------------------------------- 独立代理浏览器

    @staticmethod
    def _default_proxy_server(port, protocol):
        return (f"socks5://127.0.0.1:{port}" if str(protocol).lower() in ("socks5", "socks")
                else f"http://127.0.0.1:{port}")

    def browser_list(self):
        px = self.config.get("proxy") or {}
        items = []
        for o in (px.get("objects") or []):
            p = str(o.get("path") or "")
            items.append({
                "id": o.get("id", ""), "label": o.get("name", o.get("id", "")), "path": p,
                "exists": bool(p) and Path(p).is_file(), "builtin": False,
            })
        for b in (px.get("browsers") or []):
            path = str(b.get("path") or "")
            items.append({
                "id": b.get("id", ""), "label": b.get("label", ""), "path": path,
                "exists": bool(path) and Path(path).is_file(), "builtin": True,
            })
        bp = str((px.get("browser") or {}).get("path") or "")
        return {
            "ok": True, "items": items,
            "current_path": bp, "current_valid": bool(bp) and Path(bp).is_file(),
            "user_data_dir": str((px.get("browser") or {}).get("user_data_dir") or ""),
            "proxy_server": str((px.get("browser") or {}).get("proxy_server") or ""),
            "extra_args": str((px.get("browser") or {}).get("extra_args") or ""),
            "scope": px.get("scope", "none"),
            "managed_count": len(self.st.get("browser_pids") or []),
            "kernel_running": bool(self.st.get("kernel_pid") and proc_info(self.st["kernel_pid"])[1]),
        }

    def browser_scan(self):
        """只读浅层扫描本机常见浏览器 exe，显式点「扫描浏览器」才执行，不改任何文件。"""
        pf = os.environ.get("ProgramFiles", r"C:\Program Files")
        pf86 = os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")
        local = os.environ.get("LOCALAPPDATA", "")
        roots = [
            Path(pf) / "Google" / "Chrome" / "Application",
            Path(pf86) / "Google" / "Chrome" / "Application",
            Path(pf) / "Microsoft" / "Edge" / "Application",
            Path(pf86) / "Microsoft" / "Edge" / "Application",
        ]
        if local:
            roots.append(Path(local) / "Google" / "Chrome" / "Application")
            roots.append(Path(local) / "Microsoft" / "Edge" / "Application")
        found = {}
        for root in roots:
            try:
                if not root.is_dir():
                    continue
                for pat in ("chrome.exe", "msedge.exe", "*/chrome.exe", "*/msedge.exe",
                            "*/*/chrome.exe", "*/*/msedge.exe"):
                    for p in root.glob(pat):
                        if p.is_file() and p.name.lower() in ("chrome.exe", "msedge.exe"):
                            found[str(p)] = p.name.lower()
            except Exception:
                continue
        # 按「浏览器家族 + 安装根」归组，每组只留真正的启动入口。
        # 为什么去重：Edge 的 Application\<版本>\msedge.exe 只是版本目录里的副本（157 目录 889 MB、
        # 158 目录 1162 MB，两份 msedge.dll 共 700+ MB），不是第二个浏览器 —— 目录不能删，
        # 但把它们都列进下拉框只会让人以为有四个浏览器。真正能双击启动的是 Application\msedge.exe。
        def _ver_key(name):
            return tuple(int(x) for x in re.findall(r"\d+", name)) or (-1,)

        groups = {}
        for path in found:
            p = Path(path)
            family = "Google Chrome" if p.name.lower() == "chrome.exe" else "Microsoft Edge"
            if p.parent.name.lower() == "application":
                anchor = p.parent
            elif p.parent.parent.name.lower() == "application":
                anchor = p.parent.parent
            else:
                anchor = p.parent          # 便携版等：各自独立，不并入安装根
            groups.setdefault((family, str(anchor)), []).append(p)
        out = []
        for (family, _anchor), paths in sorted(groups.items()):
            entry = next((p for p in paths if p.parent.name.lower() == "application"), None)
            if entry is None:              # 没有入口级 exe 时取版本号目录最大的那条
                entry = max(paths, key=lambda p: _ver_key(p.parent.name))
            out.append({"path": str(entry), "label": family + " · " + entry.parent.name})
        out.sort(key=lambda it: it["label"])
        return {"ok": True, "items": out, "count": len(out)}

    # ---------------------------------------------------------------- 出口探测（仅显式触发）

    def _probe_once(self, target, proxy_scheme, proxy_port, timeout):
        """用 Python 标准库 TLS 栈经代理发一次 GET，返回真实 HTTP 状态。

        为什么不再用 curl：这条链路上 curl 的 ClientHello 只 offer http/1.1，
        会在 CONNECT 200 之后 TLS 握手失败（rc 35 / rc 28）；而 Edge、.NET、
        Python OpenSSL 都能正常拿到 200/204。拿 curl 当「能否出网」的判据会
        得到稳定的假阴性 —— 之前「节点不可达」的错误结论就是这么来的。
        """
        u = urllib.parse.urlsplit(target)
        host = u.hostname or ""
        remote_port = u.port or (443 if u.scheme == "https" else 80)
        path = (u.path or "/") + (("?" + u.query) if u.query else "")
        sock = socket.create_connection(("127.0.0.1", proxy_port), timeout=timeout)
        sock.settimeout(timeout)
        try:
            if proxy_scheme == "http":
                req = (f"CONNECT {host}:{remote_port} HTTP/1.1\r\n"
                       f"Host: {host}:{remote_port}\r\n"
                       "Proxy-Connection: keep-alive\r\n\r\n")
                sock.sendall(req.encode("ascii"))
                head = b""
                while b"\r\n\r\n" not in head:
                    chunk = sock.recv(4096)
                    if not chunk:
                        raise OSError("代理在 CONNECT 阶段断开")
                    head += chunk
                    if len(head) > 65536:
                        raise OSError("CONNECT 响应过大")
                line = head.split(b"\r\n", 1)[0].decode("latin1", "replace")
                if " 200 " not in line:
                    parts = line.split(" ")
                    return {"http": parts[1] if len(parts) > 1 else "000",
                            "error": "CONNECT 未建立", "body": ""}
            else:
                # SOCKS5 无认证，域名交给代理侧解析（等价 socks5h）
                sock.sendall(b"\x05\x01\x00")
                nego = sock.recv(2)
                if len(nego) < 2 or nego[0] != 5 or nego[1] != 0:
                    return {"http": "000", "error": "SOCKS5 协商失败", "body": ""}
                hb = host.encode("idna")
                sock.sendall(b"\x05\x01\x00\x03" + bytes([len(hb)]) + hb +
                             remote_port.to_bytes(2, "big"))
                reply = sock.recv(4)
                if len(reply) < 4 or reply[1] != 0:
                    return {"http": "000", "error": "SOCKS5 连接被拒", "body": ""}
                if reply[3] == 1:
                    sock.recv(6)
                elif reply[3] == 3:
                    n = sock.recv(1)[0]
                    sock.recv(n + 2)
                elif reply[3] == 4:
                    sock.recv(18)
            if u.scheme == "https":
                sock = ssl.create_default_context().wrap_socket(sock, server_hostname=host)
            get = (f"GET {path} HTTP/1.1\r\nHost: {host}\r\n"
                   "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                   "AppleWebKit/537.36 Chrome/156.0.0.0 Safari/537.36\r\n"
                   "Accept: */*\r\nConnection: close\r\n\r\n")
            sock.sendall(get.encode("ascii"))
            buf = b""
            while b"\r\n\r\n" not in buf:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                buf += chunk
                if len(buf) > 65536:
                    break
            head, _, rest = buf.partition(b"\r\n\r\n")
            parts = head.split(b"\r\n", 1)[0].decode("latin1", "replace").split(" ")
            return {"http": parts[1] if len(parts) > 1 else "000", "error": "",
                    "body": rest[:160].decode("utf-8", "replace").strip()}
        finally:
            try:
                sock.close()
            except Exception:
                pass

    def outlet_probe(self, url=None, timeout=6):
        """点「测出口」才联网一次：经统一代理端口请求，返回真实可达性。

        curl 在这条链路上会因 TLS 指纹/ALPN 被拒（rc35/rc28），只能当诊断对照，
        不能当判据。返回结构兼容旧版，另加 client / body / error / note。
        """
        port = int(self.config["proxy"].get("unified_port") or 17890)
        protocol = str(self.st.get("protocol") or "mixed").lower()
        pscheme = "socks5" if protocol in ("socks5", "socks") else "http"
        scheme = (f"socks5h://127.0.0.1:{port}" if pscheme == "socks5"
                  else f"http://127.0.0.1:{port}")
        target = str(url or "https://www.gstatic.com/generate_204").strip()
        if not re.match(r"(?i)^https?://", target):
            return {"ok": False, "error": "探测地址必须是 http:// 或 https:// 开头"}
        t = time.time()
        try:
            r = self._probe_once(target, pscheme, port, max(2, int(timeout)))
            code, rc, err, body = r["http"], 0, r["error"], r["body"]
        except Exception as e:
            code, rc, err, body = "000", -1, f"{type(e).__name__}: {e}"[:120], ""
        dt = round(time.time() - t, 2)
        ok = code in ("200", "204", "301", "302")
        self.probe_result = {"ok": ok, "http": code, "rc": rc, "sec": dt,
                             "scheme": scheme.split(":")[0], "at": _now(),
                             "client": "python-ssl", "body": body, "error": err,
                             "note": "curl 会因 TLS 握手失败产生假阴性，已改用 Python TLS 栈判定"}
        self.log(f"出口探测完成 HTTP={code} rc={rc} 耗时={dt}s 客户端=python-ssl")
        return dict(self.probe_result)

    # ---------------------------------------------------------------- 节点池（阶段 4）
    # 节点池 = runtime\pools\nodes.json 编译出的 sing-box 配置，作为 kernels 里的 pool 预设运行。
    # 「原有内核」与「节点管理」共用统一端口 17890，所以这里只做互斥切换，
    # 不动 start() / stop() 的判据（端口被占时 start() 照旧拒绝启动、不杀进程）。

    def _pool(self):
        """取 nodes 模块；缺失时给可读报错。"""
        if node_pool is None:
            raise RuntimeError("节点池模块 nodes.py 不可用：" + _NODES_IMPORT_ERROR)
        return node_pool

    @staticmethod
    def _node_public(n):
        r"""节点 -> 面板可见副本：丢掉原始链接与传输段，凭据字段打码。

        凭据只允许存在于 runtime\pools\nodes.json，接口 / 页面 / 日志都拿不到原文。
        """
        secrets_ = ("password", "uuid", "auth", "psk", "credential", "token")
        out = {}
        for k, v in (n or {}).items():
            if k in ("raw_uri", "extra", "transport", "proto_extra"):
                continue
            out[k] = "****" if (k in secrets_ and v not in (None, "")) else v
        return out

    def nodes_state(self):
        """节点页数据：全部节点（已脱敏）+ meta + pool.json 生成信息。"""
        mod = self._pool()
        all_nodes = mod.load_nodes()
        meta = mod.load_meta()
        pool_path = Path(mod.POOL_JSON)
        try:
            st = pool_path.stat()
            gen = {"path": str(pool_path), "size": st.st_size,
                   "mtime": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(st.st_mtime))}
        except OSError:
            gen = {"path": str(pool_path), "size": 0, "mtime": ""}
        cur, mode_s, pid = None, None, self.st.get("kernel_pid")
        manual = meta.get("manual_tag")
        if (self.st.get("kernel_preset") or "") == "pool" and pid and proc_info(pid)[1]:
            try:
                cur = (self._clash_api("GET", "/proxies/proxy") or {}).get("now")
            except Exception:
                cur = None
            mode_s = "manual" if manual else "auto"
        klive = bool(pid) and proc_info(pid)[1]
        kern = {"running": bool(klive),
                "preset": (self.st.get("kernel_preset") or "") if klive else "",
                "pid": int(pid) if klive else None,
                "pool": bool(klive) and (self.st.get("kernel_preset") or "") == "pool"}
        return {"ok": True, "meta": meta, "gen": gen, "clash_api": mod.CLASH_API,
                "current": cur, "mode": mode_s, "manual_tag": manual, "kernel": kern,
                "nodes": [self._node_public(n) for n in all_nodes]}

    def _clash_api(self, method="GET", path="/proxies/proxy", body=None, timeout=3.0):
        """打内核自带的 clash_api（默认 127.0.0.1:9090）；回环请求一律不走系统代理。"""
        base = node_pool.CLASH_API if node_pool is not None else "127.0.0.1:9090"
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request("http://" + base + path, data=data, method=method,
                                     headers={"Content-Type": "application/json"})
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(
                req, timeout=float(timeout)) as resp:
            raw = resp.read().decode("utf-8", "replace")
        return json.loads(raw) if raw.strip() else {}

    def pool_select(self, tag=None):
        """手动指定出口：让 pool.json 里 selector proxy 指向某条节点（tag 为空则回到 auto）。"""
        if node_pool is None:
            return {"ok": False, "error": "节点池模块 nodes.py 不可用：" + _NODES_IMPORT_ERROR}
        tag = (tag or "").strip() or None
        pid = self.st.get("kernel_pid")
        if (self.st.get("kernel_preset") or "") != "pool" or not pid or not proc_info(pid)[1]:
            return {"ok": False, "error": "节点池内核没在跑，先点『一键生成并应用』"}
        want = "auto"
        if tag:
            rec = next((n for n in node_pool.load_nodes() if n.get("tag") == tag), None)
            if not rec:
                return {"ok": False, "error": "找不到节点 " + tag}
            if not rec.get("enabled"):
                return {"ok": False, "error": "节点 " + tag + " 未启用，先勾选启用再选它"}
            want = tag
        try:
            self._clash_api("PUT", "/proxies/proxy", {"name": want})
            now = (self._clash_api("GET", "/proxies/proxy") or {}).get("now")
        except Exception as exc:
            return {"ok": False, "error": "clash_api 调用失败：%s: %s" % (type(exc).__name__, exc)}
        try:
            node_pool.set_manual(tag)      # 记住选择，下次 rebuild 的 selector.default 跟着走
        except Exception as exc:
            self.log("写 meta.manual_tag 失败: %s" % exc)
        return {"ok": True, "mode": "manual" if tag else "auto", "tag": tag, "now": now}

    def nodes_test(self, workers=8, timeout=5000, url=None):
        """经 clash_api 全量测速（默认 8 并发、单点 5 s），写回 nodes.json 的 delay/last_*。"""
        mod = self._pool()
        _, _, api_port = mod.CLASH_API.partition(":")
        if not self.port_open(int(api_port or 9090)):
            return {"ok": False, "error": f"clash_api {mod.CLASH_API} 未监听：先把节点池内核跑起来再测速"}
        all_nodes = mod.load_nodes()
        targets = [n for n in all_nodes if n.get("enabled") and n.get("tag")]
        if not targets:
            return {"ok": False, "error": "nodes.json 里没有启用的节点"}
        from concurrent.futures import ThreadPoolExecutor
        t0, url = time.time(), url or mod.DELAY_URL
        with ThreadPoolExecutor(max_workers=max(1, min(int(workers), 16))) as ex:
            delays = list(ex.map(lambda n: mod.clash_delay(n["tag"], url, int(timeout)), targets))
        now, ok_n = _now(), 0
        got = {n["tag"]: d for n, d in zip(targets, delays)}
        for n in all_nodes:
            if n.get("tag") in got:
                n["delay_ms"], n["last_test"] = got[n["tag"]], now
                if got[n["tag"]]:
                    n["last_ok"], ok_n = now, ok_n + 1
        meta = dict(mod.load_meta() or {})
        meta.update({"ok": ok_n, "fail": len(targets) - ok_n, "enabled": len(targets),
                     "total_nodes": len(all_nodes),
                     "tested_at": now, "timeout_ms": int(timeout), "workers": int(workers),
                     "url": url, "elapsed_s": round(time.time() - t0, 1)})
        # 阶段 7-C：测速后自动纠偏——当前出口不通就换最快的可用节点（不重建配置、不重启内核）
        try:
            heal = mod.heal_exit(nodes=all_nodes)
        except Exception as exc:
            heal = {"changed": False, "error": "%s: %s" % (type(exc).__name__, exc)}
        meta["auto_exit"] = heal
        with self.lock:
            mod.save_nodes(all_nodes, None, meta)
        self.log(f"节点池测速完成 ok={ok_n} fail={len(targets) - ok_n} 耗时={meta['elapsed_s']}s")
        if heal.get("log"):
            self.log(heal["log"])
        return {"ok": True, "tested": len(targets), "ok_count": ok_n,
                "fail": len(targets) - ok_n, "elapsed_s": meta["elapsed_s"], "meta": meta}

    def nodes_add(self, rec):
        """加一条节点：只收分享链接原文，解析后落 nodes.json（凭据只进那个文件）。"""
        mod = self._pool()
        uri = str((rec or {}).get("uri") or "").strip()
        if not uri:
            return {"ok": False, "error": "缺少节点链接（vmess:// / vless:// / trojan:// / ss://）"}
        p = mod.parse_uri(uri, "manual")
        if not p:
            return {"ok": False, "error": "无法解析该链接（协议不支持或关键字段缺失）"}
        if str(p["net"]).lower() in ("xhttp", "splithttp"):
            return {"ok": False, "error": "sing-box 1.13.13 对 xhttp 支持不全，暂不接收 xhttp 节点"}
        all_nodes = mod.load_nodes()
        if any((n.get("raw_uri") or "") == uri for n in all_nodes):
            return {"ok": False, "error": "该节点已存在"}
        tag = "man-%03d" % (sum(1 for n in all_nodes if n.get("source") == "manual") + 1)
        item = {"id": "man-" + hashlib.sha1(uri.encode("utf-8")).hexdigest()[:10], "tag": tag,
                "remark": p["remark"] or ("%s:%d" % (p["server"], p["port"])), "type": p["type"],
                "server": p["server"], "port": p["port"], "enabled": True, "source": "manual",
                "delay_ms": None, "last_test": None, "last_ok": None, "raw_uri": uri, "note": ""}
        with self.lock:
            all_nodes.append(item)
            mod.save_nodes(all_nodes)
        self.log(f"节点池新增节点 tag={tag} type={p['type']}")
        return {"ok": True, "tag": tag, "node": self._node_public(item)}

    def nodes_delete(self, tag):
        """删一条节点：只按 tag，节点内容与凭据不出现在日志里。"""
        mod = self._pool()
        tag = str(tag or "").strip()
        if not tag:
            return {"ok": False, "error": "缺少 tag"}
        all_nodes = mod.load_nodes()
        keep = [n for n in all_nodes if n.get("tag") != tag]
        if len(keep) == len(all_nodes):
            return {"ok": False, "error": f"没有 tag={tag} 的节点"}
        with self.lock:
            mod.save_nodes(keep)
        self.log(f"节点池删除节点 tag={tag} 剩余={len(keep)}")
        return {"ok": True, "tag": tag, "left": len(keep)}

    def nodes_patch(self, tag, patch):
        """改单节点的启用 / 备注；链接与凭据不允许通过接口修改。"""
        mod = self._pool()
        tag, patch = str(tag or "").strip(), patch or {}
        keys = [k for k in patch if k in ("enabled", "remark", "note")]
        if not tag or not keys:
            return {"ok": False, "error": "缺少 tag，或没有可改字段（只支持 enabled / remark / note）"}
        all_nodes = mod.load_nodes()
        hit = next((n for n in all_nodes if n.get("tag") == tag), None)
        if not hit:
            return {"ok": False, "error": f"没有 tag={tag} 的节点"}
        with self.lock:
            for k in keys:
                hit[k] = bool(patch[k]) if k == "enabled" else str(patch[k])
            mod.save_nodes(all_nodes)
        self.log(f"节点池修改节点 tag={tag} 字段={'/'.join(keys)}")
        return {"ok": True, "tag": tag, "node": self._node_public(hit)}

    def nodes_update(self):
        """更新订阅：重抓 4 个免费源 + 旧库，重建 nodes.json 与 pool.json（会联网，约 1 分钟）。"""
        mod = self._pool()
        t0 = time.time()
        with self.lock:
            all_nodes, pool, stats = mod.build()
        by_src = {}
        for n in all_nodes:
            by_src[n.get("source", "")] = by_src.get(n.get("source", ""), 0) + 1
        enabled = sum(1 for n in all_nodes if n.get("enabled"))
        self.log(f"节点池更新订阅 nodes={len(all_nodes)} enabled={enabled}")
        return {"ok": True, "total": len(all_nodes), "enabled": enabled, "by_source": by_src,
                "stats": dict(stats), "outbounds": len(pool["outbounds"]),
                "elapsed_s": round(time.time() - t0, 1)}

    def pool_build(self):
        """仅生成配置：按现有 nodes.json 重建 pool.json，不联网、不启停内核。"""
        mod = self._pool()
        all_nodes = mod.load_nodes()
        path = Path(mod.POOL_JSON)
        before = path.stat().st_size if path.is_file() else 0
        pool = mod.build_pool(all_nodes)
        with self.lock:
            mod.save_nodes(pool, str(path))
        st = path.stat()
        gen = {"path": str(path), "before": before, "after": st.st_size,
               "mtime": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(st.st_mtime))}
        enabled = sum(1 for n in all_nodes if n.get("enabled"))
        self.log(f"节点池重建 pool.json outbounds={len(pool['outbounds'])} bytes={st.st_size}")
        return {"ok": True, "outbounds": len(pool["outbounds"]), "enabled": enabled, "gen": gen}

    def _wait_port_free(self, port, timeout=8.0):
        """stop() 之后监听套接字不一定立刻释放：起新内核前先等端口真空出来，否则 start() 会拒绝。"""
        end = time.time() + float(timeout)
        while time.time() < end:
            if not self.port_open(int(port)):
                return True
            time.sleep(0.2)
        return not self.port_open(int(port))

    def pool_apply(self, full=False):
        """一键生成并应用：先出配置，再停掉在跑的内核，最后起 pool 预设。

        full=False（卡片点击 / pool.apply 不带参）：只按现有 nodes.json 重算 pool.json，秒回；
        full=True（节点页「一键生成并应用」）：先重抓订阅再重算，慢但会更新节点。
        两条路径都先出配置再停内核：build 失败就原地返回，绝不把网络断掉却留个空配置。
        """
        try:
            build = self.nodes_update() if full else self.pool_build()
        except Exception as exc:      # 抓取/落盘异常也不能把内核停掉
            build = {"ok": False, "error": "%s: %s" % (type(exc).__name__, exc)}
        cur = self.st.get("kernel_preset") or ""
        if not build.get("ok"):
            return {"ok": False, "error": build.get("error") or "重建配置失败", "from": cur or None,
                    "to": "pool", "stopped": None, "started": None, "build": build}
        stopped, pid = None, self.st.get("kernel_pid")
        port = int(self._preset("pool").get("port") or self.config["proxy"]["unified_port"])
        if pid and proc_info(pid)[1]:
            if cur == "pool" and not full:
                return {"ok": True, "already_running": True, "from": "pool", "to": "pool",
                        "stopped": None, "started": pid, "build": build}
            self.stop()          # 互斥：原有内核与节点池不能同时跑
            stopped = pid
            self._wait_port_free(port)   # 等 17890 真空出来，否则 start 会因「端口被占」拒绝
        started = self.start("pool")
        if started.get("ok"):
            if self.st.get("selected_kernel") != "pool":   # 卡片即切换：选中态跟着一起走，别留着旧预设
                self.st["selected_kernel"] = "pool"
                self._save_state()
            return {"ok": True, "from": cur or None, "to": "pool", "stopped": stopped,
                    "started": started.get("pid"), "port": started.get("port"), "build": build}
        back = None
        if stopped and cur and cur != "pool" and self._preset(cur):
            self._wait_port_free(port)
            back = self.start(cur)       # 回滚：把刚才停掉的那条线起回来，绝不留在断网态
        return {"ok": False, "error": started.get("error") or "节点池内核启动失败",
                "from": cur or None, "to": "pool", "stopped": stopped, "started": None,
                "rolled_back_to": cur if (back or {}).get("ok") else None,
                "rollback": back, "build": build}

    def kernel_apply(self, preset_id):
        """切到某个原有内核：停掉另一条线的内核后再起这一条（两条线共用 17890，不能同时跑）。"""
        preset_id = str(preset_id or "").strip()
        if not preset_id:
            return {"ok": False, "error": "缺少预设 id"}
        if not self._preset(preset_id):
            return {"ok": False, "error": f"找不到内核预设 {preset_id}"}
        cur, pid = self.st.get("kernel_preset") or "", self.st.get("kernel_pid")
        running = bool(pid) and proc_info(pid)[1]
        if running and cur == preset_id:
            return {"ok": True, "already_running": True, "from": cur, "to": preset_id,
                    "stopped": None, "started": pid, "build": None}
        stopped = None
        port = int(self._preset(preset_id).get("port") or self.config["proxy"]["unified_port"])
        if running:              # 换预设：先停（start 会因为端口被占而拒绝）
            self.stop()
            stopped = pid
            self._wait_port_free(port)
        r = self.start(preset_id)
        if r.get("ok"):
            if self.st.get("selected_kernel") != preset_id:   # 选中态跟随切换
                self.st["selected_kernel"] = preset_id
                self._save_state()
            return {"ok": True, "from": cur or None, "to": preset_id, "stopped": stopped,
                    "started": r.get("pid"), "port": r.get("port"), "build": None}
        back = None
        if stopped and cur and cur != preset_id and self._preset(cur):
            self._wait_port_free(port)
            back = self.start(cur)   # 回滚：新的起不来就把原来那条起回去
        return {"ok": False, "error": r.get("error") or "内核启动失败", "from": cur or None,
                "to": preset_id, "stopped": stopped, "started": None,
                "rolled_back_to": cur if (back or {}).get("ok") else None,
                "rollback": back, "build": None}

    def mode(self):
        """当前在跑的是节点池还是原有内核（页面据此显示互斥状态）。"""
        pid = self.st.get("kernel_pid")
        alive = bool(pid) and proc_info(pid)[1]
        preset = self.st.get("kernel_preset") or ""
        port = (self._preset(preset) or {}).get("port") or self.config["proxy"]["unified_port"]
        if not alive:
            return {"mode": "off", "preset": preset, "pid": None, "port": port}
        return {"mode": "pool" if preset == "pool" else "preset",
                "preset": preset, "pid": pid, "port": port}
