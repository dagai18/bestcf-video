#!/usr/bin/env python3
"""Interactive, per-user Windows installer and background runner. No admin rights."""
import ctypes as ct
import json
import os
import secrets
import shutil
import subprocess
import sys
import threading
import time
import webbrowser
from pathlib import Path
from ctypes import wintypes

import aggregate as a
import local_speedtest as probe

APP = Path(os.environ.get("LOCALAPPDATA", ".")) / "BestCFVideo"
CONF = APP / "config.dpapi"
LOG = APP / "status.log"
MARK = APP / "active.txt"
RUN = r"Software\Microsoft\Windows\CurrentVersion\Run"
NAME = "BestCFVideoProbe"


class Blob(ct.Structure):
    _fields_ = [("size", wintypes.DWORD), ("pointer", ct.c_void_p)]


def protect(data, encrypt):
    buf = ct.create_string_buffer(data)
    src = Blob(len(data), ct.cast(buf, ct.c_void_p))
    dst = Blob()
    api = ct.windll.crypt32
    fun = api.CryptProtectData if encrypt else api.CryptUnprotectData
    if not fun(ct.byref(src), None, None, None, None, 1, ct.byref(dst)):
        raise probe.ProbeError("Windows 用户级加密不可用，未保存。请用登录账户启动或点“仅本次窗口自动验证”。")
    try:
        return ct.string_at(dst.pointer, dst.size)
    finally:
        ct.windll.kernel32.LocalFree(ct.c_void_p(dst.pointer))


def detect():
    try:
        result = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
            "[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false); "
            "Get-Process -Name xray -ErrorAction SilentlyContinue | "
            "Select-Object -ExpandProperty Path -First 1"], stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, timeout=7, creationflags=probe.WIN_FLAGS)
        path = Path(result.stdout.decode("utf8").strip())
        if path.is_file() and path.name.lower() == "xray.exe":
            return str(path)
    except Exception:
        pass
    return ""


def log(s):
    APP.mkdir(parents=True, exist_ok=True)
    if LOG.exists() and LOG.stat().st_size > 250000:
        LOG.replace(APP / "previous.log")
    with LOG.open("a", encoding="utf-8") as f:
        f.write(time.strftime("%m-%d %H:%M:%S ") + s + "\n")


def active(run_id):
    return MARK.exists() and MARK.read_text().strip() == run_id


def watch(run_id):
    mutex = ct.windll.kernel32.CreateMutexW
    mutex.restype = wintypes.HANDLE
    handle = mutex(None, False, "Local\\BestCFVideo-" + run_id)
    if not handle or ct.windll.kernel32.GetLastError() == 183:
        return
    while active(run_id):
        t = time.time()
        try:
            settings = json.loads(protect(CONF.read_bytes(), False))
            if settings["profile"] != run_id:
                return
            def checked(s):
                if not active(run_id):
                    raise SystemExit()
                log(s)
            probe.once(settings, send=True, log=checked)
        except Exception as e:
            log("本轮停止 " + explain(e))
        while time.time() < t + 1800:
            time.sleep(8)
            if not active(run_id):
                return


def explain(e):
    if isinstance(e, probe.ProbeError):
        return str(e)
    if isinstance(e, ValueError):
        return "节点参数或输入格式不正确"
    return "运行失败 " + type(e).__name__


def install(settings):
    import winreg
    exe = str(Path(sys.executable).with_name("pythonw.exe"))
    if not Path(exe).is_file():
        raise probe.ProbeError("未找到 pythonw.exe")
    script = APP / "scripts" / "windows_agent.py"
    APP.mkdir(parents=True, exist_ok=True)
    script.parent.mkdir(exist_ok=True)
    for name in ("sources.json", "scripts/aggregate.py", "scripts/local_speedtest.py", "scripts/windows_agent.py", "scripts/diagnose.py"):
        if (a.ROOT / name).resolve() != (APP / name).resolve():
            shutil.copyfile(a.ROOT / name, APP / name)
    rid = settings["profile"]
    command = [exe, str(script), "--watch", rid]
    encrypted = protect(json.dumps(settings).encode(), True)
    if protect(encrypted, False) != json.dumps(settings).encode():
        raise probe.ProbeError("本机凭据加密自检失败")
    tmp = APP / "config-new.dpapi"
    tmp.write_bytes(encrypted)
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, RUN) as key:
        winreg.SetValueEx(key, NAME, 0, winreg.REG_SZ, subprocess.list2cmdline(command))
    MARK.unlink(missing_ok=True)
    tmp.replace(CONF)
    a.save(MARK, rid)
    log("登录后每 30 分钟验证，当前启动首轮")
    subprocess.Popen(command, creationflags=probe.WIN_FLAGS, cwd=APP)


def remove():
    import winreg
    MARK.unlink(missing_ok=True)
    CONF.unlink(missing_ok=True)
    (APP / "config-new.dpapi").unlink(missing_ok=True)
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, RUN) as key:
        try:
            winreg.DeleteValue(key, NAME)
        except FileNotFoundError:
            pass
    log("已停用登录启动并删除本机加密凭据")


def gui():
    import tkinter as tk
    from tkinter import filedialog, ttk, messagebox
    win = tk.Tk()
    win.title("bestcf-video  |  广东联通本机验证")
    win.resizable(True, True)
    frm = ttk.Frame(win, padding=18)
    frm.pack(fill="both", expand=True)
    frm.columnconfigure(1, weight=1)
    row = 0
    def label(text):
        nonlocal row
        ttk.Label(frm, text=text, wraplength=720).grid(row=row, column=0, columnspan=3, sticky="w", pady=5)
        row += 1
    def field(title, value="", hide=False):
        nonlocal row
        ttk.Label(frm, text=title).grid(row=row, column=0, sticky="w")
        box = ttk.Entry(frm, show="*" if hide else "", width=62)
        box.grid(row=row, column=1, sticky="ew", padx=8, pady=6)
        box.insert(0, value)
        row += 1
        return box
    label("一次配置   ·   使用你有权使用的 edgetunnel 节点   ·   目标仓库 dagai18/bestcf-video")
    label("先将本包代码覆盖到 main。粘贴单条可用的 VLESS 或 Trojan 链接，不要粘贴订阅 URL。")
    core = field("Xray 核心", detect())
    def browse():
        path = filedialog.askopenfilename(title="选择 v2rayN 自带的 xray.exe", filetypes=[("Xray", "xray.exe")])
        if path:
            core.delete(0, "end")
            core.insert(0, path)
    ttk.Button(frm, text="浏览", command=browse).grid(row=row-1, column=2)
    node = field("单条分享链接", hide=True)
    token = field("本机专用令牌", hide=True)
    ttk.Button(frm, text="创建令牌", command=lambda: webbrowser.open(
        "https://github.com/settings/personal-access-tokens/new?name=BestCFVideo-Windows&actions=write")).grid(row=row-1, column=2)
    label("令牌只选 bestcf-video 这一个仓库，权限选 Actions 读写。不要从 Worker 导出 GH_TOKEN。")
    label("启用后保存到当前用户 DPAPI，添加登录启动项。每 30 分钟最多 16 个地址，基础分段流量最多约 48 MiB/轮。")
    label("GitHub 会收到 CF 地址、来源、时间、随机配置编号和测试指标。节点密钥和域名仅在本机处理。")
    buttons = ttk.Frame(frm)
    buttons.grid(row=row, column=0, columnspan=3, sticky="w", pady=9)
    row += 1
    status = tk.Text(frm, height=10, width=90, wrap="word", font=("Consolas", 10))
    status.grid(row=row, column=0, columnspan=3, sticky="nsew")
    frm.rowconfigure(row, weight=1)
    def redraw():
        if LOG.exists():
            status.delete("1.0", "end")
            status.insert("end", "\n".join(LOG.read_text(encoding="utf-8", errors="replace").splitlines()[-30:]))
            status.see("end")
        win.after(1800, redraw)
    stop_session = threading.Event()
    busy = [False]
    def close_window():
        if busy[0]:
            stop_session.set()
            log("正在结束当前测试，随后关闭窗口")
            win.after(500, finish_close)
        else:
            win.destroy()
    def finish_close():
        if busy[0]:
            win.after(500, finish_close)
        else:
            win.destroy()
    win.protocol("WM_DELETE_WINDOW", close_window)
    def launch(send, session=False, old=False):
        try:
            path = Path(core.get().strip())
            if not path.is_file() or path.name.lower() != "xray.exe":
                raise probe.ProbeError("请选择你信任的 v2rayN 自带 xray.exe")
            settings = dict(exe=str(path.resolve()), node=node.get().strip(), token=token.get().strip(),
                            profile=secrets.token_hex(6))
            out = probe.parse_node(settings["node"])[0]
            if probe.tun_running(settings["exe"]):
                raise probe.ProbeError("当前 v2rayN TUN 已启用，暂不能验证直连路径")
            probe.check_core(settings["exe"], out)
            if send and not settings["token"].startswith("github_pat_"):
                raise probe.ProbeError("请填写单仓库 fine-grained PAT")
            if send and not session:
                install(settings)
                node.delete(0, "end")
                token.delete(0, "end")
                messagebox.showinfo("已启用", "首轮正在后台运行。可以关闭窗口，稍后在 Actions 查看发布结果。")
            else:
                def checked(s):
                    if stop_session.is_set():
                        raise SystemExit()
                    log(s)
                def finish():
                    busy[0] = False
                    for b in (start, test, live, diag):
                        b.configure(state="normal")
                def preview():
                    try:
                        while not stop_session.is_set():
                            t = time.time()
                            try:
                                if old:
                                    from diagnose import diagnose
                                    diagnose(settings, checked)
                                else:
                                    probe.once(settings, send=send, log=checked)
                            except Exception as e:
                                log(explain(e))
                            if not session or stop_session.wait(max(1, t + 1800 - time.time())):
                                break
                    finally:
                        win.after(0, finish)
                if MARK.exists() and not old:
                    raise probe.ProbeError("已有自动验证任务，请直接查看下方日志")
                busy[0] = True
                stop_session.clear()
                for b in (start, test, live, diag):
                    b.configure(state="disabled")
                log("本次窗口每 30 分钟验证并提交，不保存凭据" if send else "仅测本机，不上传、不保存凭据")
                threading.Thread(target=preview, daemon=False).start()
        except Exception as e:
            messagebox.showerror("未启动", explain(e))
    def stop():
        try:
            stop_session.set()
            remove()
            messagebox.showinfo("已停用", "登录启动及本机 DPAPI 凭据已移除。可在 GitHub 撤销本机专用令牌。")
        except Exception as e:
            messagebox.showerror("停用失败", explain(e))
    start = ttk.Button(buttons, text="保存并启用自动验证", command=lambda: launch(True))
    start.pack(side="left", padx=4)
    live = ttk.Button(buttons, text="仅本次窗口自动验证", command=lambda: launch(True, True))
    live.pack(side="left", padx=4)
    test = ttk.Button(buttons, text="仅本机试跑", command=lambda: launch(False))
    test.pack(side="left", padx=4)
    diag = ttk.Button(buttons, text="诊断旧 14 条", command=lambda: launch(False, old=True))
    diag.pack(side="left", padx=4)
    ttk.Button(buttons, text="查看 Actions", command=lambda: webbrowser.open(
        "https://github.com/dagai18/bestcf-video/actions/workflows/update.yml")).pack(side="left", padx=4)
    ttk.Button(buttons, text="停用并删除凭据", command=stop).pack(side="left", padx=4)
    if MARK.exists():
        label("自动验证已启用，无需再次填写。重新保存会重置本机排名历史。")
    redraw()
    win.mainloop()


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--watch":
        watch(sys.argv[2])
    else:
        gui()
