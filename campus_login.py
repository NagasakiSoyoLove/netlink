# -*- coding: utf-8 -*-
"""
河南工业大学校园网登录器 - Windows桌面版
支持：账号密码输入、保存凭据、一键登录/注销、状态查询、开机自启动
"""

import os
import sys
import json
import re
import time
import hashlib
import hmac
import math
import base64
import threading
import tkinter as tk
from tkinter import messagebox

try:
    import requests
except ImportError:
    import subprocess
    subprocess.check_call([sys.executable, "-m", "pip", "install", "requests"])
    import requests

# ==================== 配置 ====================
APP_NAME = "CampusNetLogin"
if getattr(sys, 'frozen', False):
    # PyInstaller 打包后的 EXE 模式：config 存到 %APPDATA%
    CONFIG_DIR = os.path.join(os.environ.get('APPDATA', os.path.expanduser('~')), APP_NAME)
    os.makedirs(CONFIG_DIR, exist_ok=True)
    CONFIG_FILE = os.path.join(CONFIG_DIR, "config.json")
else:
    # 开发模式：存在脚本同目录
    CONFIG_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "config.json")

# 校园网认证服务器地址
AUTH_HOST = "http://172.16.154.130"
LOGIN_URL = f"{AUTH_HOST}/cgi-bin/srun_portal"
LOGOUT_URL = f"{AUTH_HOST}/cgi-bin/srun_portal"
STATUS_URL = f"{AUTH_HOST}/cgi-bin/rad_user_info"

# 模拟浏览器请求头
HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
    "Referer": f"{AUTH_HOST}/",
    "Accept": "*/*",
}

# ==================== SRUN3K 加密算法 (参考srunpy) ====================

_SRUN_ALPHA = "LVoJPiCN2R8G90yg+hmFHuacZ1OWMnrsSTXkYpUq/3dlbfKwv6xztjI7DeBE45QA"


def _ordat(msg, idx):
    if len(msg) > idx:
        return ord(msg[idx])
    return 0


def _sencode(msg, with_len):
    """字符串转32位小端字数组"""
    l = len(msg)
    pwd = []
    for i in range(0, l, 4):
        pwd.append(
            _ordat(msg, i) | _ordat(msg, i + 1) << 8 | _ordat(msg, i + 2) << 16
            | _ordat(msg, i + 3) << 24)
    if with_len:
        pwd.append(l)
    return pwd


def _lencode(msg, with_len):
    """字数组转字符串"""
    l = len(msg)
    ll = (l - 1) << 2
    if with_len:
        m = msg[l - 1]
        if m < ll - 3 or m > ll:
            return None
        ll = m
    for i in range(0, l):
        msg[i] = chr(msg[i] & 0xff) + chr(msg[i] >> 8 & 0xff) + chr(
            msg[i] >> 16 & 0xff) + chr(msg[i] >> 24 & 0xff)
    if with_len:
        return "".join(msg)[0:ll]
    return "".join(msg)


def srun_xencode(msg, key):
    """SRUN XXTEA变种加密"""
    if msg == "":
        return ""
    pwd = _sencode(msg, True)
    pwdk = _sencode(key, False)
    if len(pwdk) < 4:
        pwdk = pwdk + [0] * (4 - len(pwdk))
    n = len(pwd) - 1
    z = pwd[n]
    y = pwd[0]
    c = 0x86014019 | 0x183639A0
    m = 0
    e = 0
    p = 0
    q = math.floor(6 + 52 / (n + 1))
    d = 0
    while 0 < q:
        d = d + c & (0x8CE0D9BF | 0x731F2640)
        e = d >> 2 & 3
        p = 0
        while p < n:
            y = pwd[p + 1]
            m = z >> 5 ^ y << 2
            m = m + ((y >> 3 ^ z << 4) ^ (d ^ y))
            m = m + (pwdk[(p & 3) ^ e] ^ z)
            pwd[p] = pwd[p] + m & (0xEFB8D130 | 0x10472ECF)
            z = pwd[p]
            p = p + 1
        y = pwd[0]
        m = z >> 5 ^ y << 2
        m = m + ((y >> 3 ^ z << 4) ^ (d ^ y))
        m = m + (pwdk[(p & 3) ^ e] ^ z)
        pwd[n] = pwd[n] + m & (0xBB390742 | 0x44C6F8BD)
        z = pwd[n]
        q = q - 1
    return _lencode(pwd, False)


def srun_base64(s):
    """SRUN自定义Base64编码"""
    r = []
    x = len(s) % 3
    if x:
        s = s + '\0' * (3 - x)
    for i in range(0, len(s), 3):
        d = s[i:i + 3]
        a = ord(d[0]) << 16 | ord(d[1]) << 8 | ord(d[2])
        r.append(_SRUN_ALPHA[a >> 18])
        r.append(_SRUN_ALPHA[a >> 12 & 63])
        r.append(_SRUN_ALPHA[a >> 6 & 63])
        r.append(_SRUN_ALPHA[a & 63])
    if x == 1:
        r[-1] = '='
        r[-2] = '='
    if x == 2:
        r[-1] = '='
    return ''.join(r)


def srun_md5(password, token):
    """HMAC-MD5"""
    return hmac.new(token.encode(), password.encode(), hashlib.md5).hexdigest()


def srun_sha1(value):
    """SHA1"""
    return hashlib.sha1(value.encode()).hexdigest()


def srun_info(username, password, ip, ac_id):
    """构建info JSON字符串"""
    info_temp = {
        "username": username,
        "password": password,
        "ip": ip,
        "acid": ac_id,
        "enc_ver": "srun_bx1"
    }
    i = re.sub("'", '"', str(info_temp))
    i = re.sub(" ", '', i)
    return i


def srun_chksum(username, token, hmd5, ip, info, ac_id, n="200", typ="1"):
    """构建校验和字符串"""
    chkstr = token + username
    chkstr += token + hmd5
    chkstr += token + ac_id
    chkstr += token + ip
    chkstr += token + n
    chkstr += token + typ
    chkstr += token + info
    return chkstr

def parse_jsonp(text):
    """从 JSONP 响应中提取 JSON，兼容多种回调格式"""
    if not text or not text.strip():
        return {"error": "empty_response"}
    text = text.strip()
    # 先尝试直接作为JSON解析
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass
    # 尝试匹配 callback_name({...}); 格式（JSONP）
    # 支持: callback({...}), jQuery_123({...}), jsonp_456({...}) 等
    m = re.match(r'^[\w.]+\((.*)\)\s*;?\s*$', text, re.DOTALL)
    if m:
        try:
            return json.loads(m.group(1))
        except json.JSONDecodeError:
            pass
    # 都失败了，返回原始内容用于调试
    return {"error": "parse_error", "raw": text[:300]}


def username_encrypt(username):
    """用户名加密：每个字符+4，前缀 {SRUN3}\\r\\n"""
    crypto = ""
    for ch in username:
        crypto += chr(ord(ch) + 4)
    return "{SRUN3}\r\n" + crypto


def format_flux(bytes_val):
    """流量格式化"""
    if bytes_val is None:
        return "0 B"
    bytes_val = int(bytes_val)
    if bytes_val < 1024:
        return f"{bytes_val} B"
    elif bytes_val < 1024 * 1024:
        return f"{bytes_val / 1024:.2f} KB"
    elif bytes_val < 1024 * 1024 * 1024:
        return f"{bytes_val / 1024 / 1024:.2f} MB"
    else:
        return f"{bytes_val / 1024 / 1024 / 1024:.2f} GB"


def format_time(seconds):
    """时间格式化"""
    if seconds is None:
        return "0秒"
    seconds = int(seconds)
    h = seconds // 3600
    m = (seconds % 3600) // 60
    s = seconds % 60
    parts = []
    if h > 0:
        parts.append(f"{h}小时")
    if m > 0:
        parts.append(f"{m}分钟")
    parts.append(f"{s}秒")
    return "".join(parts)


def load_config():
    """读取配置文件"""
    try:
        with open(CONFIG_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def save_config(username, password, auto_start):
    """保存配置文件"""
    config = {
        "username": username,
        "password": password,
        "auto_start": auto_start,
    }
    try:
        with open(CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(config, f, ensure_ascii=False, indent=2)
    except Exception as e:
        print(f"保存配置失败: {e}")


# ==================== 开机自启动管理 ====================

def is_auto_start_enabled():
    """检查开机自启动是否已启用"""
    try:
        import winreg
        key = winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            0, winreg.KEY_READ
        )
        try:
            winreg.QueryValueEx(key, APP_NAME)
            return True
        except FileNotFoundError:
            return False
        finally:
            winreg.CloseKey(key)
    except Exception:
        return False


def set_auto_start(enable):
    """设置/取消开机自启动"""
    import winreg
    key = winreg.OpenKey(
        winreg.HKEY_CURRENT_USER,
        r"Software\Microsoft\Windows\CurrentVersion\Run",
        0, winreg.KEY_SET_VALUE | winreg.KEY_READ
    )
    if enable:
        winreg.SetValueEx(key, APP_NAME, 0, winreg.REG_SZ, sys.argv[0])
    else:
        try:
            winreg.DeleteValue(key, APP_NAME)
        except Exception:
            pass
    winreg.CloseKey(key)


# ==================== API调用 ====================

GET_CHALLENGE_URL = f"{AUTH_HOST}/cgi-bin/get_challenge"


def api_get_challenge(username, ip=""):
    """第一步：获取challenge令牌（用明文用户名）"""
    try:
        params = {
            "callback": "callback",
            "username": username,
            "ip": ip,
        }
        resp = requests.get(GET_CHALLENGE_URL, params=params, headers=HEADERS, timeout=10)
        return parse_jsonp(resp.text)
    except requests.exceptions.ConnectError:
        return {"error": "network_error", "message": "无法连接认证服务器"}
    except requests.exceptions.Timeout:
        return {"error": "network_error", "message": "连接超时"}
    except Exception as e:
        return {"error": "network_error", "message": str(e)}


def api_login(username, password, ac_id="1"):
    """登录 - 两步挑战认证（参考srunpy实现）"""
    try:
        # 第一步：获取 challenge
        challenge_result = api_get_challenge(username)
        
        ec = challenge_result.get("error")
        if ec not in ("ok", 0):
            return challenge_result
        
        token = challenge_result.get("challenge", "")
        client_ip = challenge_result.get("client_ip", "")
        
        if not token:
            return {"error": "no_challenge", "message": "无法获取challenge令牌"}
        
        # 第二步：计算加密参数
        info_json = srun_info(username, password, client_ip, ac_id)
        info_enc = srun_xencode(info_json, token)
        info_b64 = srun_base64(info_enc)
        info_final = "{SRBX1}" + info_b64
        
        hmd5 = srun_md5(password, token)
        password_final = "{MD5}" + hmd5
        
        chksum_raw = srun_chksum(username, token, hmd5, client_ip, info_final, ac_id)
        chksum = srun_sha1(chksum_raw)
        
        # 第三步：发送登录请求
        params = {
            "callback": "callback",
            "action": "login",
            "username": username,
            "password": password_final,
            "ac_id": ac_id,
            "ip": client_ip,
            "chksum": chksum,
            "info": info_final,
            "n": "200",
            "type": "1",
            "os": "windows+10",
            "name": "windows",
            "double_stack": "0",
        }
        resp = requests.get(LOGIN_URL, params=params, headers=HEADERS, timeout=10)
        return parse_jsonp(resp.text)
        
    except requests.exceptions.ConnectError:
        return {"error": "network_error", "message": "无法连接认证服务器"}
    except requests.exceptions.Timeout:
        return {"error": "network_error", "message": "连接超时"}
    except Exception as e:
        return {"error": "network_error", "message": str(e)}


def api_get_status():
    """查询在线状态 - 模拟 JSONP 请求"""
    try:
        params = {"callback": "callback"}
        resp = requests.get(STATUS_URL, params=params, headers=HEADERS, timeout=5)
        return parse_jsonp(resp.text)
    except requests.exceptions.ConnectError:
        return {"error": "not_online_error", "ecode": 0}
    except requests.exceptions.Timeout:
        return {"error": "not_online_error", "ecode": 0}
    except Exception as e:
        return {"error": str(e)}


def api_logout(username):
    """注销"""
    try:
        encrypted_user = username_encrypt(username)
        params = {
            "action": "logout",
            "username": encrypted_user,
            "ac_id": "1",
            "type": "2",
        }
        resp = requests.post(LOGOUT_URL, data=params, headers=HEADERS, timeout=10)
        return parse_jsonp(resp.text)
    except requests.exceptions.ConnectError:
        return {"error": "network_error", "message": "无法连接认证服务器"}
    except Exception as e:
        return {"error": "network_error", "message": str(e)}


def api_logout_all(username, password):
    """断开全部连接"""
    try:
        encrypted_user = username_encrypt(username)
        params = {
            "action": "logout",
            "username": encrypted_user,
            "password": password,
            "ac_id": "1",
            "type": "1",
            "n": "1",
        }
        resp = requests.post(LOGOUT_URL, data=params, headers=HEADERS, timeout=10)
        return parse_jsonp(resp.text)
    except requests.exceptions.ConnectError:
        return {"error": "network_error", "message": "无法连接认证服务器"}
    except Exception as e:
        return {"error": "network_error", "message": str(e)}


# ==================== GUI ====================

class CampusLoginApp:
    def __init__(self, root):
        self.root = root
        self.root.title("校园网登录器 - 河南工业大学")
        self.root.geometry("440x500")
        self.root.resizable(False, False)
        self.root.configure(bg="#2980b9")

        # 设置窗口图标（可选）
        try:
            self.root.iconbitmap(default="")
        except Exception:
            pass

        self.login_status = "unknown"
        self.timer_id = None
        self.used_time = 0

        # 加载配置
        config = load_config()
        self.saved_username = config.get("username", "")
        self.saved_password = config.get("password", "")
        self._auto_start = config.get("auto_start", False)

        self.build_ui()
        self.sync_auto_start_checkbox()
        self.refresh_status()

        # 窗口关闭时自动保存
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)

    def on_close(self):
        """窗口关闭时自动保存凭据"""
        if self.save_var.get():
            username = self.entry_user.get().strip()
            password = self.entry_pwd.get().strip()
            if username and password:
                save_config(username, password, self._auto_start)
        else:
            save_config("", "", self._auto_start)
        self.root.destroy()

    # ---------- UI构建 ----------

    def build_ui(self):
        # 标题
        title = tk.Label(
            self.root, text="河南工业大学",
            font=("Microsoft YaHei", 22, "bold"),
            fg="white", bg="#2980b9"
        )
        title.pack(pady=(25, 10))

        # 主卡片
        card = tk.Frame(self.root, bg="white", bd=0, highlightthickness=0)
        card.pack(padx=25, pady=5, fill="both", expand=True)
        # 圆角效果
        card.configure(relief="flat")

        # --- 账号输入 ---
        lbl_user = tk.Label(
            card, text="学  号：", font=("Microsoft YaHei", 13),
            bg="white", fg="#333"
        )
        lbl_user.grid(row=0, column=0, padx=(20, 5), pady=(20, 10), sticky="e")

        self.entry_user = tk.Entry(
            card, font=("Microsoft YaHei", 12), width=22,
            relief="solid", bd=1, highlightthickness=0
        )
        self.entry_user.grid(row=0, column=1, padx=(5, 20), pady=(20, 10), sticky="w")
        if self.saved_username:
            self.entry_user.insert(0, self.saved_username)

        # --- 密码输入 ---
        lbl_pwd = tk.Label(
            card, text="密  码：", font=("Microsoft YaHei", 13),
            bg="white", fg="#333"
        )
        lbl_pwd.grid(row=1, column=0, padx=(20, 5), pady=(0, 10), sticky="e")

        self.entry_pwd = tk.Entry(
            card, font=("Microsoft YaHei", 12), width=22,
            relief="solid", bd=1, highlightthickness=0, show="*"
        )
        self.entry_pwd.grid(row=1, column=1, padx=(5, 20), pady=(0, 10), sticky="w")
        if self.saved_password:
            self.entry_pwd.insert(0, self.saved_password)

        # --- 保存密码 ---
        self.save_var = tk.BooleanVar(value=bool(self.saved_username))
        self.check_save = tk.Checkbutton(
            card, text="记住密码", variable=self.save_var,
            font=("Microsoft YaHei", 10), bg="white", fg="#666",
            activebackground="white"
        )
        self.check_save.grid(row=2, column=1, padx=(5, 20), pady=(0, 5), sticky="w")

        # --- 开机自启 ---
        self.auto_var = tk.BooleanVar(value=self._auto_start)
        self.check_auto = tk.Checkbutton(
            card, text="开机自动启动", variable=self.auto_var,
            font=("Microsoft YaHei", 10), bg="white", fg="#666",
            activebackground="white",
            command=self.on_auto_start_toggle
        )
        self.check_auto.grid(row=3, column=1, padx=(5, 20), pady=(0, 10), sticky="w")

        # --- 按钮区 ---
        btn_frame = tk.Frame(card, bg="white")
        btn_frame.grid(row=4, column=0, columnspan=2, pady=(5, 5))

        self.btn_login = tk.Button(
            btn_frame, text="登  录", font=("Microsoft YaHei", 12, "bold"),
            bg="#2185d0", fg="white", width=10, height=1,
            relief="flat", cursor="hand2", command=self.do_login
        )
        self.btn_login.pack(side="left", padx=8)

        self.btn_logout = tk.Button(
            btn_frame, text="注  销", font=("Microsoft YaHei", 12, "bold"),
            bg="#e05d6f", fg="white", width=10, height=1,
            relief="flat", cursor="hand2", command=self.do_logout
        )
        self.btn_logout.pack(side="left", padx=8)

        self.btn_self_service = tk.Button(
            btn_frame, text="自助服务", font=("Microsoft YaHei", 12, "bold"),
            bg="#2185d0", fg="white", width=10, height=1,
            relief="flat", cursor="hand2", command=self.open_self_service
        )
        self.btn_self_service.pack(side="left", padx=8)

        # --- 状态信息区 ---
        info_frame = tk.Frame(card, bg="white")
        info_frame.grid(row=5, column=0, columnspan=2, pady=(10, 5), sticky="ew")
        info_frame.columnconfigure(0, weight=1)

        self.lbl_status = tk.Label(
            info_frame, text="正在获取状态...",
            font=("Microsoft YaHei", 10), bg="white", fg="#888",
            wraplength=360, justify="center"
        )
        self.lbl_status.pack()

        # --- 详情区 ---
        detail_frame = tk.Frame(card, bg="#f5f5f5", bd=0)
        detail_frame.grid(row=6, column=0, columnspan=2, padx=20, pady=(5, 20), sticky="nsew")
        card.rowconfigure(6, weight=1)

        self.lbl_detail = tk.Label(
            detail_frame, text="",
            font=("Consolas", 10), bg="#f5f5f5", fg="#333",
            justify="left", anchor="w", wraplength=360
        )
        self.lbl_detail.pack(fill="both", expand=True, padx=10, pady=10)

        # --- 作者署名 ---
        author = tk.Label(
            card, text="作者: 老Lock  QQ: 3434462159",
            font=("Microsoft YaHei", 8), bg="#ffffff", fg="#999",
            anchor="w", padx=20
        )
        author.grid(row=7, column=0, columnspan=2, pady=(0, 10), sticky="sw")

        # --- 底部状态栏 ---
        self.status_bar = tk.Label(
            self.root, text="就绪",
            font=("Microsoft YaHei", 9), bg="#1a6dad", fg="#cce5ff",
            anchor="w", padx=12, pady=4
        )
        self.status_bar.pack(fill="x", side="bottom")

    # ---------- 开机自启逻辑 ----------

    def sync_auto_start_checkbox(self):
        """同步注册表状态到复选框"""
        self._auto_start = is_auto_start_enabled()
        self.auto_var.set(self._auto_start)

    def on_auto_start_toggle(self):
        """切换开机自启动"""
        enable = self.auto_var.get()
        try:
            set_auto_start(enable)
            self._auto_start = enable
            # 同步保存
            config = load_config()
            config["auto_start"] = enable
            save_config(
                self.entry_user.get(),
                self.entry_pwd.get(),
                enable
            )
            if enable:
                self.set_status("开机自启动已开启", "#1aad18")
            else:
                self.set_status("开机自启动已关闭", "#888")
        except Exception as e:
            messagebox.showwarning("提示", f"设置开机自启动失败：{e}\n请以管理员身份运行后再试。")
            self.auto_var.set(False)

    # ---------- 核心操作 ----------

    def set_status(self, text, color="#888"):
        """更新状态栏"""
        self.status_bar.config(text=text, fg=color)

    def set_buttons_state(self, normal):
        """设置按钮可用状态"""
        state = "normal" if normal else "disabled"
        self.btn_login.config(state=state)
        self.btn_logout.config(state=state)
        self.btn_self_service.config(state=state)

    def do_login(self):
        """执行登录"""
        username = self.entry_user.get().strip()
        password = self.entry_pwd.get().strip()

        if not username:
            messagebox.showwarning("提示", "请输入学号！")
            self.entry_user.focus()
            return
        if not password:
            messagebox.showwarning("提示", "请输入密码！")
            self.entry_pwd.focus()
            return

        # 保存凭据
        if self.save_var.get():
            save_config(username, password, self._auto_start)
        else:
            save_config("", "", self._auto_start)

        self.lbl_status.config(text="正在登录...", fg="#3498db")
        self.lbl_detail.config(text="")
        self.set_buttons_state(False)
        self.set_status("正在登录...", "#3498db")

        def task():
            result = api_login(username, password)
            self.root.after(0, lambda: self.on_login_result(result))

        threading.Thread(target=task, daemon=True).start()

    def on_login_result(self, result):
        """处理登录结果"""
        self.set_buttons_state(True)

        error = result.get("error", "")
        message = result.get("message", "")

        if error == "ok":
            self.lbl_status.config(text="登录成功！", fg="#1aad18")
            self.set_status("登录成功！", "#1aad18")
            self.refresh_status()
        elif message == "IpAlreadyOnlineError" or error == "ip_already_online_error":
            self.lbl_status.config(text="当前IP已在线，无须再登录", fg="#e05d6f")
            self.set_status("IP已在线", "#e05d6f")
            self.refresh_status()
        elif message == "INFOFailedBASRespondTimeout":
            self.lbl_status.config(text="ACID错误，正在自动重试...", fg="#1aad18")
            self.set_status("正在重试...", "#3498db")
            # 用 ac_id=2 重试
            def retry():
                data = api_login(
                    self.entry_user.get().strip(),
                    self.entry_pwd.get().strip(),
                    ac_id="2"
                )
                self.root.after(0, lambda: self.on_login_result(data))
            threading.Thread(target=retry, daemon=True).start()
        elif message == "E2901: (Third party -1)Limit Users Err":
            self.lbl_status.config(text="在线人数已满，请尝试断开全部", fg="#e05d6f")
            self.set_status("Limit Users Err", "#e05d6f")
            # 显示断开全部按钮逻辑（简化：直接提示）
            if messagebox.askyesno("提示", "在线人数已满，是否尝试断开全部连接？"):
                self.do_logout_all()
        elif error == "network_error" or message == "NoResponseDataError":
            self.lbl_status.config(text="无法连接认证服务器，请检查网络", fg="#e05d6f")
            self.set_status("连接失败", "#e05d6f")
            self.lbl_detail.config(text="请确认已连接到校园网")
        elif error == "parse_error":
            raw = result.get("raw", "")
            self.lbl_status.config(text="服务器返回格式异常", fg="#e05d6f")
            self.lbl_detail.config(text=f"服务器返回:\n{raw}")
            self.set_status("解析失败", "#e05d6f")
        elif error == "empty_response":
            self.lbl_status.config(text="服务器无响应", fg="#e05d6f")
            self.lbl_detail.config(text="认证服务器返回空内容")
            self.set_status("空响应", "#e05d6f")
        else:
            show_msg = error if error else message if message else "未知错误"
            self.lbl_status.config(text=f"登录失败: {show_msg}", fg="#e05d6f")
            self.set_status(f"失败: {show_msg}", "#e05d6f")

    def do_logout(self):
        """执行注销"""
        info = self._cached_info
        if info and info.get("user_name"):
            username = info["user_name"]
        else:
            username = self.entry_user.get().strip()
            if not username:
                messagebox.showwarning("提示", "请输入学号！")
                return

        result = messagebox.askyesno("确认", "确定要注销当前登录吗？")
        if not result:
            return

        self.lbl_status.config(text="正在注销...", fg="#3498db")
        self.set_buttons_state(False)
        self.set_status("正在注销...", "#3498db")

        def task():
            result = api_logout(username)
            self.root.after(0, lambda: self.on_logout_result(result))

        threading.Thread(target=task, daemon=True).start()

    def do_logout_all(self):
        """断开全部连接"""
        username = self.entry_user.get().strip()
        password = self.entry_pwd.get().strip()

        if not username or not password:
            messagebox.showwarning("提示", "请输入学号和密码！")
            return

        self.lbl_status.config(text="正在断开全部连接...", fg="#3498db")
        self.set_buttons_state(False)
        self.set_status("正在断开全部...", "#3498db")

        def task():
            result = api_logout_all(username, password)
            self.root.after(0, lambda: self.on_logout_result(result))

        threading.Thread(target=task, daemon=True).start()

    def on_logout_result(self, result):
        """处理注销结果"""
        self.set_buttons_state(True)

        error = result.get("error", "")
        if error == "ok":
            self.lbl_status.config(text="注销成功！", fg="#1aad18")
            self.set_status("注销成功！", "#1aad18")
            self._cached_info = None
            self.lbl_detail.config(text="")
            self.refresh_status()
        else:
            msg = result.get("message", error)
            self.lbl_status.config(text=f"注销失败: {msg}", fg="#e05d6f")
            self.set_status(f"注销失败", "#e05d6f")

    def open_self_service(self):
        """打开自助服务"""
        import webbrowser
        webbrowser.open("http://172.16.154.130:8800")
        self.set_status("正在打开自助服务...", "#1aad18")

    # ---------- 状态刷新 ----------

    _cached_info = None

    def refresh_status(self):
        """刷新在线状态"""
        self.lbl_status.config(text="正在获取状态...", fg="#3498db")
        self.set_status("正在获取状态...", "#3498db")

        def task():
            data = api_get_status()
            self.root.after(0, lambda: self.on_status(data))

        threading.Thread(target=task, daemon=True).start()

    def on_status(self, data):
        """处理状态查询结果"""
        error = data.get("error", "")

        if error == "ok":
            self.login_status = "online"
            self._cached_info = data
            user_name = data.get("user_name", "")
            ip_addr = data.get("online_ip", "")
            sum_bytes = data.get("sum_bytes", 0)
            sum_seconds = data.get("sum_seconds", 0)
            add_time = data.get("add_time", 0)

            used_seconds = sum_seconds + int(time.time()) - add_time

            self.lbl_status.config(text="您已经在线", fg="#1aad18")
            self.lbl_detail.config(
                text=(
                    f"用户名: {user_name}\n"
                    f"IP地址: {ip_addr}\n"
                    f"已用流量: {format_flux(sum_bytes)}\n"
                    f"已用时长: {format_time(used_seconds)}"
                )
            )
            self.set_status(f"在线 - {user_name}", "#1aad18")

            # 启动时长计时器
            self.used_time = used_seconds
            if self.timer_id:
                self.root.after_cancel(self.timer_id)
            self._update_time_display()

            # 用户名字段填充
            if not self.entry_user.get():
                self.entry_user.insert(0, user_name)

        elif error == "not_online_error":
            self.login_status = "offline"
            self._cached_info = None
            self.lbl_status.config(text="当前不在线", fg="#888")
            self.lbl_detail.config(text="请输入学号和密码后点击登录")
            self.set_status("离线", "#888")
            if self.timer_id:
                self.root.after_cancel(self.timer_id)
                self.timer_id = None

        else:
            self.login_status = "error"
            self._cached_info = None
            raw = data.get("raw", "")
            err_type = data.get("error", "")
            if err_type == "parse_error":
                self.lbl_status.config(text="服务器返回格式异常", fg="#e05d6f")
                self.lbl_detail.config(text=f"服务器返回:\n{raw}")
                self.set_status("解析失败", "#e05d6f")
            elif err_type == "empty_response":
                self.lbl_status.config(text="服务器无响应", fg="#e05d6f")
                self.lbl_detail.config(text="认证服务器返回空内容，请检查网络")
                self.set_status("空响应", "#e05d6f")
            else:
                self.lbl_status.config(text="无法连接认证服务器", fg="#e05d6f")
                self.lbl_detail.config(text=f"请确认已连接到校园网\n{raw or err_type}")
                self.set_status("连接失败", "#e05d6f")

    def _update_time_display(self):
        """定时更新时长显示"""
        if self.login_status == "online" and self._cached_info:
            self.used_time += 1
            data = self._cached_info
            info_text = (
                f"用户名: {data.get('user_name', '未知')}\n"
                f"IP地址: {data.get('online_ip', '未知')}\n"
                f"已用流量: {format_flux(data.get('sum_bytes', 0))}\n"
                f"已用时长: {format_time(self.used_time)}"
            )
            self.lbl_detail.config(text=info_text)
            self.timer_id = self.root.after(1000, self._update_time_display)


# ==================== 入口 ====================

def main():
    root = tk.Tk()
    app = CampusLoginApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
