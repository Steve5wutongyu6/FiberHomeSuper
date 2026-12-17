#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
FiberHomeSuper for HG6201T

用 useradmin 登录 FiberHome 8080 WebUI -> 调隐藏的 imagefileupdate.cgi 把配置
备份到光猫上的 U 盘 -> 用光猫 FTP 下载 ctce8_HG2xxG.cfg -> 解 tar + Base64
-> 得到 telecomadmin 超管密码与 Telnet root 密码 -> 核验两套凭据。

仅用于本人自有设备。需要：光猫插有可写的 U 盘，并且当前 useradmin 密码可用。
"""
import base64
import ftplib
import getpass
import http.client
import io
import json
import os
import re
import select
import socket
import subprocess
import sys
import tarfile
import threading
import time
import urllib.parse

BANNER = "=========================="
DEFAULT_IP = "192.168.1.1"
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
BACKUP_DIR = os.path.join(SCRIPT_DIR, "backup")
BACKUP_FILE = os.path.join(BACKUP_DIR, "ctce8_HG2xxG.cfg")


# ─────────────────────────── 小型工具 ───────────────────────────

def read_line():
    """读一行输入；EOF 时抛 SystemExit。"""
    try:
        return input()
    except EOFError:
        raise SystemExit(0)


def read_secret():
    if sys.stdin.isatty():
        return getpass.getpass("")
    return read_line()


def _trim_previous(chars):
    """用空格覆盖上一段 in-place 状态文字，避免残留。"""
    return " " * max(0, chars)


def status_step(text, func):
    """执行一步：进行中行尾标 *，完成后把同一行覆盖为 ✔️。"""
    sys.stdout.write(text + "  *")
    sys.stdout.flush()
    try:
        result = func()
    except Exception as e:
        sys.stdout.write("\r" + text + " ❌" + _trim_previous(len(text) - len(text) + 6) + "\n")
        sys.stdout.flush()
        raise
    sys.stdout.write("\r" + text + " ✔️" + _trim_previous(len(text) + 2) + "\n")
    sys.stdout.flush()
    return result


def is_port_open(host, port, timeout=1.5):
    try:
        s = socket.create_connection((host, port), timeout=timeout)
        s.close()
        return True
    except OSError:
        return False


# ─────────────────────────── 目标连接 / IPV6 回退 ───────────────────────────

class LocalForwarder:
    """把本机 127.0.0.1:随机端口 转发到 IPv6 链路本地目标地址的 TCP 端口。

    实测该光猫 IPv4 的 8080 被过滤，但 IPv6 链路本地 8080 可达；且 8080 UI 的
    登录会话要靠同一条 TCP 连接保持。这里用本地转发让 http.client 正常 work。
    只监听 127.0.0.1。
    """

    def __init__(self, ll_host, iface, target_port):
        self.ll_host = ll_host
        self.target_port = target_port
        self.scope = socket.if_nametoindex(iface)
        self._listen = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._listen.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._listen.bind(("127.0.0.1", 0))
        self._listen.listen(8)
        self.port = self._listen.getsockname()[1]
        self._closed = False
        threading.Thread(target=self._accept_loop, daemon=True).start()

    def _accept_loop(self):
        while not self._closed:
            try:
                client, _ = self._listen.accept()
            except OSError:
                return
            threading.Thread(target=self._relay, args=(client,), daemon=True).start()

    def _relay(self, client):
        server = None
        try:
            server = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            server.settimeout(6)
            server.connect((self.ll_host, self.target_port, 0, self.scope))
            server.settimeout(None)
            client.settimeout(None)
            while True:
                r, _, _ = select.select([client, server], [], [], 30)
                if not r:
                    continue
                for s in r:
                    data = s.recv(65536)
                    if not data:
                        return
                    (server if s is client else client).sendall(data)
        except Exception:
            pass
        finally:
            try:
                client.close()
            except Exception:
                pass
            if server is not None:
                try:
                    server.close()
                except Exception:
                    pass

    def close(self):
        self._closed = True
        try:
            self._listen.close()
        except Exception:
            pass


def _run_cmd(cmd, timeout=3):
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           text=True, timeout=timeout)
        return p.stdout or ""
    except Exception:
        return ""


def _parse_mac(text):
    m = re.search(r"([0-9a-fA-F]{1,2}(?::[0-9a-fA-F]{1,2}){5})", text)
    if not m:
        return None
    try:
        parts = [int(x, 16) for x in m.group(1).split(":")]
        if len(parts) == 6:
            return parts
    except ValueError:
        pass
    return None


def discover_ipv6_link_local(ip):
    """从邻居表（ARP）取光猫的 MAC 与出口网卡，推导 IPv6 链路本地地址。"""
    iface = None
    mac_parts = None

    out = _run_cmd(["arp", "-n", ip])
    mac_parts = _parse_mac(out)
    mi = re.search(r"\bon\s+([A-Za-z0-9_.:-]+)", out)
    if mi:
        iface = mi.group(1)

    if mac_parts is None:
        out2 = _run_cmd(["ip", "neigh", "show", ip])
        mac_parts = _parse_mac(out2)
        mi = re.search(r"\bdev\s+(\S+)", out2)
        if mi:
            iface = mi.group(1)

    if mac_parts is None:
        # 邻居缓存没有时，先 ping 一下再查
        if sys.platform == "darwin":
            _run_cmd(["ping", "-c", "1", "-W", "1000", ip], timeout=4)
        else:
            _run_cmd(["ping", "-c", "1", "-W", "1", ip], timeout=4)
        out = _run_cmd(["arp", "-n", ip])
        mac_parts = _parse_mac(out)
        mi = re.search(r"\bon\s+([A-Za-z0-9_.:-]+)", out)
        if mi:
            iface = iface or mi.group(1)

    if mac_parts is None:
        raise RuntimeError("ARP 中找不到光猫 %s 的 MAC，且 IPv4 8080 不通" % ip)

    if not iface:
        if sys.platform == "darwin":
            out = _run_cmd(["route", "-n", "get", ip])
            mi = re.search(r"interface:\s*(\S+)", out)
        else:
            out = _run_cmd(["ip", "route", "get", ip])
            mi = re.search(r"\bdev\s+(\S+)", out)
        if mi:
            iface = mi.group(1)
    if not iface:
        iface = "en0" if sys.platform == "darwin" else "eth0"

    # EUI-64: 第一字节翻转 U/L 位(异或 0x02)，中间插 ff:fe
    m = mac_parts
    b0 = m[0] ^ 0x02
    groups = [
        (b0 << 8) | m[1],
        (m[2] << 8) | 0xFF,
        (0xFE << 8) | m[3],
        (m[4] << 8) | m[5],
    ]
    ll = "fe80::" + ":".join(format(g, "x") for g in groups)
    return ll, iface


class Target:
    def __init__(self, ip):
        self.ip = ip
        self.host = ip          # 8080 HTTP 端点（可能是本地转发 127.0.0.1）
        self.port = 8080
        self.forwarder = None
        self.prepared = False

    def prepare(self):
        if self.prepared:
            return
        direct = False
        try:
            s = socket.create_connection((self.ip, 8080), timeout=2.5)
            s.close()
            direct = True
        except OSError:
            direct = False
        if not direct:
            ll, iface = discover_ipv6_link_local(self.ip)
            self.forwarder = LocalForwarder(ll, iface, 8080)
            self.host = "127.0.0.1"
            self.port = self.forwarder.port
        self.prepared = True

    def new_session(self, timeout=15):
        return Fh8080Session(self.host, self.port, timeout)


# ─────────────────────────── FiberHome 8080 UI 会话 ───────────────────────────

class Fh8080Session:
    """8080 FiberHome UI keep-alive 会话。

    登录响应没有 Set-Cookie，实测会话绑在同一条 TCP 连接上；本类复用同一个
    HTTPConnection。encodeUP = base64("user_name=...&password=...")。
    """

    def __init__(self, host, port, timeout=15):
        self.host = host
        self.port = port
        self.conn = http.client.HTTPConnection(host, port, timeout=timeout)

    def request(self, method, path, body=None, headers=None):
        self.conn.request(method, path, body=body, headers=headers or {})
        r = self.conn.getresponse()
        data = r.read()
        return r.status, data, dict(r.getheaders())

    def get(self, path, headers=None):
        st, data, _ = self.request("GET", path, headers=headers)
        return st, data

    def get_json(self, path):
        st, data = self.get(path)
        try:
            # 固件在 /mnt 下出现残留目录时，会把 imagefileupdate_usbdev 用裸换行拼接，
            # 严格 JSON 解析会报 Invalid control character，这里放宽控制字符检查。
            return st, json.loads(data.decode("utf-8", "replace"), strict=False)
        except Exception:
            return st, None

    def post_form(self, path, fields, headers=None):
        h = {"Content-Type": "application/x-www-form-urlencoded"}
        if headers:
            h.update(headers)
        return self.request("POST", path, urllib.parse.urlencode(fields), h)

    def login(self, user, password):
        """返回 True 成功 / False 密码错误。网络异常会向上抛。"""
        self.get("/")
        self.get("/cgi-bin/login.htm.cgi")
        enc = base64.b64encode(
            ("user_name=%s&password=%s" % (user, password)).encode()).decode()
        st, data, _ = self.post_form("/cgi-bin/login.htm.cgi", {"encodeUP": enc})
        if b"index_main" not in data:
            return False
        st, data = self.get("/index_main")
        return st == 200 and len(data) > 100

    def close(self):
        try:
            self.conn.close()
        except Exception:
            pass



# ─────────────────────────── 备份 / 下载 / 解码 ───────────────────────────

def _ftp_connect(ip, user, password, timeout=10):
    ftp = ftplib.FTP()
    ftp.connect(ip, 21, timeout=timeout)
    ftp.login(user, password)
    return ftp


def _ftp_basenames(ftp, path):
    """列目录只取文件名；目录不存在/无权限时返回 []。"""
    try:
        names = ftp.nlst(path)
    except ftplib.error_perm:
        return []
    out = []
    for n in names:
        base = os.path.basename(str(n).rstrip("/"))
        if base and base not in (".", ".."):
            out.append(base)
    return out


def ftp_backup_exists(ip, user, password, usb_name):
    """U 盘上是否存在可下载的旧备份。"""
    ftp = _ftp_connect(ip, user, password)
    try:
        names = _ftp_basenames(ftp, "/%s/e8_Config_Backup" % usb_name)
        return "ctce8_HG2xxG.cfg" in names
    finally:
        try:
            ftp.close()
        except Exception:
            pass


def usbdev_candidates(info):
    """imagefileupdate_usbdev 正常是 "usb1_0"；有残留目录时固件会把多个
    目录用裸换行拼在一起（如 "e8_Config_Backup\nusb1_0"），导致 JSON 非法。"""
    raw = (info or {}).get("imagefileupdate_usbdev", "") or ""
    return [x.strip() for x in re.split(r"[\r\n]+", raw) if x.strip()]


def pick_usb_name(candidates):
    for name in candidates:
        if name.lower().startswith("usb"):
            return name
    return candidates[0] if candidates else ""


def delete_stale_backups(ip, user, password, usb_name, extra_dirs):
    """删除 /mnt 下被误识别为 USB 的冗余备份目录，以及 U 盘里的旧备份文件。"""
    ftp = _ftp_connect(ip, user, password)
    try:
        # 1) 光猫 /mnt 顶层的残留目录（FTP 根就是 /mnt）
        for d in extra_dirs:
            if not d or d == usb_name or "/" in d or d in (".", ".."):
                continue
            for name in _ftp_basenames(ftp, "/" + d):
                try:
                    ftp.delete("/%s/%s" % (d, name))
                except ftplib.error_perm:
                    pass
            try:
                ftp.rmd("/" + d)
            except ftplib.error_perm:
                pass
        # 2) U 盘里的旧备份（含以前改名留下的 .bak_*）
        bdir = "/%s/e8_Config_Backup" % usb_name
        for name in _ftp_basenames(ftp, bdir):
            if name.startswith("ctce8_HG2xxG.cfg"):
                try:
                    ftp.delete(bdir + "/" + name)
                except ftplib.error_perm:
                    pass
        try:
            ftp.rmd(bdir)          # 空目录顺手删掉；非空/不允许就忽略
        except ftplib.error_perm:
            pass
    finally:
        try:
            ftp.close()
        except Exception:
            pass


def read_backup_state(session):
    st, state = session.get_json("/cgi-bin/imagefileupdate.cgi")
    if not isinstance(state, dict) or not isinstance(state.get("IMAGEFILEUPDATE"), dict):
        raise RuntimeError("读取 imagefileupdate.cgi 状态失败")
    return state["IMAGEFILEUPDATE"]


def _wait_backup_success(session):
    # 紧接着 GET 一次：成功时 imagefileupdate_sucess == "1"（再读会清空）
    st, after = session.get_json("/cgi-bin/imagefileupdate.cgi")
    if (after or {}).get("IMAGEFILEUPDATE", {}).get("imagefileupdate_sucess") == "1":
        return True
    # 有的固件可能稍慢；短暂重试几次
    for _ in range(10):
        time.sleep(0.3)
        st, after = session.get_json("/cgi-bin/imagefileupdate.cgi")
        if (after or {}).get("IMAGEFILEUPDATE", {}).get("imagefileupdate_sucess") == "1":
            return True
    return False


def trigger_usb_backup(session, ip, user, password, usb_name=None):
    """调隐藏的 imagefileupdate.cgi 把配置备份到光猫 U 盘；返回 U 盘设备名。"""
    info = read_backup_state(session)
    candidates = usbdev_candidates(info)
    usb_name = usb_name or pick_usb_name(candidates)
    if not usb_name:
        raise RuntimeError("U 盘未挂载或未被识别（imagefileupdate_usbdev 为空）")

    # FiberHome addsessionkey(): sessionkey = G_session + 4 位补零的 params 长度
    params = urllib.parse.urlencode({"localdev": usb_name})
    body = params + "&sessionkey=" + ("%04d" % len(params))
    st, data, _ = session.request(
        "POST", "/cgi-bin/imagefileupdate.cgi", body,
        {"Content-Type": "application/x-www-form-urlencoded",
         "Referer": "http://%s:%d/index_main" % (session.host, session.port)})
    if st != 200 or (b'"success": true' not in data and b'"success":true' not in data):
        raise RuntimeError("触发备份失败: HTTP %s %r" % (st, data[:120]))

    if not _wait_backup_success(session):
        raise RuntimeError("备份未成功（U 盘空间、只读或已有同名文件？）")
    return usb_name


def download_backup(ip, user, password, usb_name):
    """通过光猫自带 vsFTPd(21) 下载 /<usb_name>/e8_Config_Backup/ctce8_HG2xxG.cfg。"""
    remote = "/%s/e8_Config_Backup/ctce8_HG2xxG.cfg" % usb_name
    ftp = ftplib.FTP()
    try:
        ftp.connect(ip, 21, timeout=10)
        ftp.login(user, password)
        buf = bytearray()
        ftp.retrbinary("RETR " + remote, buf.extend)
        try:
            ftp.quit()
        except Exception:
            ftp.close()
        return bytes(buf)
    finally:
        try:
            ftp.close()
        except Exception:
            pass


def parse_backup(data):
    """ctce8_HG2xxG.cfg：tar -> 每个成员是 Base64 文本 -> 解出配置，返回凭据。"""
    tf = tarfile.open(fileobj=io.BytesIO(data), mode="r:*")
    decoded = {}
    for m in tf.getmembers():
        if not m.isfile():
            continue
        raw = tf.extractfile(m).read()
        try:
            decoded[m.name] = base64.b64decode(raw)
        except Exception:
            pass
    tf.close()
    if "factory.conf" not in decoded or "param.xml" not in decoded:
        raise RuntimeError("备份包结构不符合预期（缺少 factory.conf / param.xml）")

    conf_text = decoded["factory.conf"].decode("utf-8", "replace")
    conf = {}
    for line in conf_text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            conf[k.strip()] = v.strip()

    xml_text = decoded["param.xml"].decode("utf-8", "replace")
    xml_params = {}
    for name in ("TelnetUserName", "TelnetPassword", "TelnetPort"):
        m = re.search(r'<param name="' + name + r'"[^>]*value="([^"]*)"', xml_text)
        if m:
            xml_params[name] = m.group(1)
    m = re.search(r'<param name="Password"[^>]*dev_func="dev_X_CT_COM_TeleComAccount_Password"[^>]*value="([^"]*)"', xml_text)

    super_user = conf.get("TelecomAccount") or "telecomadmin"
    super_pwd = conf.get("TelecomPasswd") or (m.group(1) if m else "")
    telnet_user = xml_params.get("TelnetUserName") or "root"
    telnet_pwd = xml_params.get("TelnetPassword") or ""
    brmac = conf.get("brmac", "")
    if not super_pwd or not telnet_pwd:
        raise RuntimeError("未能从备份中解出超级密码或 Telnet 密码")
    # 两处超管密码交叉核对（存在 param.xml 的 Password 时）
    if m and super_pwd != m.group(1):
        raise RuntimeError("factory.conf 与 param.xml 中的超管密码不一致")
    return {
        "super_user": super_user,
        "super_pwd": super_pwd,
        "telnet_user": telnet_user,
        "telnet_pwd": telnet_pwd,
        "brmac": brmac,
    }


# ─────────────────────────── Telnet 客户端（标准库最小实现） ───────────────────────────

IAC, DONT, DO, WONT, WILL, SB, SE = 255, 254, 253, 252, 251, 250, 240


class MiniTelnet:
    def __init__(self, host, port=23, timeout=8):
        self.s = socket.create_connection((host, port), timeout=timeout)
        self.s.setblocking(False)
        self.buf = ""

    def _recv(self, wait=0.2):
        r, _, _ = select.select([self.s], [], [], wait)
        if not r:
            return False
        try:
            data = self.s.recv(8192)
        except BlockingIOError:
            return False
        if not data:
            return False
        out = bytearray()
        rep = bytearray()
        i = 0
        while i < len(data):
            b = data[i]
            if b == IAC and i + 1 < len(data):
                cmd = data[i + 1]
                if cmd in (DO, DONT, WILL, WONT) and i + 2 < len(data):
                    rep += bytes([IAC, WONT if cmd == DO else DONT, data[i + 2]])
                    i += 3
                    continue
                if cmd == SB:
                    j = data.find(bytes([IAC, SE]), i + 2)
                    i = (j + 2) if j != -1 else len(data)
                    continue
                i += 2
                continue
            out.append(b)
            i += 1
        if rep:
            self.s.sendall(rep)
        self.buf += out.decode("utf-8", "replace")
        return True

    def read_until(self, tokens, timeout=10):
        end = time.time() + timeout
        while time.time() < end:
            for t in tokens:
                if t in self.buf:
                    return t
            self._recv(0.2)
        return None

    def send(self, line):
        self.s.sendall(line.encode() + b"\r\n")

    def close(self):
        try:
            self.s.close()
        except Exception:
            pass


def telnet_verify(host, user, password):
    if not is_port_open(host, 23, timeout=1.5):
        return False
    try:
        tn = MiniTelnet(host, 23, timeout=8)
    except OSError:
        return False
    try:
        if not tn.read_until(["login:", "Login:"], 10):
            return False
        tn.buf = ""
        tn.send(user)
        if not tn.read_until(["assword:"], 8):
            return False
        tn.buf = ""
        tn.send(password)
        got = tn.read_until(["#", "$", "Login incorrect", "Login:"], 8)
        if got not in ("#", "$"):
            return False
        tn.buf = ""
        tn.send("id")
        tn.read_until(["#", "$"], 5)
        return "uid=0(root)" in tn.buf
    finally:
        tn.close()


# ─────────────────────────── 交互界面 ───────────────────────────

def ask_ip():
    print(BANNER)
    print("请先输入您的光猫IP（默认192.168.1.1）")
    print(BANNER)
    print("（输入完成后按回车继续）")
    print(BANNER)
    print("默认请留空")
    ip = read_line().strip()
    return ip or DEFAULT_IP


def ask_password():
    print(BANNER)
    print("请输入普通用户密码（useradmin）")
    print(BANNER)
    print("（输入完成后按回车继续）")
    print(BANNER)
    return read_secret()


def ask_reuse_old_backup():
    print(BANNER)
    print("XP! 发现旧的备份文件，要直接下载嘛？")
    print(BANNER)
    print("1. 直接下载该备份")
    print("2. 删除并重新备份")
    print(BANNER)
    while True:
        try:
            choice = read_line().strip()
        except EOFError:
            raise SystemExit(0)
        if choice in ("1", "2"):
            return choice
        print("请输入 1 或 2：")


def main():
    print(BANNER)
    print("FiberHomeSuper for HG6201T")
    print(BANNER)
    print("1. 开始获取密码")
    print("3. 退出")
    print()
    try:
        choice = input("请选择：").strip()
    except EOFError:
        return
    if choice != "1":
        return

    ip = ask_ip()
    target = Target(ip)
    session = None
    useradmin_pwd = None

    # 密码可重试：错误则显示「密码错误请重试」并回到密码输入
    while True:
        useradmin_pwd = ask_password()
        print(BANNER)
        print("正在登录光猫")
        print(BANNER)
        step_text = "正在登录到光猫WebUI"
        sys.stdout.write(step_text + "  *")
        sys.stdout.flush()
        try:
            target.prepare()
            if session is not None:
                session.close()
            session = target.new_session()
            ok = session.login("useradmin", useradmin_pwd)
        except Exception as e:
            sys.stdout.write("\r" + "连接光猫失败" + _trim_previous(len(step_text) + 4) + "\n")
            sys.stdout.flush()
            print("错误信息：%s" % e)
            return
        if not ok:
            sys.stdout.write("\r" + "密码错误请重试" + _trim_previous(len(step_text) + 4) + "\n")
            sys.stdout.flush()
            try:
                session.close()
            except Exception:
                pass
            session = None
            continue
        sys.stdout.write("\r" + step_text + " ✔️" + _trim_previous(len(step_text) + 2) + "\n")
        sys.stdout.flush()
        break

    try:
        def inspect_backup_state():
            info = read_backup_state(session)
            candidates = usbdev_candidates(info)
            if not candidates:
                raise RuntimeError("U 盘未挂载或未被识别（imagefileupdate_usbdev 为空）")
            return info, candidates

        info, candidates = status_step("正在检查U盘状态", inspect_backup_state)
        usb_name = pick_usb_name(candidates)
        extra_dirs = [c for c in candidates if c != usb_name]

        try:
            has_old_backup = ftp_backup_exists(ip, "useradmin", useradmin_pwd, usb_name)
        except Exception:
            has_old_backup = False

        if extra_dirs or has_old_backup:
            # 发现残留目录 / 旧备份：问用户是直接下载旧的，还是删掉重新备份
            choice = ask_reuse_old_backup()
            if choice == "1" and has_old_backup:
                pass  # 直接用 U 盘里现有的旧备份，下面照常下载/解析/核验
            else:
                if choice == "1":
                    print("U 盘上没有可直接下载的旧备份，将重新备份")
                status_step("正在删除冗余备份", lambda: delete_stale_backups(
                    ip, "useradmin", useradmin_pwd, usb_name, extra_dirs))
                info, candidates = status_step("正在重新检查U盘状态", inspect_backup_state)
                usb_name = pick_usb_name(candidates) or usb_name
                status_step("正在重新备份配置", lambda: trigger_usb_backup(
                    session, ip, "useradmin", useradmin_pwd, usb_name))
        else:
            status_step("正在提取备份文件", lambda: trigger_usb_backup(
                session, ip, "useradmin", useradmin_pwd, usb_name))

        def save_local():
            data = download_backup(ip, "useradmin", useradmin_pwd, usb_name)
            os.makedirs(BACKUP_DIR, exist_ok=True)
            try:
                os.chmod(BACKUP_DIR, 0o700)
            except OSError:
                pass
            with open(BACKUP_FILE, "wb") as f:
                f.write(data)
            try:
                os.chmod(BACKUP_FILE, 0o600)
            except OSError:
                pass
            return data

        backup_bytes = status_step("正在将文件保存到本地", save_local)

        # 关掉 useradmin 连接，下面用独立新连接核验超管与 Telnet
        try:
            session.close()
        except Exception:
            pass
        session = None

        creds = {}

        def verify_super():
            c = parse_backup(backup_bytes)
            creds.update(c)
            admin = target.new_session()
            try:
                ok2 = admin.login(c["super_user"], c["super_pwd"])
            finally:
                try:
                    admin.close()
                except Exception:
                    pass
            if not ok2:
                raise RuntimeError("超级用户密码登录核验失败")
            return True

        status_step("正在核验超级用户密码", verify_super)

        def verify_telnet():
            # 若 23 未开，则按实测成功的 telnetenable.cgi?key=brmac 方式开启（只改 Telnet 开关）
            if not is_port_open(ip, 23, timeout=1.5):
                admin = target.new_session()
                try:
                    admin.login(creds["super_user"], creds["super_pwd"])
                    key = re.sub(r"[^0-9A-Fa-f]", "", creds.get("brmac", "")).upper()
                    if len(key) != 12:
                        raise RuntimeError("brmac 无效，无法开启 Telnet")
                    admin.get("/cgi-bin/telnetenable.cgi?telnetenable=1&key=" + key)
                finally:
                    try:
                        admin.close()
                    except Exception:
                        pass
                for _ in range(20):
                    if is_port_open(ip, 23, timeout=1.0):
                        break
                    time.sleep(0.25)
            if not telnet_verify(ip, creds["telnet_user"], creds["telnet_pwd"]):
                raise RuntimeError("Telnet 密码登录核验失败")
            return True

        status_step("正在核验Telnet密码", verify_telnet)

        print(BANNER)
        print("提取成功~您可以对您的光猫为所欲为了喵oωo")
        print(BANNER)
        print("超级密码：" + creds["super_pwd"])
        print("Telnet密码：" + creds["telnet_pwd"])
        print(BANNER)
        print("请妥善保管好您的密码，不要外泄或忘记哦~ XP")
    except Exception as e:
        print("提取失败：%s" % e)
        return
    finally:
        if session is not None:
            try:
                session.close()
            except Exception:
                pass
        if target.forwarder is not None:
            target.forwarder.close()


if __name__ == "__main__":
    main()
