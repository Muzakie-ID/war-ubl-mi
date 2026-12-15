#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
xiaomi-ubl — Xiaomi bootloader unlock helper for Linux.

Combines two projects into one command-line tool:
  * war-ubl (HeroRBL)  -> timed "apply for unlock" at 00:00 Beijing time
  * MiUnlockApp        -> Xiaomi account login, session exchange, request signing,
                          data-center selection, fastboot token parsing and the
                          unlock flow: nonce -> device/clear -> ahaUnlock -> fastboot

Run without arguments for the numbered menu. Commands:
  cookie                       save the cookie from the Mi Community app (used to apply)
  status                       Mi Community: can this account apply for unlock?
  apply                        send the unlock application (timed for 00:00 CST, or --now)
  warlog                       results of past wars
  login   --for unlock         sign in to your Xiaomi account for unlocking (on the PC)
  info                         read codename and token from the phone in fastboot
  unlock                       get Xiaomi's signature and unlock the bootloader

Use it only with your own account and your own device. Unlocking erases all data.
"""
from __future__ import annotations

import argparse
import base64
import getpass
import gzip
import hashlib
import hmac
import json
import math
import multiprocessing
import os
import random
import shutil
import socket
import ssl
import statistics
import string
import struct
import subprocess
import sys
import tempfile
import threading
import time
from collections import deque
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from urllib.parse import parse_qs, parse_qsl, quote, urlencode, urlparse

try:
    import requests
except ImportError:  # pragma: no cover
    sys.exit("Missing module 'requests'. Install it: pip install requests cryptography")

VERSION = "1.0.0"

# ───────────────────────────── colours / logging ───────────────────────────── #
_TTY = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None
C = {k: (v if _TTY else "") for k, v in dict(
    red="\033[31m", green="\033[32m", yellow="\033[33m", blue="\033[34m",
    magenta="\033[35m", cyan="\033[36m", bold="\033[1m", reset="\033[0m").items()}
_print_lock = threading.Lock()
VERBOSE = False


def log(tag: str, msg: str, color: str = "") -> None:
    with _print_lock:
        print(f"{C.get(color, '')}{tag:<12}{C['reset']} {msg}", flush=True)


def ok(msg):   log("[OK]", msg, "green")
def info(msg): log("[Info]", msg, "cyan")
def warn(msg): log("[Warn]", msg, "yellow")
def err(msg):  log("[Error]", msg, "red")


def debug(msg):
    if VERBOSE:
        log("[Debug]", msg, "magenta")


def ask(prompt: str) -> str:
    return input(f"{C['blue']}{'[Input]':<12}{C['reset']} {prompt}").strip()


def confirm(prompt: str) -> bool:
    return ask(f"{prompt} [y/N]: ").lower() in ("y", "yes")


class Fail(RuntimeError):
    pass


# ───────────────────────────── session storage ───────────────────────────── #
CONFIG_DIR = os.path.join(os.environ.get("XDG_CONFIG_HOME", os.path.expanduser("~/.config")), "xiaomi-ubl")


def _session_path(kind: str) -> str:
    return os.path.join(CONFIG_DIR, f"{kind}.json")


def save_session(kind: str, data: dict) -> None:
    os.makedirs(CONFIG_DIR, mode=0o700, exist_ok=True)
    path = _session_path(kind)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(data, f, indent=2)
    ok(f"Session saved to {path} (readable only by you)")


def load_session(kind: str) -> dict | None:
    try:
        with open(_session_path(kind)) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


# ───────────────────────────── crypto (AES-128-CBC) ───────────────────────────── #
_IV = b"0102030405060708"


def _pad(b: bytes) -> bytes:
    n = 16 - len(b) % 16
    return b + bytes([n]) * n


def _unpad(b: bytes) -> bytes:
    return b[: -b[-1]]


def _aes(key: bytes, data: bytes, encrypt: bool) -> bytes:
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        c = Cipher(algorithms.AES(key), modes.CBC(_IV))
        op = c.encryptor() if encrypt else c.decryptor()
        return op.update(data) + op.finalize()
    except ImportError:
        try:
            from Cryptodome.Cipher import AES
        except ImportError:
            try:
                from Crypto.Cipher import AES
            except ImportError:
                sys.exit("Missing AES module. Install it: pip install cryptography")
        c = AES.new(key, AES.MODE_CBC, iv=_IV)
        return c.encrypt(data) if encrypt else c.decrypt(data)


def aes_encrypt(key: bytes, data: bytes) -> bytes:
    return _aes(key, _pad(data), True)


def aes_decrypt(key: bytes, data: bytes) -> bytes:
    return _unpad(_aes(key, data, False))


def b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


# ───────────────────────────── Xiaomi account login ───────────────────────────── #
SERVICE_LOGIN = "https://account.xiaomi.com/pass/serviceLogin"
SERVICE_LOGIN_AUTH2 = "https://account.xiaomi.com/pass/serviceLoginAuth2"
IDENTITY_LIST = "https://account.xiaomi.com/identity/list"
USER_QUOTA = "https://account.xiaomi.com/identity/pass/sms/userQuota"
SEND_EMAIL = "https://account.xiaomi.com/identity/auth/sendEmailTicket"
SEND_PHONE = "https://account.xiaomi.com/identity/auth/sendPhoneTicket"
VERIFY_EMAIL = "https://account.xiaomi.com/identity/auth/verifyEmail"
VERIFY_PHONE = "https://account.xiaomi.com/identity/auth/verifyPhone"
LONGPOLLING_URL = "https://account.xiaomi.com/longPolling/loginUrl"
IDC_CONFIG_URL = "https://api.account.xiaomi.com/pass/configuration"

PASSPORT_UA = "offici5l/migate"
BROWSER_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36")
SID = {"apply": "18n_bbs_global", "unlock": "unlockApi"}
PASS_KEYS = ("deviceId", "passToken", "userId")


def _new_session() -> requests.Session:
    s = requests.Session()
    s.headers.update({
        "User-Agent": PASSPORT_UA,
        "Content-Type": "application/x-www-form-urlencoded",
        "Accept": "application/json;charset=UTF-8",
        "Accept-Language": "en-US,en;q=0.9",
    })
    return s


def _json(resp: requests.Response) -> dict:
    resp.raise_for_status()
    t = resp.text
    return json.loads(t[11:] if t.startswith("&&&START&&&") else t)


def _cookies(s: requests.Session) -> dict:
    # get_dict() instead of .get(): the same cookie may come from several domains.
    return s.cookies.get_dict()


class Login:
    """Password (+ email/SMS code) or QR login, ported from MiUnlockApp's mi_auth.py."""

    def __init__(self, kind: str):
        self.kind = kind
        self.sid = SID[kind]
        self.safe = kind == "unlock"  # unlockApi needs checkSafeAddress, it is part of _sign
        self.s = _new_session()

    def _service_params(self) -> dict:
        params = {"sid": self.sid, "_json": "true"}
        if self.safe:
            params["checkSafeAddress"] = "true"
        return _json(self.s.get(SERVICE_LOGIN, params=params))

    # ---- password ----
    def with_password(self, user: str, password: str) -> dict:
        self.s.cookies.clear()
        init = self._service_params()
        self.auth = {
            "sid": self.sid, "_json": "true",
            "checkSafeAddress": "true" if self.safe else "false",
            "serviceParam": init["serviceParam"], "qs": init["qs"],
            "callback": init["callback"], "_sign": init["_sign"],
            "user": user.strip(),
            "hash": hashlib.md5(password.encode()).hexdigest().upper(),
        }
        res = _json(self.s.post(SERVICE_LOGIN_AUTH2, data=self.auth))
        if res.get("code") == 70016:
            raise Fail("Wrong Xiaomi ID / email / phone or password")
        if res.get("notificationUrl"):
            self._two_factor(res["notificationUrl"])
        elif res.get("code") != 0:
            raise Fail(f"Xiaomi login error {res.get('code')}: {res.get('desc')}")
        return self.exchange()

    def _two_factor(self, notification_url: str) -> None:
        ctx = parse_qs(urlparse(notification_url).query).get("context", [None])[0]
        if not ctx:
            raise Fail("Xiaomi asked for verification but gave no context. Try QR login.")
        opts = _json(self.s.get(IDENTITY_LIST, params={"sid": self.sid, "supportedMask": "0",
                                                         "context": ctx})).get("options", [])
        methods = (["EM"] if 8 in opts else []) + (["PH"] if 4 in opts else [])
        if not methods:
            raise Fail(f"No supported verification method (options {opts}). Try QR login.")
        names = {"EM": "email", "PH": "SMS"}
        method = methods[0]
        if len(methods) > 1:
            pick = ask(f"Send verification code by 1) email or 2) SMS? [1]: ")
            method = "PH" if pick == "2" else "EM"
        quota = _json(self.s.post(USER_QUOTA, data={"addressType": method,
                                                     "contentType": "160040", "_json": "true"}))
        if quota.get("info") is not None and int(quota["info"]) <= 0:
            raise Fail(f"Xiaomi {names[method]} code limit reached for today")
        sent = _json(self.s.post(SEND_PHONE if method == "PH" else SEND_EMAIL))
        if sent.get("code") == 20024:
            raise Fail(f"Xiaomi asks to wait {(sent.get('data') or {}).get('wt', 60)}s before resending")
        if sent.get("code") != 0:
            raise Fail(sent.get("tips") or sent.get("desc") or f"Send code error {sent.get('code')}")
        info(f"Verification code sent by {names[method]}")
        code = ask("Enter the code: ")
        res = _json(self.s.post(VERIFY_PHONE if method == "PH" else VERIFY_EMAIL,
                                data={"ticket": code, "trust": "true", "_json": "true"}))
        if res.get("code") != 0:
            raise Fail(res.get("desc", "Wrong code"))
        first = self.s.get(res["location"], allow_redirects=False)
        follow = first.headers.get("Location")
        if follow:
            self.s.get(follow, allow_redirects=False)
        res = _json(self.s.post(SERVICE_LOGIN_AUTH2, data=self.auth))
        if res.get("code") != 0:
            raise Fail(f"Login after verification failed: {res.get('code')} {res.get('desc')}")

    # ---- QR ----
    def with_qr(self) -> dict:
        self.s.cookies.clear()
        init = self._service_params()
        params = {"sid": self.sid, "_json": "false", "serviceParam": init["serviceParam"],
                  "qs": init["qs"], "callback": init["callback"], "_sign": init["_sign"]}
        if self.safe:
            params["checkSafeAddress"] = "true"
        lp = _json(self.s.get(LONGPOLLING_URL, params=params))
        url, poll, timeout = lp["loginUrl"], lp["lp"], int(lp.get("timeout", 30))
        print()
        try:
            import qrcode  # optional
            q = qrcode.QRCode(border=1)
            q.add_data(url)
            q.print_ascii(invert=True)
        except ImportError:
            info("Install 'qrcode' (pip install qrcode) to see the QR code in the terminal.")
        info(f"Open this link / scan with the Xiaomi app or camera:\n{' ' * 13}{url}")
        info("Waiting for confirmation on the phone (up to 5 minutes)...")
        deadline = time.time() + 300
        while time.time() < deadline:
            try:
                self.s.get(poll, timeout=timeout + 5)
            except requests.RequestException as e:
                debug(f"poll: {e}")
            if all(_cookies(self.s).get(k) for k in PASS_KEYS):
                return self.exchange()
            time.sleep(1)
        raise Fail("QR login timed out")

    # ---- service token exchange ----
    def exchange(self) -> dict:
        passport = {k: _cookies(self.s).get(k) for k in PASS_KEYS}
        if not all(passport.values()):
            raise Fail("Xiaomi did not return passToken / userId / deviceId")
        return exchange_service(self.kind, passport)


def _service_login(passport: dict, sid: str, safe: bool):
    """serviceLogin with the three passport cookies -> nonce, ssecurity, location."""
    for use_safe in ([True, False] if safe else [False, True]):
        s = _new_session()
        for k, v in passport.items():
            s.cookies.set(k, v)
        params = {"sid": sid, "_json": "true"}
        if use_safe:
            params["checkSafeAddress"] = "true"
        ans = _json(s.get(SERVICE_LOGIN, params=params))
        debug(f"serviceLogin safe={use_safe}: code={ans.get('code')} keys={sorted(ans)}")
        if ans.get("location"):
            return ans, s
    raise Fail(f"Service {sid} did not accept the session (code {ans.get('code')}). Log in again.")


def exchange_service(kind: str, passport: dict) -> dict:
    """Turns passport cookies into service cookies. Also used to refresh an expired session."""
    sid = SID[kind]
    ans, s = _service_login(passport, sid, safe=(kind == "unlock"))
    nonce, ssecurity, location = ans.get("nonce"), ans.get("ssecurity"), ans["location"]
    sign = quote(b64(hashlib.sha1(f"nonce={nonce}&{ssecurity}".encode()).digest())) if nonce else ""

    if kind == "apply":
        url = f"{location}&clientSign={sign}" if nonce and ssecurity else location
        s.get(url)
        got = _cookies(s)
        if not got.get("new_bbs_serviceToken"):
            raise Fail("Mi Community did not return new_bbs_serviceToken")
        return {"kind": kind, "passport": passport, "serviceToken": got["new_bbs_serviceToken"],
                "deviceId": passport["deviceId"], "userId": passport["userId"], "saved": int(time.time())}

    if not nonce or not ssecurity:
        raise Fail("unlockApi did not return nonce/ssecurity. Log in again.")
    # STS of unlock.update.* gives service cookies only to a browser UA; try the paired host too.
    parsed = urlparse(location)
    hosts = [parsed.netloc]
    if parsed.netloc.endswith(".intl.miui.com"):
        hosts.append(parsed.netloc[: -len(".intl.miui.com")] + ".miui.com")
    elif parsed.netloc.endswith(".miui.com"):
        hosts.append(parsed.netloc[: -len(".miui.com")] + ".intl.miui.com")
    path = parsed.path + ("?" + parsed.query if parsed.query else "")
    for host in hosts:
        for url in (f"{parsed.scheme}://{host}{path}&clientSign={sign}", f"{parsed.scheme}://{host}{path}"):
            probe = _new_session()
            for k, v in passport.items():
                probe.cookies.set(k, v)
            try:
                r = probe.get(url, headers={"User-Agent": BROWSER_UA,
                                            "Accept": "text/html,application/json;q=0.9,*/*;q=0.8"})
                debug(f"STS {host}: HTTP {r.status_code}")
            except requests.RequestException as e:
                debug(f"STS {host}: {e}")
                continue
            got = _cookies(probe)
            if any(k.lower().endswith("servicetoken") for k in got):
                return {"kind": kind, "passport": passport, "ssecurity": ssecurity,
                        "userId": passport["userId"], "deviceId": passport["deviceId"],
                        "cookies": got, "stsDomain": f"{parsed.scheme}://{parsed.netloc}",
                        "saved": int(time.time())}
    raise Fail("unlock service did not return a serviceToken (STS refused). Try logging in again.")


def get_session(kind: str, refresh: bool) -> dict:
    sess = load_session(kind)
    if not sess:
        raise Fail(f"No saved session. Run: xiaomi-ubl login --for {kind}")
    if refresh:
        info("Refreshing the service session...")
        sess = exchange_service(kind, sess["passport"])
        save_session(kind, sess)
    return sess


# ───────────────────────────── Mi Community (apply) ───────────────────────────── #
API_HOST = "sgp-api.buy.mi.com"
STATE_PATH = "/bbs/api/global/user/bl-switch/state"
APPLY_PATH = "/bbs/api/global/apply/bl-auth"
BBS_UA = "okhttp/4.12.0"
CST = timezone(timedelta(hours=8))


def bbs_cookie(sess: dict | None, raw: str | None) -> str:
    if raw:
        return raw.strip().rstrip(";") + ";"
    return (f"new_bbs_serviceToken={sess['serviceToken']};versionCode=500411;"
            f"versionName=5.4.11;deviceId={sess['deviceId']};")


COOKIE_FILE = "cookie"  # cookie copied from the Mi Community app (the recommended way to apply)
IS_TERMUX = "com.termux" in os.environ.get("PREFIX", "")


def normalize_cookie(raw: str) -> str:
    c = raw.strip().strip("'\"")
    if c.lower().startswith("cookie:"):
        c = c[7:].strip()
    if "new_bbs_serviceToken=" not in c:
        raise Fail("This is not a Mi Community cookie: it must contain new_bbs_serviceToken=")
    return c.rstrip(";") + ";"


def save_cookie(cookie: str) -> None:
    os.makedirs(CONFIG_DIR, mode=0o700, exist_ok=True)
    fd = os.open(_session_path(COOKIE_FILE), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump({"cookie": cookie, "saved": int(time.time())}, f)


def apply_cookies(raw: list | None, ask_web: bool) -> tuple[list, dict | None]:
    """Cookies for Mi Community: --cookie, else the saved app cookie, else (risky) the web login."""
    if raw:
        return [normalize_cookie(c) for c in raw], None
    saved = load_session(COOKIE_FILE)
    if saved and saved.get("cookie"):
        return [saved["cookie"]], None
    sess = load_session("apply")
    if sess:
        warn("No app cookie saved: using the web login session. An account that logged in this way "
             "and applied right after was BLOCKED for 10 days. Prefer the cookie from the "
             "Mi Community app (menu 1 / xiaomi-ubl cookie).")
        if ask_web and not confirm("Use the web login session anyway?"):
            raise Fail("Cancelled. Save the app cookie first: xiaomi-ubl cookie")
        return [bbs_cookie(sess, None)], sess
    raise Fail("No cookie yet. Paste the cookie from the Mi Community app: menu 1 / xiaomi-ubl cookie")


def cmd_cookie(a) -> int:
    print("Copy the Cookie header of https://sgp-api.buy.mi.com/bbs/api/global/apply/bl-auth from the\n"
          "Mi Community app (HTTP Toolkit / PCAPdroid / Proxyman), starting with new_bbs_serviceToken=")
    raw = a.value or getpass.getpass(f"{C['blue']}{'[Input]':<12}{C['reset']} Paste cookie (hidden): ")
    cookie = normalize_cookie(raw)
    try:
        check_state(cookie)
    except Fail as e:
        err(str(e))
        if not confirm("The server did not accept it. Save anyway?"):
            return 1
    save_cookie(cookie)
    ok(f"Cookie saved to {_session_path(COOKIE_FILE)} (readable only by you)")
    return 0


def check_state(cookie: str) -> bool:
    r = requests.get(f"https://{API_HOST}{STATE_PATH}", timeout=15,
                     headers={"Cookie": cookie, "User-Agent": BBS_UA, "Accept": "application/json"})
    try:
        j = r.json()
    except ValueError:
        raise Fail(f"State check: HTTP {r.status_code}, not JSON")
    debug(f"state: {j}")
    if j.get("code") == 100004:
        raise Fail("Cookie expired (100004 need login): copy a fresh cookie from the Mi Community app (menu 1)")
    if j.get("code") != 0:
        raise Fail(f"State check error {j.get('code')}: {j.get('msg') or j.get('message')}")
    d = j.get("data") or {}
    is_pass, btn, deadline = d.get("is_pass"), d.get("button_state"), d.get("deadline_format", "")
    if is_pass == 1:
        ok(f"Unlock permission already GRANTED (valid until {deadline})")
        return False
    msg = {
        (4, 1): ("green", "Account is ready: you can apply for unlock"),
        (4, 2): ("red", f"Account blocked from applying until {deadline}"),
        (4, 3): ("yellow", "Account is younger than 30 days, cannot apply yet"),
    }.get((is_pass, btn), ("yellow", f"Unknown state is_pass={is_pass} button_state={btn}"))
    log("[Status]", msg[1], msg[0])
    return (is_pass, btn) == (4, 1)


APPLY_RESULT = {
    1: ("green", "APPROVED — unlock permission granted"),
    2: ("yellow", "Already applied / account error, retry after deadline"),
    3: ("red", "Daily quota exhausted, try again tomorrow"),
    4: ("red", "Account error, retry after deadline"),
    6: ("red", "Server busy"),
}


def describe_apply(j: dict) -> tuple:
    if not j:
        return "red", "No/invalid response"
    if j.get("code") not in (0, None):
        return "red", f"code {j.get('code')}: {j.get('msg') or j.get('message')}"
    d = j.get("data") or {}
    r = d.get("apply_result", -1)
    col, text = APPLY_RESULT.get(r, ("red", f"apply_result={r}"))
    if d.get("deadline_format") and r in (2, 3, 4):
        text += f" (deadline {d['deadline_format']} CST)"
    return col, text


def _raw_request(cookie: str, retry: bool) -> bytes:
    body = json.dumps({"is_retry": retry}, separators=(",", ":")).encode()
    head = (f"POST {APPLY_PATH} HTTP/1.1\r\nHost: {API_HOST}\r\nCookie: {cookie}\r\n"
            f"Accept: application/json\r\nContent-Type: application/json; charset=utf-8\r\n"
            f"Content-Length: {len(body)}\r\nUser-Agent: {BBS_UA}\r\nConnection: close\r\n\r\n")
    return head.encode() + body


_HEAD_REQ = (f"HEAD / HTTP/1.1\r\nHost: {API_HOST}\r\nUser-Agent: {BBS_UA}\r\n"
             f"Connection: keep-alive\r\n\r\n").encode()


def _read_http(sock, head: bool = False) -> tuple[int, dict, bytes]:
    """Reads one HTTP/1.1 response; stops at Content-Length so keep-alive works."""
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(65536)
        if not chunk:
            raise ConnectionError("connection closed by server")
        buf += chunk
    raw_head, body = buf.split(b"\r\n\r\n", 1)
    lines = raw_head.decode("latin-1").split("\r\n")
    status = int(lines[0].split()[1])
    hdr = {}
    for line in lines[1:]:
        k, _, v = line.partition(":")
        hdr[k.strip().lower()] = v.strip()
    if head or status in (204, 304):
        return status, hdr, b""
    if "chunked" in hdr.get("transfer-encoding", ""):
        while not body.endswith(b"0\r\n\r\n"):
            chunk = sock.recv(65536)
            if not chunk:
                break
            body += chunk
        out = b""
        while body:
            line, _, rest = body.partition(b"\r\n")
            try:
                size = int(line.split(b";")[0], 16)
            except ValueError:
                break
            if size == 0:
                break
            out += rest[:size]
            body = rest[size + 2:]
        body = out
    elif "content-length" in hdr:
        n = int(hdr["content-length"])
        while len(body) < n:
            chunk = sock.recv(65536)
            if not chunk:
                break
            body += chunk
    else:
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            body += chunk
    if "gzip" in hdr.get("content-encoding", ""):
        try:
            body = gzip.decompress(body)
        except OSError:
            pass
    return status, hdr, body


def _date_ms(hdr: dict) -> float | None:
    try:
        return parsedate_to_datetime(hdr["date"]).timestamp() * 1000
    except (KeyError, TypeError, ValueError):
        return None


_TCP_QUICKACK = getattr(socket, "TCP_QUICKACK", 12)


def _tune_socket(sock) -> None:
    """war-ubl TCP tuning: no Nagle, no delayed ACK, high socket priority."""
    for level, opt, val in ((socket.IPPROTO_TCP, socket.TCP_NODELAY, 1),
                            (socket.IPPROTO_TCP, _TCP_QUICKACK, 1),
                            (socket.SOL_SOCKET, getattr(socket, "SO_PRIORITY", 12), 6)):
        try:
            sock.setsockopt(level, opt, val)
        except OSError:
            pass


def _tls_connect(ip: str, warm: bool = True):
    """TLS connection to the API. warm=True sends one HEAD first: the first request on a
    fresh connection is much slower than the next ones, so shots must not pay for it."""
    raw = socket.create_connection((ip, 443), timeout=10)
    _tune_socket(raw)
    s = ssl.create_default_context().wrap_socket(raw, server_hostname=API_HOST)
    _tune_socket(s)
    if warm:
        s.sendall(_HEAD_REQ)
        _read_http(s, head=True)
        _tune_socket(s)  # QUICKACK is one-shot in the kernel, set it again
    return s


def fast_cores() -> list[int]:
    """CPUs with the highest max frequency (big / performance cores); CPU0 stays for the system."""
    allowed = sorted(os.sched_getaffinity(0))
    freq = {}
    for c in allowed:
        try:
            with open(f"/sys/devices/system/cpu/cpu{c}/cpufreq/cpuinfo_max_freq") as f:
                freq[c] = int(f.read())
        except (OSError, ValueError):
            pass
    if freq:
        top = max(freq.values())
        cores = [c for c, f in freq.items() if f >= top * 0.95]
        label = f" ({top / 1e6:.2f} GHz)"
    else:
        cores, label = allowed, " (no frequency info)"
    if len(cores) > 1 and 0 in cores:
        cores.remove(0)
    info(f"Worker cores: {', '.join(f'CPU{c}' for c in cores)}{label}; CPU0 left for the system")
    return cores


# ───────────────────────────── time sources ───────────────────────────── #
NTP_SERVERS = ("time.google.com", "time.cloudflare.com", "pool.ntp.org")


def _local_ms() -> float:
    return time.time_ns() / 1e6


def ntp_sample(server: str) -> tuple[float, float]:
    """(offset, delay) in ms. True time = local time + offset."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(2)
    try:
        t1 = _local_ms()
        s.sendto(b"\x1b" + 47 * b"\0", (server, 123))
        data, _ = s.recvfrom(1024)
        t4 = _local_ms()
    finally:
        s.close()

    def ts(o):
        sec, frac = struct.unpack("!II", data[o:o + 8])
        return (sec - 2208988800 + frac / 2 ** 32) * 1000
    t2, t3 = ts(32), ts(40)
    return ((t2 - t1) + (t3 - t4)) / 2, (t4 - t1) - (t3 - t2)


class Clock:
    """True time = local clock + offset (offset from NTP). Picklable for the workers."""

    def __init__(self, offset_ms: float = 0.0):
        self.offset = offset_ms

    def now(self) -> float:
        return _local_ms() + self.offset

    def sleep_until(self, target_ms: float) -> None:
        while True:
            left = target_ms - self.now()
            if left <= 0:
                return
            if left > 30:
                time.sleep((left - 25) / 1000)
            elif left > 2:
                time.sleep(0.0003)  # not sleep(0): with real-time priority that would hog the core
            # last ~2 ms: busy-wait for precision


class Monitor:
    """Watches the network and the clocks while waiting for the war.

    * ping: HEAD on a warm keep-alive TLS connection (same conditions as a shot)
    * NTP: every ~45 s to several servers, the lowest-delay sample wins
    * server clock: from the HTTP Date header. It has 1 s resolution, so probes are timed to
      land exactly on the estimated second boundary: each answer (old or new second) halves
      the uncertainty, like a bisection.
    """

    def __init__(self, ip: str):
        self.ip = ip
        self.sock = None
        self.rtt = deque(maxlen=60)
        self.ntp = deque(maxlen=12)       # (offset, delay, server)
        self.ntp_last = 0.0
        self.srv = deque(maxlen=120)      # (mid_local_ms, date_ms)
        self.srv_lo, self.srv_hi = -math.inf, math.inf

    # -- network --
    def _conn(self):
        if self.sock is None:
            self.sock = _tls_connect(self.ip, warm=True)
        return self.sock

    def close(self):
        if self.sock:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None

    def probe(self) -> None:
        try:
            s = self._conn()
            t0 = _local_ms()
            s.sendall(_HEAD_REQ)
            _, hdr, _ = _read_http(s, head=True)
            t1 = _local_ms()
        except (OSError, ssl.SSLError, ValueError, IndexError) as e:
            debug(f"probe: {e}")
            self.close()
            return
        if hdr.get("connection", "").lower() == "close":
            self.close()
        self.rtt.append(t1 - t0)
        d = _date_ms(hdr)
        if d is not None:
            self.srv.append(((t0 + t1) / 2, d))
            self._update_server()

    def _update_server(self) -> None:
        # Server local-offset `o` must satisfy: date <= mid + o < date + 1000 for every sample.
        samples = list(self.srv)
        while samples:
            lo = max(d - m for m, d in samples)
            hi = min(d + 1000 - m for m, d in samples)
            if lo <= hi:
                self.srv_lo, self.srv_hi = lo, hi
                return
            samples.pop(0)  # inconsistent (route jitter): forget the oldest

    def update_ntp(self) -> None:
        self.ntp_last = time.time()
        for server in NTP_SERVERS:
            try:
                off, delay = ntp_sample(server)
                self.ntp.append((off, delay, server))
            except (OSError, struct.error):
                continue

    # -- estimates --
    def rtt_stats(self) -> tuple[float, float, float]:
        """(median, p10, jitter) in ms; jitter is the robust std (1.4826 * MAD)."""
        if not self.rtt:
            return 200.0, 200.0, 50.0
        xs = sorted(self.rtt)
        med = statistics.median(xs)
        p10 = xs[int(len(xs) * 0.1)]
        mad = statistics.median(abs(x - med) for x in xs)
        return med, p10, max(1.4826 * mad, 0.5)

    def ntp_best(self) -> tuple[float, float, str] | None:
        return min(self.ntp, key=lambda x: x[1]) if self.ntp else None

    def server_offset_local(self) -> tuple[float, float] | None:
        """(server - local offset, uncertainty) in ms, once narrower than one second."""
        if not math.isfinite(self.srv_lo) or self.srv_hi - self.srv_lo >= 1000:
            return None
        # The bisection can shrink to ~0 ms, but route asymmetry/jitter is invisible to it:
        # never claim better than the ping jitter.
        half = max((self.srv_hi - self.srv_lo) / 2, self.rtt_stats()[2], 1.0)
        return (self.srv_lo + self.srv_hi) / 2, half

    def next_probe_at(self, interval_s: float) -> float:
        """Local time (ms) of the next probe: aimed at the next server second boundary."""
        now = _local_ms()
        med = self.rtt_stats()[0]
        if not math.isfinite(self.srv_lo) or not self.rtt:
            return now + interval_s * 1000
        o = (self.srv_lo + self.srv_hi) / 2 if self.srv_hi - self.srv_lo < 1000 else self.srv_lo + 500
        o += random.uniform(-1, 1) * min(5.0, (self.srv_hi - self.srv_lo) / 4)
        boundary = math.ceil((now + interval_s * 1000 + o) / 1000) * 1000  # server time
        return boundary - o - med / 2                                       # local send time

    def status_line(self, clock: Clock, target: float) -> str:
        med, p10, jit = self.rtt_stats()
        parts = [f"T-{_hms(target - clock.now())}", f"ping {med:.0f}ms (min {p10:.0f}, ±{jit:.1f})"]
        b = self.ntp_best()
        parts.append(f"NTP {b[0]:+.1f}ms ±{b[1] / 2:.0f}" if b else "NTP n/a")
        so = self.server_offset_local()
        if so:
            parts.append(f"server clock {so[0] - clock.offset:+.0f}ms ±{so[1]:.0f}")
        else:
            parts.append("server clock: measuring")
        return " | ".join(parts)


def _hms(ms: float) -> str:
    s = max(0, int(ms / 1000))
    return f"{s // 3600:02d}:{s % 3600 // 60:02d}:{s % 60:02d}"


def _countdown(clock: Clock, until_ms: float, label: str) -> None:
    while True:
        left = until_ms - clock.now()
        if left <= 0:
            break
        if _TTY:
            print(f"\r{C['cyan']}{'[Wait]':<12}{C['reset']} {label} {_hms(left)}   ", end="", flush=True)
        time.sleep(min(0.25, max(left / 1000, 0.01)))
    if _TTY:
        print()


# ───────────────────────────── shot workers ───────────────────────────── #
def _shot_worker(clock, ip, when, cookie, idx, core, conn) -> None:
    """One shot in its own process: no shared GIL, pinned to a core, GC off while spinning."""
    import gc
    rec = {"shot": idx, "planned_send": when, "core": core, "rt": False}
    if core is not None:
        try:
            os.sched_setaffinity(0, {core})
        except OSError:
            rec["core"] = None
    try:  # real-time priority works only as root; otherwise a nicer nice
        os.sched_setscheduler(0, os.SCHED_FIFO, os.sched_param(10))
        rec["rt"] = True
    except (OSError, AttributeError):
        try:
            os.nice(-5)
        except OSError:
            pass
    try:
        req = _raw_request(cookie, retry=idx > 1)
        clock.sleep_until(when - 2500)
        with _tls_connect(ip, warm=True) as s:  # warm connection, like the measured ping
            gc.collect()
            gc.disable()
            clock.sleep_until(when)
            s.sendall(req)
            t_send = clock.now()
            gc.enable()
            status, hdr, body = _read_http(s)
            t_recv = clock.now()
        try:
            j = json.loads(body.decode("utf-8", "ignore"))
        except ValueError:
            j = {}
        rec.update(sent=t_send, drift=t_send - when, rtt=t_recv - t_send, http=status,
                   date=_date_ms(hdr), ts=j.get("ts"), response=j)
    except (OSError, ssl.SSLError, ValueError, IndexError) as e:
        rec["error"] = str(e)
    conn.send(rec)
    conn.close()


# ───────────────────────────── apply command ───────────────────────────── #
WARLOG = os.path.join(CONFIG_DIR, "war-log.jsonl")


def _write_warlog(entry: dict) -> None:
    os.makedirs(CONFIG_DIR, mode=0o700, exist_ok=True)
    with open(WARLOG, "a") as f:
        f.write(json.dumps(entry, default=str) + "\n")


def _recheck_accounts(ready: list, sess: dict | None, cookie_mode: bool, force: bool = False) -> list:
    """Right before the war: the session may have expired during a long wait.
    A saved login is refreshed automatically from its passport cookies."""
    info("Re-checking the session before the war...")
    out = []
    for c in ready:
        try:
            check_state(c)
            out.append(c)
            continue
        except Fail as e:
            warn(str(e))
        except requests.RequestException as e:
            warn(f"State check failed ({e}), keeping the session")
            out.append(c)
            continue
        if cookie_mode or not sess:
            warn("The cookie is no longer accepted; copy a fresh one from the app (menu 1)")
            if force:
                out.append(c)
            continue
        try:
            fresh = exchange_service("apply", sess["passport"])
            save_session("apply", fresh)
            c2 = bbs_cookie(fresh, None)
            check_state(c2)
            ok("Session refreshed")
            out.append(c2)
        except (Fail, requests.RequestException, KeyError) as e:
            err(f"Could not refresh the session: {e}")
    return out


def compare_clocks(mon: "Monitor", clock: Clock) -> tuple[float, float] | None:
    """Prints server clock vs NTP. Returns (server - true time, uncertainty) in ms."""
    so = mon.server_offset_local()
    if not so:
        warn("Server clock: not enough data yet")
        return None
    diff, unc = so[0] - clock.offset, so[1]
    has_ntp = mon.ntp_best() is not None
    ref = "NTP" if has_ntp else "the local clock (NTP unreachable)"
    short = "NTP" if has_ntp else "local"
    if abs(diff) <= unc:
        info(f"Server clock vs {ref}: {diff:+.0f} ms ±{unc:.0f} -> no measurable difference")
    else:
        word = "AHEAD" if diff > 0 else "BEHIND"
        log("[Clock]", f"Server clock is {abs(diff):.0f} ms {word} of {ref} (±{unc:.0f}): server 00:00:00 "
                       f"happens at {short} time {'23:59:59.%03d' % (1000 - diff) if diff > 0 else '00:00:00.%03d' % -diff}",
            "yellow")
    return diff, unc


def calibrate_server_clock(mon: "Monitor", clock: Clock, seconds: int) -> None:
    info(f"Measuring the Xiaomi server clock (HTTP Date) for ~{seconds} s...")
    end = time.time() + seconds
    while time.time() < end:
        nxt = mon.next_probe_at(1.0)
        while _local_ms() < nxt:
            time.sleep(min(0.2, max((nxt - _local_ms()) / 1000, 0)))
        mon.probe()
    mon.close()
    med, _, jit = mon.rtt_stats()
    info(f"Ping {med:.0f} ms ±{jit:.1f} (one-way ~{med / 2:.0f} ms)")
    compare_clocks(mon, clock)


def _wake_lock() -> None:
    """Termux: keep Android from suspending the war (like war-ubl)."""
    if shutil.which("termux-wake-lock") and os.system("termux-wake-lock >/dev/null 2>&1") == 0:
        import atexit
        atexit.register(lambda: os.system("termux-wake-unlock >/dev/null 2>&1"))
        ok("Termux wake-lock on")


MAX_SHOTS_PER_ACCOUNT = 4


def cmd_apply(a) -> int:
    cookies, sess = apply_cookies(a.cookie, ask_web=True)
    _wake_lock()

    ready = []
    for i, c in enumerate(cookies, 1):
        info(f"Checking account #{i}...")
        try:
            if check_state(c) or a.force:
                ready.append(c)
        except Fail as e:
            err(str(e))
            if a.force:
                ready.append(c)
    if not ready:
        err("No account is ready to apply. Use --force to send anyway.")
        return 1

    if a.now:
        for c in ready:
            r = requests.post(f"https://{API_HOST}{APPLY_PATH}", timeout=15, data='{"is_retry":true}',
                              headers={"Cookie": c, "User-Agent": BBS_UA, "Accept": "application/json",
                                       "Content-Type": "application/json; charset=utf-8"})
            try:
                j = r.json()
            except ValueError:
                j = {}
            debug(f"apply: HTTP {r.status_code} {r.text[:300]}")
            col, text = describe_apply(j)
            log("[Result]", text, col)
        return 0

    ip = socket.getaddrinfo(API_HOST, 443, socket.AF_INET, socket.SOCK_STREAM)[0][4][0]
    info(f"{API_HOST} -> {ip}")
    mon = Monitor(ip)
    mon.update_ntp()
    best = mon.ntp_best()
    clock = Clock(best[0] if best else 0.0)
    if best:
        ok(f"NTP {best[2]}: local clock offset {best[0]:+.1f} ms (±{best[1] / 2:.0f})")
    else:
        warn("NTP unreachable: the server clock (HTTP Date) will be used once measured")

    if a.test:
        midnight = clock.now() + 60_000
        warn("TEST mode: the 'midnight' is 60 s from now")
    else:
        nxt = (datetime.now(CST) + timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0)
        midnight = nxt.timestamp() * 1000
    info(f"War at {datetime.fromtimestamp(midnight / 1000, CST):%Y-%m-%d %H:%M:%S} CST = "
         f"{datetime.fromtimestamp(midnight / 1000).astimezone():%H:%M:%S %Z} local")
    cores = [] if a.no_pin else fast_cores()
    if midnight - clock.now() > 120_000:
        calibrate_server_clock(mon, clock, seconds=40)

    # ── 1. idle until the monitoring window ──
    _countdown(clock, midnight - a.monitor * 1000, "Monitoring starts in")
    ready = _recheck_accounts(ready, sess, cookie_mode=sess is None, force=a.force)
    if not ready:
        err("No usable session left for the war. Log in again: xiaomi-ubl login --for apply")
        return 1

    # ── 2. monitor: ping + NTP + server clock, until the plan is locked ──
    lock_at = midnight - 6000
    info("Monitoring network and clocks (Ctrl-C to stop)...")
    last_line = 0.0
    while clock.now() < lock_at:
        if time.time() - mon.ntp_last > 45:
            mon.update_ntp()
            b = mon.ntp_best()
            if b:
                clock.offset = b[0]
        left = midnight - clock.now()
        interval = 1.0 if left < 60_000 else 2.0
        nxt_local = min(mon.next_probe_at(interval), lock_at - clock.offset)
        while _local_ms() < nxt_local:
            time.sleep(min(0.2, max((nxt_local - _local_ms()) / 1000, 0)))
        if clock.now() >= lock_at:
            break
        mon.probe()
        if _TTY and time.time() - last_line > 0.5:
            last_line = time.time()
            print(f"\r{C['cyan']}{'[Monitor]':<12}{C['reset']} {mon.status_line(clock, midnight)}   ",
                  end="", flush=True)
    if _TTY:
        print()
    mon.close()
    log("[Monitor]", mon.status_line(clock, midnight), "cyan")

    # ── 3. lock the plan ──
    med, p10, jit = mon.rtt_stats()
    ntp = mon.ntp_best()
    so = mon.server_offset_local()
    srv_true = (so[0] - clock.offset, so[1]) if so else None  # server clock minus true time
    mode = a.clock
    if mode == "auto":
        mode = "ntp" if ntp else ("server" if srv_true and srv_true[1] < 100 else "local")
    if mode == "server" and not srv_true:
        warn("Server clock not measured precisely enough, falling back to NTP/local")
        mode = "ntp" if ntp else "local"
    if mode == "local":
        clock.offset = 0.0
    target = midnight - srv_true[0] if mode == "server" else midnight  # true time of server 00:00
    clock_unc = srv_true[1] if mode == "server" else (ntp[1] / 2 if ntp and mode == "ntp" else 50.0)
    one_way = med / 2
    unc = math.hypot(jit, clock_unc)
    # Default net from real results: the ticket landed ~50 ms BEFORE NTP midnight and the quota
    # was gone ~25 ms later, so the net leans early and shots sit ~--spacing ms apart.
    before = a.before if a.before is not None else max(60.0, 30 + 2 * unc)
    after = a.after if a.after is not None else max(30.0, 2 * unc)
    # Few shots per account: fewer requests are gentler on the account.
    per_acc = MAX_SHOTS_PER_ACCOUNT * len(ready)
    n = a.shots if a.shots else min(per_acc, max(3, round((before + after) / a.spacing) + 1))
    n = max(1, n)
    arrivals = [0.0] if n == 1 else [-before + (before + after) * i / (n - 1) for i in range(n)]
    plan = [(target - one_way + arr + a.advance, ready[i % len(ready)], i + 1, arr)
            for i, arr in enumerate(arrivals)]

    compare_clocks(mon, clock)
    info(f"Clock used: {mode}; ping {med:.0f} ms ±{jit:.1f} -> one-way {one_way:.0f} ms; "
         f"uncertainty ±{unc:.0f} ms")
    if mode == "ntp" and srv_true and abs(srv_true[0]) > max(20, srv_true[1]):
        info("Tip: the net is aimed at NTP midnight; to aim at the server clock use --clock server")
    gap = (before + after) / (n - 1) if n > 1 else 0
    info(f"Net: {n} shots, arrivals from {-before:+.0f} to {after:+.0f} ms, every {gap:.0f} ms")
    for when, _, idx, arr in plan:
        info(f"Shot {idx}: send {datetime.fromtimestamp(when / 1000, CST):%H:%M:%S}."
             f"{int(when % 1000):03d} CST -> arrives {arr:+.0f} ms"
             + (f" on CPU{cores[(idx - 1) % len(cores)]}" if cores else ""))

    # ── 4. fire: one process per shot ──
    # One pipe per worker, no multiprocessing.Queue: Android/Termux has no sem_open.
    ctx = multiprocessing.get_context("fork")
    workers, pipes = [], []
    for i, (when, cookie, idx, _) in enumerate(plan):
        core = cores[i % len(cores)] if cores else None
        rd, wr = ctx.Pipe(duplex=False)
        p = ctx.Process(target=_shot_worker, args=(clock, ip, when, cookie, idx, core, wr), daemon=True)
        p.start()
        wr.close()
        workers.append(p)
        pipes.append(rd)
    _countdown(clock, plan[0][0], "Firing in")
    recs: dict[int, dict] = {}
    deadline = time.time() + 45
    from multiprocessing.connection import wait as _mp_wait
    while pipes and time.time() < deadline:
        for rd in _mp_wait(pipes, timeout=1):
            try:
                r = rd.recv()
                recs[r["shot"]] = r
            except (EOFError, OSError):
                pass
            pipes.remove(rd)
    for p in workers:
        p.join(1)
        if p.is_alive():
            p.terminate()

    # ── 5. report + calibration log ──
    print()
    for when, _, idx, arr in plan:
        r = recs.get(idx, {"error": "no result (timeout)"})
        where = (f"CPU{r['core']}" if r.get("core") is not None else "any CPU") + (", RT" if r.get("rt") else "")
        if "error" in r:
            log("[Result]", f"Shot {idx} (arr {arr:+.0f} ms): error {r['error']}", "red")
            continue
        col, text = describe_apply(r["response"])
        est = r["sent"] + one_way - target
        srv = f", server ts {r['ts']}" if r.get("ts") else ""
        log("[Result]", f"Shot {idx}: {text} | arrived ~{est:+.0f} ms, drift {r['drift']:+.2f} ms, "
                        f"rtt {r['rtt']:.0f} ms{srv}, {where}", col)
        r["arrival_est"] = est
    _write_warlog({
        "when": datetime.now(CST).isoformat(), "test": a.test, "clock": mode, "target": target,
        "midnight": midnight, "ntp": ntp, "server_offset": srv_true, "rtt_median": med, "rtt_p10": p10,
        "jitter": jit, "one_way": one_way, "before": before, "after": after, "advance": a.advance,
        "shots": [dict(recs.get(idx, {"shot": idx, "error": "timeout"}), planned_arrival=arr)
                  for _, _, idx, arr in plan],
    })
    info(f"Run saved to {WARLOG} (see: xiaomi-ubl warlog)")
    if any((r.get("response", {}).get("data") or {}).get("apply_result") == 1 for r in recs.values()):
        ok("Done. Next: bind the account on the phone (Developer options -> Mi Unlock status), "
           "wait the required hours, then run: xiaomi-ubl unlock")
    return 0


def cmd_warlog(a) -> int:
    try:
        with open(WARLOG) as f:
            runs = [json.loads(line) for line in f if line.strip()]
    except OSError:
        info("No war log yet")
        return 0
    for run in runs[-a.last:]:
        so = run.get("server_offset")
        print(f"\n{C['bold']}{run['when'][:19]}{C['reset']}{' (test)' if run.get('test') else ''} "
              f"clock={run['clock']} ping={run['rtt_median']:.0f}ms ±{run['jitter']:.1f} "
              f"server={'%+.0fms' % so[0] if so else 'n/a'} net={-run['before']:+.0f}..{run['after']:+.0f}ms "
              f"advance={run['advance']:+.0f}")
        for s in run["shots"]:
            if "error" in s:
                print(f"   shot {s['shot']}: planned {s['planned_arrival']:+.0f} ms  error {s['error']}")
                continue
            col, text = describe_apply(s.get("response") or {})
            print(f"   shot {s['shot']}: planned {s['planned_arrival']:+5.0f} ms  "
                  f"arrived ~{s.get('arrival_est', 0):+5.0f} ms  ts={s.get('ts')}  "
                  f"{C[col]}{text}{C['reset']}")
    return 0


def cmd_status(a) -> int:
    cookies, _ = apply_cookies([a.cookie] if a.cookie else None, ask_web=False)
    check_state(cookies[0])
    return 0


# ───────────────────────────── unlock.update.* API ───────────────────────────── #
SIGN_KEY = b"2tBeoEyJTunmWUGq7bQH2Abn0k2NhhurOaqBfyxCuLVgn4AVj7swcawe53uDUno"
UNLOCK_SID = "miui_unlocktool_client"
DOMAINS = {
    "Singapore": "https://unlock.update.intl.miui.com",
    "China": "https://unlock.update.miui.com",
    "India": "https://in-unlock.update.intl.miui.com",
    "Russia": "https://ru-unlock.update.intl.miui.com",
    "Europe": "https://eu-unlock.update.intl.miui.com",
}
ZONE_CODES = {20031, 20045, 30002}  # "bind account" / wrong data center -> try another zone
ERRORS = {
    10000: "Bad request", 10001: "Signature verification failed", 10002: "Too many tries, try later",
    10003: "Internal server error", 10004: "Request expired, check your clock/internet",
    10005: "Invalid nonce", 10006: "Client version too old",
    20030: "You unlocked a device too recently. Try again in 1 month.",
    20031: "Device is not bound to this Xiaomi account (or wrong data center). Bind it in "
           "Developer options -> Mi Unlock status",
    20033: "User portrait invalid", 20034: "This account cannot unlock devices",
    20036: "Waiting period not finished yet",
    20037: "Too many devices unlocked with this account",
    20041: "Link a phone number to the account first at account.xiaomi.com",
}


def unlock_sign(path: str, params: dict, ssecurity: str) -> dict:
    """Request signing, as in MiUnlockApp UnlockCrypto.sign()."""
    key = base64.b64decode(ssecurity)
    if len(key) != 16:
        raise Fail("ssecurity is broken, log in again")
    raw = dict(params)
    raw["sid"] = UNLOCK_SID
    if "data" in raw:
        raw["data"] = b64(raw["data"].encode())
    order = sorted(raw)
    sign_str = f"POST\n{path}\n" + "&".join(f"{k}={raw[k]}" for k in order)
    sign_hex = hmac.new(SIGN_KEY, sign_str.encode(), hashlib.sha1).hexdigest()
    cur_sign = b64(aes_encrypt(key, sign_hex.encode()))
    enc = {k: b64(aes_encrypt(key, raw[k].encode())) for k in order}
    sha_in = f"POST&{path}&" + "&".join([f"{k}={enc[k]}" for k in order] + [f"sign={cur_sign}", ssecurity])
    enc["sign"] = cur_sign
    enc["signature"] = b64(hashlib.sha1(sha_in.encode()).digest())
    return enc


class UnlockApi:
    def __init__(self, sess: dict):
        self.sess = sess

    def post(self, domain: str, path: str, params: dict) -> dict:
        signed = unlock_sign(path, params, self.sess["ssecurity"])
        r = requests.post(f"{domain}{path}?{urlencode(signed)}", data=b"", timeout=30,
                          headers={"User-Agent": "XiaomiPCSuite",
                                   "Content-Type": "application/octet-stream"},
                          cookies=self.sess["cookies"])
        if r.status_code != 200:
            raise Fail(f"HTTP {r.status_code} on {domain}{path}")
        try:
            key = base64.b64decode(self.sess["ssecurity"])
            j = json.loads(base64.b64decode(aes_decrypt(key, base64.b64decode(r.text.strip()))))
        except Exception:
            raise Fail(f"Could not decrypt response from {domain} (wrong zone or expired session)")
        debug(f"{path} @ {domain}: { {k: v for k, v in j.items() if k != 'encryptData'} }")
        return j

    def nonce(self, domain: str) -> str:
        j = self.post(domain, "/api/v2/nonce", {"r": "".join(random.choices(string.ascii_lowercase, k=16))})
        if j.get("code") != 0 or not j.get("nonce"):
            raise Fail(f"nonce: {describe(j)}")
        return j["nonce"]

    def device_clear(self, domain: str, product: str) -> dict:
        return self.post(domain, "/api/v2/unlock/device/clear", {
            "appId": "1", "nonce": self.nonce(domain),
            "data": json.dumps({"product": product}, separators=(",", ":"))})

    def aha_unlock(self, domain: str, product: str, token: str) -> dict:
        data = {
            "clientId": "2", "clientVersion": "7.6.727.43",
            "deviceInfo": {"boardVersion": "", "deviceName": "", "product": product, "socId": ""},
            "deviceToken": token, "language": "en", "operate": "unlock",
            "pcId": hashlib.md5(self.sess["deviceId"].encode()).hexdigest(),
            "region": "", "uid": self.sess["userId"],
        }
        return self.post(domain, "/api/v3/ahaUnlock", {
            "appId": "1", "nonce": self.nonce(domain), "data": json.dumps(data, separators=(",", ":"))})


def describe(j: dict) -> str:
    code = j.get("code", -1)
    text = ERRORS.get(code) or j.get("descEN") or j.get("description") or "unknown error"
    wait = (j.get("data") or {}).get("waitHour") if isinstance(j.get("data"), dict) else None
    if wait:
        text += f" — {wait} hour(s) left (~{datetime.now() + timedelta(hours=int(wait)):%Y-%m-%d %H:%M})"
    return f"[{code}] {text}"


def zone_for_uid(uid: str) -> str | None:
    """Data center for a uid from Xiaomi's official config (MiUnlockApp DataCenter.kt)."""
    try:
        n = int(uid)
        idc = requests.get(IDC_CONFIG_URL, params={"keys": "idc"}, timeout=15,
                           headers={"User-Agent": "XiaomiPCSuite"}).json()["data"]["idc"]
    except Exception as e:
        debug(f"idc config: {e}")
        return None
    for zone, cfg in idc.items():
        ranges = []
        if "userId.min" in cfg:
            ranges.append((cfg["userId.min"], cfg["userId.max"]))
        for ext in cfg.get("extend.idRange") or []:
            if "userId.min" in ext:
                ranges.append((ext["userId.min"], ext["userId.max"]))
        if any(int(lo) <= n <= int(hi) for lo, hi in ranges):
            return zone
    return None


# ───────────────────────────── fastboot (system binary) ───────────────────────────── #
class Fastboot:
    def __init__(self, serial: str | None):
        self.bin = shutil.which("fastboot")
        if not self.bin:
            raise Fail("'fastboot' not found. Install android-tools / android-sdk-platform-tools "
                       "(see install.sh)")
        self.serial = serial

    def run(self, *args: str, timeout: int = 30) -> tuple[int, str]:
        cmd = [self.bin] + (["-s", self.serial] if self.serial else []) + list(args)
        debug("$ " + " ".join(cmd))
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        out = (p.stdout or "") + (p.stderr or "")
        debug(out.strip())
        return p.returncode, out

    def wait_device(self) -> str:
        info("Waiting for a device in fastboot mode (Volume Down + Power, connect USB)...")
        for i in range(120):
            if i == 10:
                warn("Still no device. This must run on the computer the phone is plugged into "
                     "(a VPS/server has no USB). Check: cable, 'lsusb' shows 18d1/2717, fastboot mode.")
            _, out = self.run("devices")
            devs = [l.split()[0] for l in out.splitlines() if l.strip().endswith("fastboot")]
            if devs:
                if not self.serial:
                    if len(devs) > 1:
                        raise Fail(f"Several devices found ({', '.join(devs)}), pick one with --serial")
                    self.serial = devs[0]
                ok(f"Device found: {self.serial}")
                return self.serial
            time.sleep(1)
        raise Fail("No fastboot device. Check the cable and USB permissions (udev rules / try sudo).")

    def getvar(self, name: str) -> str:
        _, out = self.run("getvar", name)
        for line in out.splitlines():
            line = line.replace("(bootloader)", "").strip()
            if line.lower().startswith(f"{name}:"):
                return line.split(":", 1)[1].strip()
        return ""

    def token(self) -> str:
        # Older firmware: "oem get_token" (token split over several INFO lines);
        # HyperOS: "getvar token".
        _, out = self.run("oem", "get_token")
        parts = [l.split("token:", 1)[1].strip() for l in out.splitlines() if "token:" in l]
        tok = "".join(parts)
        if not tok:
            tok = self.getvar("token")
        if not tok or len(tok) < 16:
            raise Fail("The device did not return a token")
        return tok

    def stage_and_unlock(self, blob: bytes) -> None:
        with tempfile.NamedTemporaryFile(prefix="ubl-", suffix=".bin", delete=False) as f:
            f.write(blob)
            path = f.name
        try:
            rc, out = self.run("stage", path)
            if rc != 0:
                raise Fail(f"fastboot stage failed: {out.strip()}")
            ok("Signature uploaded to the bootloader")
            rc, out = self.run("oem", "unlock", timeout=60)
            print(out.strip())
            if rc != 0 and "FAIL" in out:
                raise Fail("Bootloader refused 'oem unlock'")
        finally:
            os.unlink(path)


DEVICE_FILE = "device"  # last product/token read from fastboot, for checks without the phone


def save_device(product: str, token: str) -> None:
    os.makedirs(CONFIG_DIR, mode=0o700, exist_ok=True)
    fd = os.open(_session_path(DEVICE_FILE), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump({"product": product, "token": token, "saved": int(time.time())}, f)


def _fastboot_device_present() -> bool:
    exe = shutil.which("fastboot")
    if not exe:
        return False
    try:
        out = subprocess.run([exe, "devices"], capture_output=True, text=True, timeout=10).stdout
    except (OSError, subprocess.SubprocessError):
        return False
    return any(l.strip().endswith("fastboot") for l in out.splitlines())


def cmd_info(a) -> int:
    fb = Fastboot(a.serial)
    fb.wait_device()
    product = fb.getvar("product")
    token = fb.token()
    save_device(product, token)
    ok(f"product (codename): {product}")
    ok(f"token: {token}")
    info("Saved: 'xiaomi-ubl unlock --dry-run' can now check the wait time without the phone")
    for v in ("unlocked", "device-state"):
        val = fb.getvar(v)
        if val:
            info(f"{v}: {val}")
    return 0


def cmd_unlock(a) -> int:
    sess = get_session("unlock", refresh=True)
    api = UnlockApi(sess)
    fb = None
    saved = load_session(DEVICE_FILE) or {}
    if a.product and a.token:
        product, token = a.product, a.token
        info(f"Using the given product {product} and token (no phone needed)")
    elif a.dry_run and saved and not a.serial and not _fastboot_device_present():
        product, token = saved["product"], saved["token"]
        info(f"No phone connected: checking with the token saved on "
             f"{datetime.fromtimestamp(saved['saved']):%Y-%m-%d %H:%M} ({product})")
    else:
        fb = Fastboot(a.serial)
        fb.wait_device()
        product = fb.getvar("product")
        if not product:
            raise Fail("Could not read codename (getvar product)")
        token = fb.token()
        save_device(product, token)
    ok(f"Device {product}, token {len(token)} chars")
    if fb is None and not a.dry_run:
        a.dry_run = True
        warn("No phone connected: running as --dry-run (the signature cannot be flashed)")

    dc = zone_for_uid(sess["userId"])
    first = [DOMAINS[dc]] if dc in DOMAINS else []
    if a.zone:
        first = [DOMAINS[a.zone]]
    domains = list(dict.fromkeys(first + [sess.get("stsDomain") or ""] + list(DOMAINS.values())))
    domains = [d for d in domains if d]
    info(f"Account data center: {dc or 'unknown'}; trying {domains[0]} first")

    domain, clear = None, None
    for d in domains:
        try:
            clear = api.device_clear(d, product)
            domain = d
            break
        except Fail as e:
            debug(f"{d}: {e}")
    if not domain:
        raise Fail("Unlock server refused the session on every domain. Run: xiaomi-ubl login --for unlock")
    if clear.get("code") == 0:
        log("[Notice]", clear.get("notice", ""), "yellow")
        if clear.get("cleanOrNot") == 1:
            warn("ALL DATA ON THE PHONE WILL BE ERASED")
    else:
        debug(f"device/clear: {describe(clear)}")

    if not a.dry_run and not a.yes and not confirm(
            f"Unlock {product}? This wipes the phone and cannot be undone"):
        info("Cancelled")
        return 1

    result = None
    for d in [domain] + [x for x in domains if x != domain]:
        try:
            result = api.aha_unlock(d, product, token)
            if result.get("code") == 10005:
                result = api.aha_unlock(d, product, token)
        except Fail as e:
            warn(f"{d}: {e}")
            continue
        info(f"ahaUnlock @ {d}: {describe(result) if result.get('code') else 'OK'}")
        if result.get("code") == 0 or result.get("code") not in ZONE_CODES:
            break
    if not result:
        raise Fail("No answer from any unlock server")
    if result.get("code") != 0:
        err(describe(result))
        uid = result.get("uid")
        if uid and str(uid) != str(sess["userId"]):
            warn(f"Server evaluated uid {uid}, your session is uid {sess['userId']}: different accounts!")
        return 2

    blob = bytes.fromhex(result["encryptData"])
    ok("Xiaomi signed the unlock request")
    if a.save_token:
        with open(a.save_token, "wb") as f:
            f.write(blob)
        ok(f"Signature saved to {a.save_token} (flash: fastboot stage <file> && fastboot oem unlock)")
    if a.dry_run:
        info("Dry run: nothing was sent to the bootloader")
        return 0
    fb.stage_and_unlock(blob)
    ok("Unlock command sent. The phone will wipe data and reboot. Done!")
    return 0


# ───────────────────────────── login command ───────────────────────────── #
def cmd_login(a) -> int:
    lg = Login(a.kind)
    if a.qr:
        sess = lg.with_qr()
    else:
        user = a.user or ask("Xiaomi ID / email / phone: ")
        password = getpass.getpass(f"{C['blue']}{'[Input]':<12}{C['reset']} Password (hidden): ")
        sess = lg.with_password(user, password)
    ok(f"Logged in, uid {sess['userId']} ({a.kind} session)")
    save_session(a.kind, sess)
    if a.kind == "apply":
        try:
            check_state(bbs_cookie(sess, None))
        except Fail as e:
            warn(str(e))
    return 0


def cmd_logout(a) -> int:
    for kind in ("apply", "unlock", COOKIE_FILE, DEVICE_FILE):
        p = _session_path(kind)
        if os.path.exists(p):
            os.remove(p)
            ok(f"Removed {p}")
    return 0


# ───────────────────────────── main ───────────────────────────── #
def _menu_choice(title: str, items: list) -> str:
    print(f"\n{C['bold']}{title}{C['reset']}")
    for key, label in items:
        print(f"  {C['cyan']}{key}{C['reset']}. {label}")
    return ask("Pilih nomor: ")


def _menu_run(args: list) -> None:
    try:
        run(args)
    except KeyboardInterrupt:
        print()
        warn("Dibatalkan")


def menu() -> int:
    print(f"{C['cyan']}{'=' * 50}{C['reset']}\n{C['bold']}  xiaomi-ubl {VERSION}{C['reset']}"
          f" — unlock bootloader Xiaomi\n{C['cyan']}{'=' * 50}{C['reset']}")
    while True:
        saved = load_session(COOKIE_FILE)
        cookie_state = (f"tersimpan {datetime.fromtimestamp(saved['saved']):%d/%m %H:%M}"
                        if saved else "belum ada")
        c = _menu_choice("MENU", [
            ("1", f"Input / ganti cookie aplikasi Mi Community ({cookie_state})"),
            ("2", "Cek status akun"),
            ("3", "Mulai war (otomatis jam 23:00 WIB / 00:00 CST)"),
            ("4", "Lihat log war"),
            ("5", "Unlock bootloader (PC + kabel USB)"),
            ("0", "Keluar"),
        ])
        if c == "1":
            _menu_run(["cookie"])
        elif c == "2":
            _menu_run(["status"])
        elif c == "3":
            if not IS_TERMUX and not os.environ.get("TMUX") and not os.environ.get("STY"):
                warn("Tidak di dalam tmux/screen: kalau SSH/terminal tertutup, war batal.")
            info("War berjalan sampai selesai; Ctrl-C untuk membatalkan.")
            _menu_run(["apply"])
        elif c == "4":
            _menu_run(["warlog"])
        elif c == "5":
            unlock_menu()
        elif c == "0":
            return 0
        else:
            warn("Pilihan tidak dikenal")


def unlock_menu() -> None:
    while True:
        c = _menu_choice("UNLOCK BOOTLOADER", [
            ("1", "Login akun Xiaomi (sesi unlock)"),
            ("2", "Baca info HP (fastboot)"),
            ("3", "Cek sisa masa tunggu (tanpa unlock)"),
            ("4", "UNLOCK sekarang (semua data HP terhapus)"),
            ("0", "Kembali"),
        ])
        if c == "1":
            _menu_run(["login", "--for", "unlock"])
        elif c == "2":
            _menu_run(["info"])
        elif c == "3":
            _menu_run(["unlock", "--dry-run"])
        elif c == "4":
            _menu_run(["unlock"])
        elif c == "0":
            return
        else:
            warn("Pilihan tidak dikenal")


def main() -> int:
    if len(sys.argv) == 1:
        try:
            return menu()
        except (KeyboardInterrupt, EOFError):
            print()
            return 0
    return run(sys.argv[1:])


def run(argv: list) -> int:
    global VERBOSE
    p = argparse.ArgumentParser(prog="xiaomi-ubl", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("-v", "--verbose", action="store_true", help="debug output")
    p.add_argument("--version", action="version", version=VERSION)
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("login", help="sign in to your Xiaomi account")
    s.add_argument("--for", dest="kind", choices=["apply", "unlock"], required=True,
                   help="apply = Mi Community session, unlock = Mi Unlock session")
    s.add_argument("--qr", action="store_true", help="log in by QR code instead of password")
    s.add_argument("--user", help="Xiaomi ID / email / phone")
    s.set_defaults(fn=cmd_login)

    s = sub.add_parser("cookie", help="save the cookie from the Mi Community app (used by apply/status)")
    s.add_argument("value", nargs="?", help="the cookie (asked for when omitted)")
    s.set_defaults(fn=cmd_cookie)

    s = sub.add_parser("logout", help="delete saved sessions")
    s.set_defaults(fn=cmd_logout)

    s = sub.add_parser("status", help="check if the account can apply for unlock")
    s.add_argument("--cookie", help="raw Cookie header (new_bbs_serviceToken=...) instead of login")
    s.set_defaults(fn=cmd_status)

    s = sub.add_parser("apply", help="apply for bootloader unlock (timed at 00:00 CST)")
    s.add_argument("--cookie", action="append",
                   help="raw Cookie header instead of saved login; repeat for several accounts")
    s.add_argument("--now", action="store_true", help="send one request right now")
    s.add_argument("--test", action="store_true", help="rehearsal: the war is 60 s from now")
    s.add_argument("--shots", type=int, help="number of shots (default: net width / --spacing, max 4 per account)")
    s.add_argument("--spacing", type=float, default=30, help="target gap between shots in ms (default 30)")
    s.add_argument("--before", type=float, help="net starts N ms before server 00:00 (default auto)")
    s.add_argument("--after", type=float, help="net ends N ms after server 00:00 (default auto)")
    s.add_argument("--advance", type=float, default=0,
                   help="shift the whole net by N ms (negative = earlier); calibrate with warlog")
    s.add_argument("--clock", choices=["auto", "ntp", "server", "local"], default="auto",
                   help="time reference: auto = NTP, else server Date clock, else local")
    s.add_argument("--monitor", type=int, default=300,
                   help="start monitoring ping/NTP/server clock N s before the war (default 300)")
    s.add_argument("--force", action="store_true", help="send even if status says not ready")
    s.add_argument("--no-pin", action="store_true", help="do not pin workers to performance cores")
    s.set_defaults(fn=cmd_apply)

    s = sub.add_parser("warlog", help="show past war runs (for calibrating --advance)")
    s.add_argument("--last", type=int, default=5, help="number of runs to show")
    s.set_defaults(fn=cmd_warlog)

    s = sub.add_parser("info", help="read codename and token from fastboot")
    s.add_argument("--serial", help="fastboot serial if several devices")
    s.set_defaults(fn=cmd_info)

    s = sub.add_parser("unlock", help="unlock the bootloader of a phone in fastboot")
    s.add_argument("--serial", help="fastboot serial if several devices")
    s.add_argument("--zone", choices=list(DOMAINS), help="force data center")
    s.add_argument("--dry-run", action="store_true",
                   help="only ask Xiaomi (shows remaining wait hours), do not unlock")
    s.add_argument("--save-token", metavar="FILE", help="also save the signed blob to FILE")
    s.add_argument("--product", help="device codename, to check without the phone (with --token)")
    s.add_argument("--token", help="device token from 'fastboot getvar token' / 'oem get_token'")
    s.add_argument("-y", "--yes", action="store_true", help="do not ask for confirmation")
    s.set_defaults(fn=cmd_unlock)

    a = p.parse_args(argv)
    VERBOSE = a.verbose
    try:
        return a.fn(a)
    except Fail as e:
        err(str(e))
        return 1
    except requests.RequestException as e:
        err(f"Network error: {e}")
        return 1
    except KeyboardInterrupt:
        print()
        warn("Interrupted")
        return 130


if __name__ == "__main__":
    sys.exit(main())
