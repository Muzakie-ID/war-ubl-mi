#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
xiaomi-ubl — Xiaomi bootloader unlock helper for Linux.

Combines two projects into one command-line tool:
  * war-ubl (HeroRBL)  -> timed "apply for unlock" at 00:00 Beijing time
  * MiUnlockApp        -> Xiaomi account login, session exchange, request signing,
                          data-center selection, fastboot token parsing and the
                          unlock flow: nonce -> device/clear -> ahaUnlock -> fastboot

Commands:
  login   --for apply|unlock   sign in to your Xiaomi account and save the session
  status                       Mi Community: can this account apply for unlock?
  apply                        send the unlock application (timed for 00:00 CST, or --now)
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
from datetime import datetime, timedelta, timezone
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


def check_state(cookie: str) -> bool:
    r = requests.get(f"https://{API_HOST}{STATE_PATH}", timeout=15,
                     headers={"Cookie": cookie, "User-Agent": BBS_UA, "Accept": "application/json"})
    try:
        j = r.json()
    except ValueError:
        raise Fail(f"State check: HTTP {r.status_code}, not JSON")
    debug(f"state: {j}")
    if j.get("code") == 100004:
        raise Fail("Session expired (100004 need login). Run: xiaomi-ubl login --for apply")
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


def _read_http(sock) -> dict:
    data = b""
    while True:
        try:
            chunk = sock.recv(65536)
        except (OSError, ssl.SSLError):
            break
        if not chunk:
            break
        data += chunk
    if b"\r\n\r\n" not in data:
        return {}
    head, body = data.split(b"\r\n\r\n", 1)
    hl = head.lower()
    if b"transfer-encoding: chunked" in hl:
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
    if b"content-encoding: gzip" in hl:
        try:
            body = gzip.decompress(body)
        except OSError:
            pass
    try:
        return json.loads(body.decode("utf-8", "ignore"))
    except ValueError:
        return {}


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


def _tls_connect(ip: str):
    raw = socket.create_connection((ip, 443), timeout=10)
    _tune_socket(raw)
    s = ssl.create_default_context().wrap_socket(raw, server_hostname=API_HOST)
    _tune_socket(s)  # QUICKACK is reset by the kernel, set it again after the handshake
    return s


def fast_cores() -> list[int]:
    """CPUs with the highest max frequency (big / performance cores), like war-ubl's Berserk."""
    allowed = sorted(os.sched_getaffinity(0))
    freq = {}
    for c in allowed:
        try:
            with open(f"/sys/devices/system/cpu/cpu{c}/cpufreq/cpuinfo_max_freq") as f:
                freq[c] = int(f.read())
        except (OSError, ValueError):
            pass
    if not freq:
        if len(allowed) > 1:
            allowed.remove(allowed[0]) if allowed[0] == 0 else None
        info(f"CPU frequency info unavailable, using {', '.join(f'CPU{c}' for c in allowed)}")
        return allowed
    top = max(freq.values())
    cores = [c for c, f in freq.items() if f >= top * 0.95]
    # Leave CPU0 to the system (interrupts) when there is a choice.
    if len(cores) > 1 and 0 in cores:
        cores.remove(0)
    info(f"Performance cores: {', '.join(f'CPU{c}' for c in cores)} ({top / 1e6:.2f} GHz)")
    return cores


def _shot_worker(clock, ip, when, cookie, idx, core, queue) -> None:
    """One shot in its own process: no shared GIL, pinned to a core, GC off while spinning."""
    import gc
    pinned = ""
    if core is not None:
        try:
            os.sched_setaffinity(0, {core})
            pinned = f", CPU{core}"
        except OSError:
            pass
    try:  # real-time priority works only as root; ignore otherwise
        os.sched_setscheduler(0, os.SCHED_FIFO, os.sched_param(10))
        pinned += ", RT"
    except (OSError, AttributeError):
        try:
            os.nice(-5)
        except OSError:
            pass
    try:
        req = _raw_request(cookie, retry=idx > 1)
        clock.sleep_until(when - 1500)  # pre-open the TLS connection
        with _tls_connect(ip) as s:
            gc.collect()
            gc.disable()
            clock.sleep_until(when)
            s.sendall(req)
            drift = clock.now() - when
            gc.enable()
            col, text = describe_apply(_read_http(s))
            queue.put((idx, col, f"Shot {idx}: {text} (drift {drift:+.2f} ms{pinned})"))
    except (OSError, ssl.SSLError) as e:
        queue.put((idx, "red", f"Shot {idx}: connection error {e}"))


def ntp_offset_ms() -> float:
    """Local clock error vs NTP, in ms (add to local time to get true time)."""
    for server in ("time.google.com", "pool.ntp.org", "time.cloudflare.com"):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.settimeout(3)
            t1 = time.time()
            s.sendto(b"\x1b" + 47 * b"\0", (server, 123))
            data, _ = s.recvfrom(1024)
            t4 = time.time()
            s.close()

            def ts(o):
                sec, frac = struct.unpack("!II", data[o:o + 8])
                return sec - 2208988800 + frac / 2 ** 32
            off = ((ts(32) - t1) + (ts(40) - t4)) / 2 * 1000
            ok(f"NTP {server}: local clock offset {off:+.1f} ms")
            return off
        except (OSError, struct.error):
            continue
    warn("NTP unreachable, using the local clock (make sure it is synced: timedatectl)")
    return 0.0


class Clock:
    def __init__(self, offset_ms: float):
        self.base = time.time() * 1000 + offset_ms
        self.perf = time.perf_counter_ns()

    def now(self) -> float:
        return self.base + (time.perf_counter_ns() - self.perf) / 1e6

    def sleep_until(self, target_ms: float) -> None:
        while True:
            left = target_ms - self.now()
            if left <= 0:
                return
            if left > 30:
                time.sleep((left - 25) / 1000)
            elif left > 2:
                time.sleep(0)
            # last ~2 ms: busy-wait for precision


def measure_rtt(ip: str, n: int = 5) -> float:
    """Request round trip on an already-open TLS connection (handshake excluded)."""
    samples = []
    req = (f"HEAD / HTTP/1.1\r\nHost: {API_HOST}\r\nUser-Agent: {BBS_UA}\r\n"
           f"Connection: close\r\n\r\n").encode()
    for _ in range(n):
        try:
            with _tls_connect(ip) as s:
                t0 = time.perf_counter()
                s.sendall(req)
                s.recv(1024)
                samples.append((time.perf_counter() - t0) * 1000)
        except (OSError, ssl.SSLError) as e:
            debug(f"rtt: {e}")
        time.sleep(0.3)
    if not samples:
        warn("Could not measure latency, assuming 200 ms")
        return 200.0
    rtt = statistics.median(samples)
    info(f"Latency to {API_HOST}: median {rtt:.0f} ms (samples {', '.join(f'{x:.0f}' for x in samples)})")
    return rtt


def _countdown(clock: Clock, until_ms: float, label: str) -> None:
    while True:
        left = until_ms - clock.now()
        if left <= 0:
            break
        s = int(left / 1000)
        if _TTY:
            print(f"\r{C['cyan']}{'[Wait]':<12}{C['reset']} {label} "
                  f"{s // 3600:02d}:{s % 3600 // 60:02d}:{s % 60:02d}   ", end="", flush=True)
        time.sleep(min(0.25, max(left / 1000, 0.01)))
    if _TTY:
        print()


def cmd_apply(a) -> int:
    sess = None if a.cookie else get_session("apply", refresh=False)
    cookies = [bbs_cookie(None, c) for c in a.cookie] if a.cookie else [bbs_cookie(sess, None)]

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
    clock = Clock(ntp_offset_ms())
    if a.test:
        target = clock.now() + 25_000
        warn("TEST mode: target is 25 s from now, not midnight")
    else:
        nxt = (datetime.now(CST) + timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0)
        target = nxt.timestamp() * 1000
    info(f"Target: {datetime.fromtimestamp(target / 1000, CST):%Y-%m-%d %H:%M:%S} CST (UTC+8) = "
         f"{datetime.fromtimestamp(target / 1000).astimezone():%H:%M:%S %Z} local")

    _countdown(clock, target - 20_000, "Measuring latency in")
    rtt = measure_rtt(ip)
    one_way = rtt / 2
    base = target - one_way + a.advance
    n = max(1, a.shots)
    w = a.window
    offsets = [0.0] if n == 1 else [-w + 2 * w * i / (n - 1) for i in range(n)]
    plan = [(base + off, ready[i % len(ready)], i + 1) for i, off in enumerate(offsets)]
    for when, _, idx in plan:
        info(f"Shot {idx}: send at {datetime.fromtimestamp(when / 1000, CST):%H:%M:%S}."
             f"{int(when % 1000):03d} CST ({when - target:+.0f} ms vs target)")

    cores = [] if a.no_pin else fast_cores()
    _countdown(clock, plan[0][0] - 3000, "Firing in")
    ctx = multiprocessing.get_context("fork")
    queue = ctx.Queue()
    workers = []
    for i, (when, cookie, idx) in enumerate(plan):
        core = cores[i % len(cores)] if cores else None
        p = ctx.Process(target=_shot_worker, args=(clock, ip, when, cookie, idx, core, queue), daemon=True)
        p.start()
        workers.append(p)
    results: dict[int, tuple] = {}
    deadline = time.time() + 40
    while len(results) < len(workers) and time.time() < deadline:
        try:
            idx, col, text = queue.get(timeout=1)
            results[idx] = (col, text)
        except Exception:
            pass
    for p in workers:
        p.join(1)
        if p.is_alive():
            p.terminate()
    print()
    for _, _, idx in plan:
        col, text = results.get(idx, ("red", f"Shot {idx}: no result (timeout)"))
        log("[Result]", text, col)
    if any("APPROVED" in r[1] for r in results.values()):
        ok("Done. Next: bind the account on the phone (Developer options -> Mi Unlock status), "
           "wait the required hours, then run: xiaomi-ubl unlock")
    return 0


def cmd_status(a) -> int:
    cookie = bbs_cookie(None, a.cookie) if a.cookie else bbs_cookie(get_session("apply", False), None)
    check_state(cookie)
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
        for _ in range(120):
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


def cmd_info(a) -> int:
    fb = Fastboot(a.serial)
    fb.wait_device()
    product = fb.getvar("product")
    token = fb.token()
    ok(f"product (codename): {product}")
    ok(f"token: {token}")
    for v in ("unlocked", "device-state"):
        val = fb.getvar(v)
        if val:
            info(f"{v}: {val}")
    return 0


def cmd_unlock(a) -> int:
    sess = get_session("unlock", refresh=True)
    api = UnlockApi(sess)
    fb = Fastboot(a.serial)
    fb.wait_device()
    product = fb.getvar("product")
    if not product:
        raise Fail("Could not read codename (getvar product)")
    token = fb.token()
    ok(f"Device {product}, token {len(token)} chars")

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
    for kind in ("apply", "unlock"):
        p = _session_path(kind)
        if os.path.exists(p):
            os.remove(p)
            ok(f"Removed {p}")
    return 0


# ───────────────────────────── main ───────────────────────────── #
def main() -> int:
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

    s = sub.add_parser("logout", help="delete saved sessions")
    s.set_defaults(fn=cmd_logout)

    s = sub.add_parser("status", help="check if the account can apply for unlock")
    s.add_argument("--cookie", help="raw Cookie header (new_bbs_serviceToken=...) instead of login")
    s.set_defaults(fn=cmd_status)

    s = sub.add_parser("apply", help="apply for bootloader unlock (timed at 00:00 CST)")
    s.add_argument("--cookie", action="append",
                   help="raw Cookie header instead of saved login; repeat for several accounts")
    s.add_argument("--now", action="store_true", help="send one request right now")
    s.add_argument("--test", action="store_true", help="dry rehearsal: fire 25 s from now")
    s.add_argument("--shots", type=int, default=3, help="number of timed requests (default 3)")
    s.add_argument("--window", type=float, default=120,
                   help="spread shots ±N ms around the computed send time (default 120)")
    s.add_argument("--advance", type=float, default=0,
                   help="shift all shots by N ms (negative = earlier)")
    s.add_argument("--force", action="store_true", help="send even if status says not ready")
    s.add_argument("--no-pin", action="store_true", help="do not pin workers to performance cores")
    s.set_defaults(fn=cmd_apply)

    s = sub.add_parser("info", help="read codename and token from fastboot")
    s.add_argument("--serial", help="fastboot serial if several devices")
    s.set_defaults(fn=cmd_info)

    s = sub.add_parser("unlock", help="unlock the bootloader of a phone in fastboot")
    s.add_argument("--serial", help="fastboot serial if several devices")
    s.add_argument("--zone", choices=list(DOMAINS), help="force data center")
    s.add_argument("--dry-run", action="store_true",
                   help="only ask Xiaomi (shows remaining wait hours), do not unlock")
    s.add_argument("--save-token", metavar="FILE", help="also save the signed blob to FILE")
    s.add_argument("-y", "--yes", action="store_true", help="do not ask for confirmation")
    s.set_defaults(fn=cmd_unlock)

    a = p.parse_args()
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
