#!/usr/bin/env python3
"""NEU 成绩监控器（单文件部署版）。

依赖：pip install requests pycryptodome "qrcode[pil]"
运行：python neu_grade_watcher.py

部署前只需修改用户配置区。程序支持网页二维码登录，或从环境变量
读取账密自动登录；统一认证密码不会写入本地数据文件。
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import html
import io
import json
import os
import re
import secrets
import smtplib
import threading
import time
import uuid
from dataclasses import dataclass, asdict
from datetime import datetime, timedelta, timezone
from email.header import Header
from email.mime.text import MIMEText
from html.parser import HTMLParser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import parse_qs, quote, urlencode, urljoin, urlparse, urlsplit, urlunsplit

import requests
import qrcode
from Crypto.Cipher import AES
from Crypto.Cipher import PKCS1_v1_5
from Crypto.PublicKey import RSA
from requests.cookies import create_cookie


# ============================== 用户配置 ==============================
PUBLIC_BASE_URL = "https://grades.example.com"
BIND_PORT = 5559
CHECK_INTERVAL_SECONDS = 15 * 60
USE_WEBVPN = True
USE_QR_LOGIN = True

SMTP_CONFIG = {
    "host": "smtp.example.com",
    "port": 465,
    "use_ssl": True,
    "username": "watcher@example.com",
    "password": None,
    "from": "watcher@example.com",
    "to": "recipient@example.com",
}

# ============================== 内部配置 ==============================
BIND_HOST = "127.0.0.1"
SMTP_PASSWORD_ENV = "NEU_WATCHER_SMTP_PASSWORD"
USERNAME_ENV = "NEU_WATCHER_USERNAME"
PASSWORD_ENV = "NEU_WATCHER_PASSWORD"
REQUEST_TIMEOUT_SECONDS = 15
DATA_DIR = Path(__file__).resolve().parent / "data"
QUERY_TIME_RANGE = (9, 21)
QUERY_TIME_ZONE = timezone(timedelta(hours=8))


# ============================== 真实 NEU 接口常量 ==============================
WEBVPN_ORIGIN = "https://webvpn.neu.edu.cn"
WEBVPN_ENTRY_URL = f"{WEBVPN_ORIGIN}/login?cas_login=true"
CAS_BASE_URL = "https://pass.neu.edu.cn/tpass"
CAS_LOGIN_URL = f"{CAS_BASE_URL}/login"
CAS_QR_STATUS_URL = f"{CAS_BASE_URL}/checkQRCodeScan"
CAS_LOGIN_JS_URL = f"{CAS_BASE_URL}/comm/neu/js/login_neu.js"
JWXT_CURRENT_USER_URL = "https://jwxt.neu.edu.cn/jwapp/sys/homeapp/api/home/currentUser.do"
JWXT_HOME_URL = "https://jwxt.neu.edu.cn/jwapp/sys/homeapp/index.do"
TERMS_URL = "https://jwxt.neu.edu.cn/jwapp/sys/cjzhcxapp/modules/wdcj/cxwdcjxnxq.do"
SCORES_URL = "https://jwxt.neu.edu.cn/jwapp/sys/cjzhcxapp/modules/wdcj/cxwdcj.do"
GPA_URL = "https://jwxt.neu.edu.cn/jwapp/sys/cjzhcxapp/api/wdcj/queryPjxfjd.do"
TRAINING_PLAN_URL = "https://jwxt.neu.edu.cn/jwapp/sys/byshapp/api/grbg/queryXyzhbx.do"

WEBVPN_PREFIX = "62304135386136393339346365373340"
WEBVPN_KEY = b"b0A58a69394ce73@"
RSA_PUBLIC_KEY_B64 = (
    "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAnjA28DLKXZzxbKmo9/1W"
    "kVLf1mr+wtLXLXt6sC4WiBCtsbzF5ewm7ARZeAdS3iZtqlYPn6IcUoOw42H8nAK/"
    "tfFcIb6dZ1K0atn0U39oWCGPzYuKtLJeMuNZiDXVuAXtojrckOjLW9B3gUnaNGLu"
    "Ix0fYe66l0o9WjU2cGLNZQfiIxs2h00z1EA9IdSnVxiVQWSD+lsP3JZXh2TT287l"
    "a4Y4603SQNKTK/QvXfcmccwTEd1IW6HwGxD6QrkInBiHisKWxmveN7UDSaQRZ/J9"
    "7G0YC32pD38WT53izXeK0p/kU/X37VP555um1wVWFvPIuc9I7gMP1+hq5a+X6c++"
    "tQIDAQAB"
)
DEFAULT_HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/122 Safari/537.36",
    "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
}
AJAX_HEADERS = {
    "Accept": "application/json, text/plain, */*",
    "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
    "X-Requested-With": "XMLHttpRequest",
}
SCORE_HEADERS = {
    **AJAX_HEADERS,
    "Referer": "https://jwxt.neu.edu.cn/jwapp/sys/cjzhcxapp/*default/index.do",
}
REPORT_HEADERS = {
    **AJAX_HEADERS,
    "Referer": "https://jwxt.neu.edu.cn/jwapp/sys/byshapp/*default/index.do",
}

DATA_DIR.mkdir(parents=True, exist_ok=True)
# 服务保持静默：不创建本地日志文件，也不向标准输出写入登录链接、Cookie、票据、成绩或 SMTP 数据。
logger = __import__("logging").getLogger("neu_grade_watcher")
logger.addHandler(__import__("logging").NullHandler())
logger.propagate = False


class WatcherError(RuntimeError):
    """可预期并可直接提示给用户的监控器错误。"""


class SessionExpiredError(WatcherError):
    """受保护的教务请求执行期间，WebVPN 或教务会话已经失效。"""


class SMSVerificationRequiredError(WatcherError):
    """WebVPN 账密认证触发了短信或设备二次验证。"""


class CASFormParser(HTMLParser):
    """提取统一认证表单中的隐藏字段和提交地址。"""

    def __init__(self) -> None:
        super().__init__()
        self.hidden: Dict[str, str] = {}
        self.form_action = ""

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        values = {key: value or "" for key, value in attrs}
        if tag == "form" and not self.form_action:
            if values.get("id") == "loginForm" or values.get("action"):
                self.form_action = values.get("action", "")
        if tag == "input" and values.get("type", "").lower() == "hidden" and values.get("name"):
            self.hidden[values["name"]] = values.get("value", "")


def iso_now() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def atomic_json_write(path: Path, value: Dict[str, Any]) -> None:
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(value, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(temporary, path)


def read_json(path: Path, fallback: Dict[str, Any]) -> Dict[str, Any]:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return fallback
    except (OSError, json.JSONDecodeError) as exc:
        return fallback


def get_smtp_password() -> str:
    """仅当配置中的密码为 None 时读取 SMTP 环境变量。"""
    configured_password = SMTP_CONFIG.get("password")
    if configured_password is None:
        password = os.environ.get(SMTP_PASSWORD_ENV, "")
        if not password:
            raise WatcherError(f"SMTP_CONFIG['password'] 为 None，请设置环境变量 {SMTP_PASSWORD_ENV}")
        return password

    password = str(configured_password)
    if not password:
        raise WatcherError("SMTP_CONFIG['password'] 不能是空字符串；请填写密码或改为 None")
    if not getattr(get_smtp_password, "warned", False):
        print("警告：正在使用代码内硬编码的 SMTP 密钥，请勿提交或分享此脚本。")
        get_smtp_password.warned = True
    return password


def get_academic_credentials() -> Tuple[str, str]:
    """账密模式只从环境变量读取统一认证凭据。"""
    username = os.environ.get(USERNAME_ENV, "").strip()
    password = os.environ.get(PASSWORD_ENV, "")
    if not username or not password:
        raise WatcherError(f"账密模式需要环境变量 {USERNAME_ENV} 和 {PASSWORD_ENV}")
    return username, password


def rsa_encrypt_credentials(username: str, password: str, key_b64: str) -> str:
    """按照学校统一认证页面的 PKCS#1 v1.5 规则加密账密。"""
    key = RSA.import_key(base64.b64decode(key_b64))
    cipher = PKCS1_v1_5.new(key)
    encrypted = cipher.encrypt((username + password).encode("utf-8"))
    return base64.b64encode(encrypted).decode("ascii")


def qr_code_data_uri(content: str) -> str:
    """在内存中生成二维码 PNG，避免创建可被误提交的静态文件。"""
    code = qrcode.QRCode(version=None, box_size=8, border=3, error_correction=qrcode.constants.ERROR_CORRECT_M)
    code.add_data(content)
    code.make(fit=True)
    image = code.make_image(fill_color="#102a43", back_color="white")
    buffer = io.BytesIO()
    image.save(buffer, format="PNG")
    return "data:image/png;base64," + base64.b64encode(buffer.getvalue()).decode("ascii")


def require_master_key() -> bytes:
    """从 SMTP 密钥派生 Cookie 加密密钥，避免额外配置环境变量。"""
    return hashlib.sha256(b"NEU-Grade-Watcher-Cookie-Key\x00" + get_smtp_password().encode("utf-8")).digest()


def encrypt_bytes(plaintext: bytes) -> str:
    cipher = AES.new(require_master_key(), AES.MODE_GCM)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    return base64.urlsafe_b64encode(cipher.nonce + tag + ciphertext).decode("ascii")


def decrypt_bytes(token: str) -> bytes:
    payload = base64.urlsafe_b64decode(token.encode("ascii"))
    if len(payload) < 32:
        raise WatcherError("Encrypted session file is malformed")
    nonce, tag, ciphertext = payload[:16], payload[16:32], payload[32:]
    cipher = AES.new(require_master_key(), AES.MODE_GCM, nonce=nonce)
    return cipher.decrypt_and_verify(ciphertext, tag)


def convert_to_webvpn(url: str) -> str:
    """按 NEU 网关的 AES-CFB 主机名规则转换为 WebVPN 地址。"""
    parsed = urlsplit(url)
    if parsed.hostname == "webvpn.neu.edu.cn":
        return url
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("Only absolute HTTP(S) URLs can be sent through WebVPN")
    cipher = AES.new(WEBVPN_KEY, AES.MODE_CFB, iv=WEBVPN_KEY, segment_size=128)
    encrypted_host = cipher.encrypt(parsed.hostname.encode("utf-8")).hex()
    protocol = parsed.scheme
    if parsed.port:
        protocol = f"{protocol}-{parsed.port}"
    path = f"/{protocol}/{WEBVPN_PREFIX}{encrypted_host}{parsed.path or ''}"
    return urlunsplit(("https", "webvpn.neu.edu.cn", path, parsed.query, parsed.fragment))


def is_login_url(url: str) -> bool:
    parsed = urlparse(url)
    if parsed.hostname == "pass.neu.edu.cn":
        return "/tpass/login" in parsed.path
    if parsed.hostname == "webvpn.neu.edu.cn":
        return "/tpass/login" in parsed.path or parsed.path.rstrip("/") == "/login"
    return False


def safe_url_metadata(url: str) -> Dict[str, Any]:
    """只保留诊断所需的地址结构，不保存票据或查询值。"""
    parsed = urlparse(url)
    return {
        "host": parsed.hostname or "",
        "path": parsed.path or "/",
        "query_keys": sorted(parse_qs(parsed.query, keep_blank_values=True).keys()),
    }


@dataclass(frozen=True)
class Course:
    course_id: str
    name: str
    score: str
    grade_point: float
    credit: float
    term: str
    term_display: str
    course_type: str
    exam_status: str

    @property
    def key(self) -> str:
        return "|".join((self.term, self.course_id, self.exam_status or "初修"))


class GradeWatcher:
    """维护服务器端教务会话，以及成绩快照的完整生命周期。"""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.session = requests.Session()
        self.session.headers.update(DEFAULT_HEADERS)
        self._qr_flow: Optional[Dict[str, Any]] = None
        self._link_login_thread: Optional[threading.Thread] = None
        self.state_path = DATA_DIR / "state.json"
        self.session_path = DATA_DIR / "auth_session.enc"
        self.scores_path = DATA_DIR / "scores.json"
        self.state = read_json(self.state_path, {"login_link": None, "awaiting_login": False})
        self._restore_session()

    # ---------------------------- 加密的服务器端会话 ----------------------------
    def _save_state(self) -> None:
        atomic_json_write(self.state_path, self.state)

    def _set_runtime_status(
        self,
        stage: str,
        message: str,
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        with self._lock:
            self.state["runtime"] = {
                "stage": stage,
                "message": message,
                "updated_at": iso_now(),
                "details": details or {},
            }
            self._save_state()

    def _serialize_cookies(self) -> List[Dict[str, Any]]:
        return [
            {
                "name": cookie.name, "value": cookie.value, "domain": cookie.domain,
                "path": cookie.path, "secure": cookie.secure, "expires": cookie.expires,
            }
            for cookie in self.session.cookies
        ]

    def _save_session(self) -> None:
        document = {"saved_at": iso_now(), "access_mode": "webvpn" if USE_WEBVPN else "direct", "cookies": self._serialize_cookies()}
        temporary = self.session_path.with_suffix(self.session_path.suffix + ".tmp")
        temporary.write_text(encrypt_bytes(json.dumps(document).encode("utf-8")), encoding="ascii")
        os.replace(temporary, self.session_path)

    def _restore_session(self) -> None:
        if not self.session_path.exists():
            return
        try:
            document = json.loads(decrypt_bytes(self.session_path.read_text(encoding="ascii")))
            if document.get("access_mode") != ("webvpn" if USE_WEBVPN else "direct"):
                return
            for item in document.get("cookies", []):
                self.session.cookies.set_cookie(create_cookie(**item))
        except Exception as exc:
            self.session.cookies.clear()

    def _clear_session(self) -> None:
        self.session.cookies.clear()
        self._qr_flow = None
        self.session_path.unlink(missing_ok=True)

    # ------------------------------ 登录恢复链接 ------------------------------
    def _valid_login_link(self) -> bool:
        link = self.state.get("login_link") or {}
        return bool(link.get("token_hash"))

    def _stored_login_token(self) -> Optional[str]:
        link = self.state.get("login_link") or {}
        encrypted_token = link.get("token_enc")
        if not encrypted_token:
            return None
        try:
            token = decrypt_bytes(str(encrypted_token)).decode("utf-8")
        except (OSError, ValueError, UnicodeDecodeError, WatcherError):
            return None
        expected = str(link.get("token_hash", ""))
        actual = hashlib.sha256(token.encode("utf-8")).hexdigest()
        return token if expected and secrets.compare_digest(actual, expected) else None

    def _send_login_link_email(self, token: str) -> None:
        login_url = f"{PUBLIC_BASE_URL.rstrip('/')}/login/{token}"
        send_email(
            "[NEU 成绩监控] 请打开链接扫码恢复教务登录",
            "检测到教务会话未登录或已失效。\n\n"
            "请在浏览器中打开下面的登录页面，再使用微信扫描页面中的二维码：\n"
            f"{login_url}\n\n"
            "链接没有时间限制，只会在认证成功后失效。请不要转发此链接。",
        )

    def _issue_login_link(self, reason: str, resend: bool = False) -> None:
        if self._valid_login_link():
            token = self._stored_login_token()
            if token is not None:
                if not self.state.get("awaiting_login"):
                    self.state["awaiting_login"] = True
                    self._save_state()
                if resend:
                    self._send_login_link_email(token)
                return

            # 旧版本只保存了哈希，无法恢复原始链接；迁移时生成一个可重发的新链接。
            self.state["login_link"] = None

        token = secrets.token_urlsafe(32)
        self.state["login_link"] = {
            "token_hash": hashlib.sha256(token.encode("utf-8")).hexdigest(),
            "token_enc": encrypt_bytes(token.encode("utf-8")),
            "reason": reason,
            "issued_at": iso_now(),
        }
        self.state["awaiting_login"] = True
        self._save_state()
        self._send_login_link_email(token)

    def _token_is_valid(self, token: str) -> bool:
        if not self._valid_login_link():
            return False
        expected = str(self.state["login_link"]["token_hash"])
        actual = hashlib.sha256(token.encode("utf-8")).hexdigest()
        return secrets.compare_digest(actual, expected)

    def _invalidate_login_link(self) -> None:
        self.state["login_link"] = None
        self.state["awaiting_login"] = False
        self._save_state()

    # -------------------------- CAS 账密认证与自动续登 --------------------------
    @staticmethod
    def _parse_login_form(page_html: str, page_url: str) -> Tuple[Dict[str, str], str]:
        parser = CASFormParser()
        parser.feed(page_html)
        return parser.hidden, urljoin(page_url, parser.form_action or page_url)

    @staticmethod
    def _extract_rsa_key(page_html: str) -> Optional[str]:
        patterns = (
            r'(?:var|const|let)\s+publicKeyStr\s*=\s*["\']([A-Za-z0-9+/=]+)["\']',
            r'(?:var|const|let)\s+publicKey\s*=\s*["\']([A-Za-z0-9+/=]+)["\']',
            r'<input[^>]*id=["\']publicKey["\'][^>]*value=["\']([A-Za-z0-9+/=]+)["\']',
            r'<input[^>]*value=["\']([A-Za-z0-9+/=]+)["\'][^>]*id=["\']publicKey["\']',
        )
        for pattern in patterns:
            match = re.search(pattern, page_html)
            if match and len(match.group(1)) > 100:
                return match.group(1)
        return None

    def _current_rsa_key(self, page_html: str) -> str:
        page_key = self._extract_rsa_key(page_html)
        if page_key:
            return page_key
        try:
            response = self.session.get(
                CAS_LOGIN_JS_URL,
                params={"ts": str(int(time.time()))},
                headers={"Cache-Control": "no-cache"},
                timeout=min(REQUEST_TIMEOUT_SECONDS, 10),
            )
            response.raise_for_status()
            script_key = self._extract_rsa_key(response.text)
            if script_key:
                return script_key
        except requests.RequestException:
            pass
        return RSA_PUBLIC_KEY_B64

    @staticmethod
    def _extract_login_error(page_html: str) -> str:
        for marker in ("errormsg", "errormsghide"):
            match = re.search(
                rf'<[^>]+id=["\']{marker}["\'][^>]*>(.*?)</[^>]+>',
                page_html,
                re.IGNORECASE | re.DOTALL,
            )
            if match:
                message = html.unescape(re.sub(r"<[^>]+>", "", match.group(1))).strip()
                if message:
                    return message
        return "统一认证未返回明确错误信息"

    @staticmethod
    def _phone_challenge_present(page_html: str) -> bool:
        return re.search(r"phone\(\s*['\"][^'\"]+['\"]\s*,\s*['\"][^'\"]+['\"]\s*\)", page_html) is not None

    @staticmethod
    def _build_password_form(
        username: str,
        password: str,
        hidden: Dict[str, str],
        key_b64: str,
    ) -> Dict[str, str]:
        return {
            "un": username,
            "pd": password,
            "rsa": rsa_encrypt_credentials(username, password, key_b64),
            "ul": str(len(username)),
            "pl": str(len(password)),
            "lt": hidden.get("lt", ""),
            "execution": hidden.get("execution", "e1s1"),
            "_eventId": "submit",
        }

    def _submit_password_form(self, page_url: str, page_html: str) -> requests.Response:
        username, password = get_academic_credentials()
        hidden, post_url = self._parse_login_form(page_html, page_url)
        form = self._build_password_form(username, password, hidden, self._current_rsa_key(page_html))
        response = self.session.post(
            post_url,
            data=form,
            timeout=REQUEST_TIMEOUT_SECONDS,
            allow_redirects=True,
        )
        response.raise_for_status()
        if self._phone_challenge_present(response.text):
            raise SMSVerificationRequiredError(
                "WebVPN 要求短信或设备二次验证，请改用 WebVPN + 二维码模式"
            )
        return response

    def _password_login(self) -> Dict[str, str]:
        if USE_WEBVPN:
            page = self.session.get(WEBVPN_ENTRY_URL, timeout=REQUEST_TIMEOUT_SECONDS, allow_redirects=True)
            page.raise_for_status()
            if not (urlparse(page.url).hostname == "webvpn.neu.edu.cn" and "/tpass/login" in urlparse(page.url).path):
                user = self._current_user()
                if user:
                    return user
                raise WatcherError("未能打开 WebVPN 统一认证账密页面")
            response = self._submit_password_form(page.url, page.text)
            if urlparse(response.url).hostname == "webvpn.neu.edu.cn" and "/tpass/login" in urlparse(response.url).path:
                raise WatcherError(f"统一认证账密登录失败：{self._extract_login_error(response.text)}")
            self._sync_castgc_to_webvpn()
        else:
            login_url = f"{CAS_LOGIN_URL}?service={quote(JWXT_HOME_URL, safe='')}"
            page = self.session.get(login_url, timeout=REQUEST_TIMEOUT_SECONDS, allow_redirects=True)
            page.raise_for_status()
            if not (urlparse(page.url).hostname == "pass.neu.edu.cn" and "/tpass/login" in urlparse(page.url).path):
                user = self._current_user()
                if user:
                    return user
                raise WatcherError("直连统一认证未能建立教务会话")
            response = self._submit_password_form(page.url, page.text)
            if urlparse(response.url).hostname == "pass.neu.edu.cn" and "/tpass/login" in urlparse(response.url).path:
                raise WatcherError(f"统一认证账密登录失败：{self._extract_login_error(response.text)}")

        diagnostics: Dict[str, Any] = {}
        user = self._current_user(diagnostics)
        if not user:
            raise WatcherError("账密认证完成，但未能建立教务系统会话")
        return user

    def _notify_password_login_failure(self, error: WatcherError) -> None:
        message = str(error)
        self._set_runtime_status(
            "password_login_failed",
            message,
            {"error_type": type(error).__name__, "access_mode": "webvpn" if USE_WEBVPN else "direct"},
        )
        if self.state.get("password_failure_notified"):
            return
        send_email(
            "[NEU 成绩监控] 自动账密登录失败",
            f"成绩监控服务自动登录失败：{message}\n\n"
            "若服务器位于校外，WebVPN 可能要求短信二次验证，建议改用 WebVPN + 二维码模式。",
        )
        self.state["password_failure_notified"] = True
        self._save_state()

    # -------------------------- CAS 微信认证与会话建立 --------------------------
    @staticmethod
    def _service_url() -> str:
        return WEBVPN_ENTRY_URL if USE_WEBVPN else JWXT_HOME_URL

    def start_qr(self, token: str) -> Dict[str, Any]:
        with self._lock:
            if not self._token_is_valid(token):
                raise WatcherError("登录链接已失效，请等待新的邮件")

            service_url = self._service_url()
            login_url = f"{CAS_LOGIN_URL}?service={quote(service_url, safe='')}"
            response = self.session.get(login_url, timeout=REQUEST_TIMEOUT_SECONDS, allow_redirects=True)
            response.raise_for_status()
            if urlparse(response.url).hostname != "pass.neu.edu.cn" or "/tpass/login" not in urlparse(response.url).path:
                raise WatcherError("无法打开学校统一认证页面")

            qr_uuid = str(uuid.uuid4())
            self._qr_flow = {
                "uuid": qr_uuid,
                "login_page_url": response.url,
            }
            self._set_runtime_status(
                "qr_started",
                "已生成学校统一认证流程，等待微信确认",
                {"login_page": safe_url_metadata(response.url)},
            )
            return self._public_qr_flow()

    def _public_qr_flow(self) -> Dict[str, Any]:
        assert self._qr_flow is not None
        content = f"{CAS_BASE_URL}/qyQrLogin?uuid={self._qr_flow['uuid']}&service={self._service_url()}"
        return {"qr_content": content}

    def begin_link_login(self, token: str) -> None:
        """微信打开跳转链接期间，在服务器会话中轮询 CAS 认证结果。"""
        if self._link_login_thread and self._link_login_thread.is_alive():
            return

        def wait_for_completion() -> None:
            while self._token_is_valid(token):
                try:
                    status = self.qr_status(token).get("status")
                except WatcherError as exc:
                    self._set_runtime_status("qr_failed", str(exc))
                    return
                except requests.RequestException as exc:
                    self._set_runtime_status(
                        "qr_poll_retry",
                        "统一认证状态查询暂时失败，程序将在三秒后重试",
                        {"error_type": type(exc).__name__},
                    )
                    time.sleep(3)
                    continue
                except Exception as exc:
                    self._set_runtime_status(
                        "qr_internal_error",
                        "统一认证处理发生程序异常",
                        {"error_type": type(exc).__name__},
                    )
                    return
                if status in {"authenticated", "error"}:
                    return
                time.sleep(3)

        self._link_login_thread = threading.Thread(target=wait_for_completion, name="webvpn-link-login", daemon=True)
        self._link_login_thread.start()

    def qr_status(self, token: str) -> Dict[str, Any]:
        with self._lock:
            if not self._token_is_valid(token):
                return {"status": "expired", "message": "登录链接已失效"}
            flow = self._qr_flow
            if not flow:
                return {"status": "not_started"}

            status_url = f"{CAS_QR_STATUS_URL}?{urlencode({'random': time.time(), 'uuid': flow['uuid']})}"
            response = self.session.get(
                status_url,
                timeout=REQUEST_TIMEOUT_SECONDS,
                headers={"Accept": "application/json, text/javascript, */*; q=0.01", "X-Requested-With": "XMLHttpRequest", "Referer": flow["login_page_url"]},
            )
            response.raise_for_status()
            if not response.text.strip():
                return {"status": "pending"}
            try:
                result = response.json()
            except ValueError as exc:
                raise WatcherError("二维码状态接口返回了非 JSON 数据") from exc
            redirect_url = result.get("redirect_url")
            if not redirect_url:
                return {"status": "pending"}

            callback_url = urljoin(flow["login_page_url"], redirect_url)
            if urlparse(callback_url).hostname not in {"pass.neu.edu.cn", "webvpn.neu.edu.cn"}:
                raise WatcherError("统一认证返回了不受信任的跳转地址")
            self._set_runtime_status(
                "cas_confirmed",
                "微信确认完成，正在换取 WebVPN 和教务系统会话",
                {"callback": safe_url_metadata(callback_url)},
            )
            completion = self.session.get(callback_url, timeout=REQUEST_TIMEOUT_SECONDS, allow_redirects=True)
            completion.raise_for_status()
            diagnostics: Dict[str, Any] = {
                "completion": {
                    "status_code": completion.status_code,
                    "final": safe_url_metadata(completion.url),
                    "history": [
                        {
                            "status_code": item.status_code,
                            "location": safe_url_metadata(item.headers.get("Location", "")),
                        }
                        for item in completion.history
                    ],
                    "cookie_names": sorted({cookie.name for cookie in self.session.cookies}),
                }
            }
            if USE_WEBVPN:
                diagnostics["cookie_bridge"] = self._sync_castgc_to_webvpn()
            user = self._current_user(diagnostics)
            if not user:
                self._set_runtime_status(
                    "jwxt_session_failed",
                    "统一认证已确认，但未能建立教务系统会话",
                    diagnostics,
                )
                self._clear_session()
                self._qr_flow = None
                return {"status": "error", "message": "扫码完成，但未能建立教务系统会话"}

            self._save_session()
            self._qr_flow = None
            self._invalidate_login_link()
            self._set_runtime_status(
                "authenticated",
                "教务系统会话已建立并保存，正在执行首次成绩同步",
                {
                    "user_id": user.get("user_id", ""),
                    "session_file": self.session_path.name,
                    **diagnostics,
                },
            )
            threading.Thread(
                target=self.check_grades,
                name="initial-grade-sync",
                daemon=True,
            ).start()
            return {"status": "authenticated", "user_name": user.get("user_name", ""), "user_id": user.get("user_id", "")}

    def _sync_castgc_to_webvpn(self) -> Dict[str, Any]:
        cas_cookie = next((item for item in self.session.cookies if item.name == "CASTGC" and item.domain.lstrip(".") == "pass.neu.edu.cn"), None)
        if cas_cookie is None:
            return {"attempted": False, "reason": "CASTGC missing"}
        response = self.session.post(
            f"{WEBVPN_ORIGIN}/wengine-vpn/cookie",
            params={"method": "set", "host": "pass.neu.edu.cn", "scheme": "https", "path": "/tpass/login", "ck_data": f"CASTGC={cas_cookie.value}"},
            timeout=REQUEST_TIMEOUT_SECONDS,
            headers={"X-Requested-With": "XMLHttpRequest"},
        )
        response.raise_for_status()
        return {
            "attempted": True,
            "status_code": response.status_code,
            "content_type": response.headers.get("Content-Type", "").split(";", 1)[0],
            "cookie_names": sorted({cookie.name for cookie in self.session.cookies}),
        }

    # ------------------------------ 教务系统数据查询 ------------------------------
    def _request_jwxt(
        self,
        method: str,
        url: str,
        handle_session_expiry: bool = True,
        use_ajax_headers: bool = True,
        **kwargs: Any,
    ) -> requests.Response:
        headers = dict(AJAX_HEADERS) if use_ajax_headers else {}
        headers.update(kwargs.pop("headers", {}))
        timeout = kwargs.pop("timeout", REQUEST_TIMEOUT_SECONDS)
        target_url = convert_to_webvpn(url) if USE_WEBVPN else url
        response = self.session.request(method, target_url, headers=headers, timeout=timeout, allow_redirects=True, **kwargs)
        response.raise_for_status()
        if is_login_url(response.url):
            if handle_session_expiry:
                self._clear_session()
                if USE_QR_LOGIN:
                    self._issue_login_link("查询期间登录失效")
                else:
                    self._set_runtime_status("session_expired", "教务会话已失效，准备自动使用账密重新登录")
            raise SessionExpiredError("JWXT session expired")
        return response

    def _current_user(self, diagnostics: Optional[Dict[str, Any]] = None) -> Optional[Dict[str, str]]:
        try:
            response = self._request_jwxt(
                "POST",
                JWXT_CURRENT_USER_URL,
                handle_session_expiry=False,
                use_ajax_headers=False,
                data={},
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                timeout=min(REQUEST_TIMEOUT_SECONDS, 10),
            )
            health: Dict[str, Any] = {
                "method": "POST",
                "status_code": response.status_code,
                "final": safe_url_metadata(response.url),
                "history": [
                    {
                        "status_code": item.status_code,
                        "location": safe_url_metadata(item.headers.get("Location", "")),
                    }
                    for item in response.history
                ],
                "content_type": response.headers.get("Content-Type", "").split(";", 1)[0],
                "cookie_names": sorted({cookie.name for cookie in self.session.cookies}),
            }
            if diagnostics is not None:
                diagnostics["health"] = health
            payload = response.json()
            if isinstance(payload, dict):
                health["response_code"] = payload.get("code")
                health["top_level_keys"] = sorted(str(key) for key in payload.keys())
                datas = payload.get("datas")
                if isinstance(datas, dict):
                    health["datas_keys"] = sorted(str(key) for key in datas.keys())
            if not isinstance(payload, dict) or payload.get("code") != "0":
                return None
            user = payload.get("datas", {})
            return {"user_id": str(user.get("userId", "")), "user_name": str(user.get("userName", ""))}
        except SessionExpiredError:
            if diagnostics is not None:
                diagnostics["health"] = {"method": "POST", "result": "login_redirect"}
            return None
        except (requests.RequestException, ValueError) as exc:
            if diagnostics is not None:
                diagnostics["health"] = {
                    "method": "POST",
                    "result": "request_or_json_error",
                    "error_type": type(exc).__name__,
                }
            return None

    def ensure_logged_in(self, force_check: bool = False, resend_link: bool = False) -> bool:
        with self._lock:
            if USE_QR_LOGIN and not force_check and self.state.get("awaiting_login") and self._valid_login_link():
                return False
            user = self._current_user()
            if user:
                self._save_session()
                if not USE_QR_LOGIN and self._valid_login_link():
                    self._invalidate_login_link()
                elif self.state.get("awaiting_login"):
                    self.state["awaiting_login"] = False
                    self._save_state()
                if self.state.get("password_failure_notified"):
                    self.state["password_failure_notified"] = False
                    self._save_state()
                self._set_runtime_status(
                    "session_valid",
                    "已保存的教务系统会话有效",
                    {"user_id": user.get("user_id", "")},
                )
                return True
            self._clear_session()
            if USE_QR_LOGIN:
                self._issue_login_link("会话失效", resend=resend_link)
                self._set_runtime_status("awaiting_login", "教务会话无效，等待用户打开邮件中的登录恢复链接")
                return False

            try:
                user = self._password_login()
                self._save_session()
                if self._valid_login_link():
                    self._invalidate_login_link()
                self.state["awaiting_login"] = False
                self.state["password_failure_notified"] = False
                self._save_state()
                self._set_runtime_status(
                    "authenticated",
                    "账密自动登录成功，教务系统会话已保存",
                    {"user_id": user.get("user_id", ""), "access_mode": "webvpn" if USE_WEBVPN else "direct"},
                )
                return True
            except (WatcherError, requests.RequestException) as exc:
                error = exc if isinstance(exc, WatcherError) else WatcherError(f"自动登录网络请求失败：{type(exc).__name__}")
                self._notify_password_login_failure(error)
                return False

    def _fetch_scores(self) -> Tuple[List[Course], Optional[float]]:
        terms_response = self._request_jwxt("GET", TERMS_URL, headers=SCORE_HEADERS)
        terms_json = terms_response.json()
        if terms_json.get("code") != "0":
            raise WatcherError(f"学期列表接口返回失败代码：{terms_json.get('code', '未知')}")
        terms = terms_json.get("datas", {}).get("cxwdcjxnxq", {}).get("rows", [])
        courses: List[Course] = []
        for term in terms:
            code = str(term.get("XNXQDM", ""))
            if not code:
                continue
            response = self._request_jwxt(
                "POST",
                SCORES_URL,
                headers=SCORE_HEADERS,
                data={"XNXQDM": code, "pageSize": "500", "pageNumber": "1"},
            )
            data = response.json()
            if data.get("code") != "0":
                raise WatcherError(f"成绩接口返回失败代码：{data.get('code', '未知')}（学期 {code}）")
            rows = data.get("datas", {}).get("cxwdcj", {}).get("rows", [])
            for row in rows:
                try:
                    grade_point = float(row.get("JD") or 0)
                except (TypeError, ValueError):
                    grade_point = 0.0
                try:
                    credit = float(row.get("XF") or 0)
                except (TypeError, ValueError):
                    credit = 0.0
                courses.append(Course(
                    course_id=str(row.get("KCH", "")), name=str(row.get("KCM", "")), score=str(row.get("XSZCJ", "")).strip(),
                    grade_point=grade_point, credit=credit, term=str(row.get("XNXQDM", code)),
                    term_display=str(row.get("XNXQDM_DISPLAY", term.get("XNXQMC", code))),
                    course_type=str(row.get("KCXZDM_DISPLAY", "")), exam_status=str(row.get("CXCKDM_DISPLAY", "")),
                ))
        try:
            gpa_response = self._request_jwxt("GET", GPA_URL, headers=SCORE_HEADERS)
            gpa_data = gpa_response.json()
            overall_gpa = (
                float(gpa_data["datas"]["queryPjxfjd"]["ZPJXFJD"])
                if gpa_data.get("code") == "0"
                else None
            )
        except SessionExpiredError:
            raise
        except (requests.RequestException, KeyError, TypeError, ValueError):
            overall_gpa = None
        return courses, overall_gpa

    def _fetch_pending_courses(self) -> List[Dict[str, str]]:
        response = self._request_jwxt("POST", TRAINING_PLAN_URL, headers=REPORT_HEADERS, data={})
        data = response.json()
        if data.get("code") != "0":
            raise WatcherError(f"培养计划接口返回失败代码：{data.get('code', '未知')}")
        root = data.get("datas", {}).get("queryXyzhbx", {}).get("fanbx", {})
        pending: Dict[Tuple[str, str], Dict[str, str]] = {}

        def visit(node: Dict[str, Any]) -> None:
            for course in node.get("checkCourseVOS") or []:
                score = str(course.get("scoreView") or course.get("point") or "").strip()
                status = str(course.get("status") or "")
                if status == "03" and not score:
                    course_id = str(course.get("courseId") or "")
                    name = str(course.get("courseName") or "")
                    pending[(course_id, name)] = {
                        "course_id": course_id, "name": name,
                        "credit": str(course.get("credit") or ""),
                        "term": str(course.get("courseSelectionSchoolYearTermCode") or course.get("schoolYearTerms") or ""),
                    }
            for child in node.get("children") or []:
                visit(child)

        visit(root)
        return sorted(pending.values(), key=lambda item: (item["term"], item["course_id"]))

    def check_grades(self) -> None:
        with self._lock:
            if not self.ensure_logged_in():
                return
            try:
                courses, new_gpa = self._fetch_scores()
            except SessionExpiredError:
                if not USE_QR_LOGIN:
                    self.ensure_logged_in(force_check=True)
                return
            except (requests.RequestException, ValueError, KeyError) as exc:
                self._set_runtime_status(
                    "grade_sync_failed",
                    "主成绩同步失败，程序将在下一个检查周期重试",
                    {"error_type": type(exc).__name__},
                )
                return
            except WatcherError as exc:
                self._set_runtime_status("grade_sync_failed", str(exc))
                return

            previous = read_json(self.scores_path, {})
            pending_warning: Optional[str] = None
            try:
                pending = self._fetch_pending_courses()
            except SessionExpiredError:
                if USE_QR_LOGIN:
                    self._set_runtime_status("grade_sync_failed", "查询培养计划时登录失效，等待重新登录")
                else:
                    self.ensure_logged_in(force_check=True)
                return
            except (WatcherError, requests.RequestException, ValueError, KeyError) as exc:
                pending = list(previous.get("pending_courses", []))
                pending_warning = type(exc).__name__

            old_courses = {item["key"]: item for item in previous.get("courses", [])}
            new_courses = {course.key: {"key": course.key, **asdict(course)} for course in courses}
            additions = [new_courses[key] for key in new_courses.keys() - old_courses.keys()]
            changes = [new_courses[key] for key in new_courses.keys() & old_courses.keys() if self._course_changed(old_courses[key], new_courses[key])]
            snapshot = {"updated_at": iso_now(), "overall_gpa": new_gpa, "courses": list(new_courses.values()), "pending_courses": pending}
            atomic_json_write(self.scores_path, snapshot)
            self._set_runtime_status(
                "monitoring",
                "成绩同步完成，监控正在运行",
                {
                    "course_count": len(courses),
                    "pending_course_count": len(pending),
                    "overall_gpa": new_gpa,
                    "scores_file": self.scores_path.name,
                    "pending_query_warning": pending_warning,
                },
            )

            if "initial_snapshot_notified" not in self.state:
                self.state["initial_snapshot_notified"] = bool(previous)
                self._save_state()
            if not self.state.get("initial_snapshot_notified"):
                send_email(
                    "[NEU 成绩监控] 首次成绩同步完成",
                    self._initial_snapshot_email(new_gpa, list(new_courses.values()), pending),
                )
                self.state["initial_snapshot_notified"] = True
                self._save_state()
            if not previous:
                return
            if additions or changes:
                send_email("[NEU 成绩监控] 检测到成绩更新", self._grade_email(previous.get("overall_gpa"), new_gpa, additions, changes, pending))

    @staticmethod
    def _course_changed(old: Dict[str, Any], new: Dict[str, Any]) -> bool:
        return any(str(old.get(field, "")) != str(new.get(field, "")) for field in ("score", "grade_point", "credit", "name"))

    @staticmethod
    def _format_courses(courses: Iterable[Dict[str, Any]]) -> str:
        rows = list(courses)
        if not rows:
            return "无"
        return "\n".join(
            f"- {item.get('name', '')}（{item.get('course_id', '')}，{item.get('credit', '')} 学分，成绩：{item.get('score', '') or '未出分'}，绩点：{item.get('grade_point', '')}，{item.get('term_display', item.get('term', ''))}）"
            for item in rows
        )

    def _grade_email(self, old_gpa: Any, new_gpa: Any, additions: List[Dict[str, Any]], changes: List[Dict[str, Any]], pending: List[Dict[str, str]]) -> str:
        old_text = "未知" if old_gpa is None else f"{float(old_gpa):.4f}"
        new_text = "未知" if new_gpa is None else f"{float(new_gpa):.4f}"
        difference = "未知" if old_gpa is None or new_gpa is None else f"{float(new_gpa) - float(old_gpa):+.4f}"
        pending_text = "\n".join(f"- {item['name']}（{item['course_id']}，{item['credit']} 学分，选课/计划学期：{item['term'] or '未知'}）" for item in pending) or "无"
        return (
            "教务系统检测到成绩变化。\n\n"
            f"原始总 GPA：{old_text}\n新的总 GPA：{new_text}\nGPA 变化：{difference}\n\n"
            f"新增课程：\n{self._format_courses(additions)}\n\n"
            f"已有课程的成绩修正：\n{self._format_courses(changes)}\n\n"
            f"培养计划中已选但尚未出分的课程：\n{pending_text}\n\n"
            f"查询时间：{iso_now()}\n"
        )

    def _initial_snapshot_email(self, gpa: Any, courses: List[Dict[str, Any]], pending: List[Dict[str, str]]) -> str:
        gpa_text = "暂未取得" if gpa is None else f"{float(gpa):.4f}"
        pending_text = "\n".join(
            f"- {item['name']}（{item['course_id']}，{item['credit']} 学分，选课/计划学期：{item['term'] or '未知'}）"
            for item in pending
        ) or "无"
        return (
            "成绩监控已完成首次数据同步。\n\n"
            f"已取得课程数：{len(courses)}\n"
            f"当前总 GPA：{gpa_text}\n\n"
            f"当前成绩：\n{self._format_courses(courses)}\n\n"
            f"已选但尚未出分的课程：\n{pending_text}\n\n"
            f"查询时间：{iso_now()}\n"
        )


def send_email(subject: str, body: str) -> None:
    password = get_smtp_password()
    message = MIMEText(body, "plain", "utf-8")
    message["Subject"] = Header(subject, "utf-8")
    message["From"] = SMTP_CONFIG["from"]
    message["To"] = SMTP_CONFIG["to"]
    if SMTP_CONFIG["use_ssl"]:
        with smtplib.SMTP_SSL(SMTP_CONFIG["host"], SMTP_CONFIG["port"], timeout=20) as client:
            client.login(SMTP_CONFIG["username"], password)
            client.sendmail(SMTP_CONFIG["from"], [SMTP_CONFIG["to"]], message.as_string())
    else:
        with smtplib.SMTP(SMTP_CONFIG["host"], SMTP_CONFIG["port"], timeout=20) as client:
            client.starttls()
            client.login(SMTP_CONFIG["username"], password)
            client.sendmail(SMTP_CONFIG["from"], [SMTP_CONFIG["to"]], message.as_string())


def render_qr_login_page(token: str, qr_content: str) -> bytes:
    """生成只驻留在内存中的二维码登录页面。"""
    status_url = f"/login/{quote(token, safe='')}/status"
    image_uri = qr_code_data_uri(qr_content)
    page = f"""<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
  <title>NEU 成绩监控登录</title>
  <style>
    * {{ box-sizing: border-box; }}
    body {{ margin: 0; min-height: 100vh; display: grid; place-items: center; padding: 24px; font-family: -apple-system,BlinkMacSystemFont,"Segoe UI","Microsoft YaHei",sans-serif; color: #102a43; background: #edf2f7; }}
    main {{ width: min(420px,100%); padding: 30px 28px 26px; border: 1px solid #d9e2ec; border-radius: 22px; background: #fff; box-shadow: 0 18px 50px rgba(16,42,67,.14); text-align: center; }}
    .mark {{ width: 48px; height: 48px; margin: 0 auto 14px; display: grid; place-items: center; border-radius: 15px; color: #fff; background: linear-gradient(135deg,#1677ff,#0b4db8); font-weight: 800; }}
    h1 {{ margin: 0; font-size: 23px; }}
    .hint {{ margin: 10px 0 20px; color: #627d98; font-size: 14px; line-height: 1.65; }}
    .qr {{ width: min(270px,80vw); margin: auto; padding: 12px; border: 1px solid #d9e2ec; border-radius: 18px; background: #fff; }}
    .qr img {{ display: block; width: 100%; height: auto; }}
    #status {{ min-height: 24px; margin: 18px 0 0; color: #486581; font-size: 14px; }}
    button {{ margin-top: 14px; padding: 9px 16px; border: 0; border-radius: 10px; color: #fff; background: #1677ff; cursor: pointer; }}
    small {{ display: block; margin-top: 18px; color: #9fb3c8; line-height: 1.5; }}
  </style>
</head>
<body>
  <main>
    <div class="mark">NEU</div>
    <h1>微信扫码恢复登录</h1>
    <p class="hint">请使用微信扫描下方二维码，并在学校统一认证页面确认登录。</p>
    <div class="qr"><img src="{image_uri}" alt="学校统一认证二维码"></div>
    <div id="status">等待微信扫码确认…</div>
    <button type="button" onclick="location.reload()">刷新二维码</button>
    <small>二维码只用于东北大学统一认证；本站不接收统一认证密码。</small>
  </main>
  <script>
    const statusNode = document.getElementById('status');
    async function poll() {{
      try {{
        const response = await fetch('{status_url}', {{cache: 'no-store'}});
        const data = await response.json();
        statusNode.textContent = data.message || '等待微信扫码确认…';
        if (data.status === 'authenticated') {{
          statusNode.style.color = '#16803c';
          return;
        }}
        if (data.status === 'error' || data.status === 'expired') {{
          statusNode.style.color = '#c53030';
          return;
        }}
      }} catch (_) {{
        statusNode.textContent = '暂时无法读取登录状态，正在重试…';
      }}
      setTimeout(poll, 2500);
    }}
    setTimeout(poll, 1000);
  </script>
</body>
</html>"""
    return page.encode("utf-8")


class Handler(BaseHTTPRequestHandler):
    server_version = "NEUGradeWatcher/1.0"

    @property
    def watcher(self) -> GradeWatcher:
        return self.server.watcher  # type: ignore[attr-defined]

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send(self, status: int, content_type: str, payload: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(payload)

    def _json(self, status: int, payload: Dict[str, Any]) -> None:
        self._send(status, "application/json; charset=utf-8", json.dumps(payload, ensure_ascii=False).encode("utf-8"))

    def _login_token(self) -> Optional[str]:
        parts = [part for part in urlparse(self.path).path.split("/") if part]
        return parts[1] if len(parts) >= 2 and parts[0] == "login" else None

    def do_GET(self) -> None:
        path = urlparse(self.path).path
        if path == "/healthz":
            runtime = self.watcher.state.get("runtime") or {}
            self._json(
                HTTPStatus.OK,
                {
                    "ok": True,
                    "stage": runtime.get("stage", "starting"),
                    "message": runtime.get("message", "服务已启动"),
                    "updated_at": runtime.get("updated_at"),
                    "awaiting_login": bool(self.watcher.state.get("awaiting_login")),
                    "session_saved": self.watcher.session_path.exists(),
                    "scores_saved": self.watcher.scores_path.exists(),
                },
            )
            return
        token = self._login_token()
        if token and path == f"/login/{token}/status":
            runtime = self.watcher.state.get("runtime") or {}
            stage = str(runtime.get("stage", ""))
            if stage in {"authenticated", "monitoring", "session_valid"} and not self.watcher._token_is_valid(token):
                self._json(HTTPStatus.OK, {"status": "authenticated", "message": "登录成功，成绩监控已恢复。"})
            elif not self.watcher._token_is_valid(token):
                self._json(HTTPStatus.GONE, {"status": "expired", "message": "登录链接已失效。"})
            elif stage in {"qr_failed", "qr_internal_error", "jwxt_session_failed", "login_handler_error"}:
                self._json(HTTPStatus.OK, {"status": "error", "message": runtime.get("message", "登录失败，请刷新重试。")})
            else:
                self._json(HTTPStatus.OK, {"status": "pending", "message": runtime.get("message", "等待微信扫码确认…")})
            return
        if token and path == f"/login/{token}":
            if not USE_QR_LOGIN:
                self._send(HTTPStatus.NOT_FOUND, "text/plain; charset=utf-8", b"Not Found")
                return
            if not self.watcher._token_is_valid(token):
                self._send(HTTPStatus.GONE, "text/plain; charset=utf-8", "链接已失效，请等待新的邮件。".encode("utf-8"))
                return
            try:
                flow = self.watcher.start_qr(token)
                self.watcher.begin_link_login(token)
                self._send(HTTPStatus.OK, "text/html; charset=utf-8", render_qr_login_page(token, flow["qr_content"]))
            except (WatcherError, requests.RequestException):
                self._send(HTTPStatus.BAD_GATEWAY, "text/plain; charset=utf-8", "无法启动统一认证，请稍后重试。".encode("utf-8"))
            except Exception as exc:
                self.watcher._set_runtime_status(
                    "login_handler_error",
                    "登录链接处理发生程序异常",
                    {"error_type": type(exc).__name__},
                )
                self._send(HTTPStatus.INTERNAL_SERVER_ERROR, "text/plain; charset=utf-8", "登录处理发生内部错误，请检查服务状态。".encode("utf-8"))
            return
        self._send(HTTPStatus.NOT_FOUND, "text/plain; charset=utf-8", b"Not Found")

    def do_POST(self) -> None:
        self._send(HTTPStatus.NOT_FOUND, "text/plain; charset=utf-8", b"Not Found")


def seconds_until_query_window(now: Optional[datetime] = None) -> float:
    """返回距离下一查询窗口的秒数；当前位于窗口内时返回零。"""
    current = now or datetime.now(QUERY_TIME_ZONE)
    if current.tzinfo is None:
        current = current.replace(tzinfo=QUERY_TIME_ZONE)
    else:
        current = current.astimezone(QUERY_TIME_ZONE)

    start_hour, end_hour = QUERY_TIME_RANGE
    today_start = current.replace(hour=start_hour, minute=0, second=0, microsecond=0)
    today_end = current.replace(hour=end_hour, minute=0, second=0, microsecond=0)
    if current < today_start:
        return (today_start - current).total_seconds()
    if current >= today_end:
        next_start = today_start + timedelta(days=1)
        return (next_start - current).total_seconds()
    return 0.0


def scheduler(watcher: GradeWatcher) -> None:
    while True:
        wait_seconds = seconds_until_query_window()
        if wait_seconds > 0:
            time.sleep(wait_seconds)
            continue
        try:
            watcher.check_grades()
        except Exception:
            pass
        time.sleep(CHECK_INTERVAL_SECONDS)


def validate_configuration() -> None:
    placeholders = {"https://grades.example.com", "smtp.example.com", "watcher@example.com", "recipient@example.com"}
    values = {PUBLIC_BASE_URL, SMTP_CONFIG["host"], SMTP_CONFIG["username"], SMTP_CONFIG["from"], SMTP_CONFIG["to"]}
    if values & placeholders:
        raise WatcherError("请先填写脚本顶部的用户配置")
    if urlparse(PUBLIC_BASE_URL).scheme != "https":
        raise WatcherError("PUBLIC_BASE_URL 必须使用 HTTPS")
    if not isinstance(USE_WEBVPN, bool):
        raise WatcherError("USE_WEBVPN 必须填写 True 或 False")
    if not isinstance(USE_QR_LOGIN, bool):
        raise WatcherError("USE_QR_LOGIN 必须填写 True 或 False")
    if not USE_QR_LOGIN:
        get_academic_credentials()
    if not 1 <= BIND_PORT <= 65535:
        raise WatcherError("启动端口必须在 1 到 65535 之间")
    if CHECK_INTERVAL_SECONDS < 60:
        raise WatcherError("成绩检查间隔至少为 60 秒")
    start_hour, end_hour = QUERY_TIME_RANGE
    if not (0 <= start_hour < end_hour <= 24):
        raise WatcherError("内部查询时间范围必须满足 0 <= 开始小时 < 结束小时 <= 24")
    require_master_key()


def parse_arguments() -> argparse.Namespace:
    """解析可选启动参数；未提供时继续使用代码中的默认配置。"""
    parser = argparse.ArgumentParser(description="NEU 成绩自动监控服务")
    parser.add_argument(
        "--check-interval-seconds",
        "--check-interval",
        dest="check_interval_seconds",
        type=float,
        default=None,
        metavar="SECONDS",
        help=f"成绩检查间隔秒数，默认使用代码配置值 {CHECK_INTERVAL_SECONDS}",
    )
    return parser.parse_args()


def apply_runtime_arguments(arguments: argparse.Namespace) -> None:
    """用显式启动参数覆盖本次进程的运行配置。"""
    global CHECK_INTERVAL_SECONDS
    if arguments.check_interval_seconds is None:
        return
    if arguments.check_interval_seconds < 60:
        raise WatcherError("成绩检查间隔至少为 60 秒")
    CHECK_INTERVAL_SECONDS = arguments.check_interval_seconds


def main() -> None:
    apply_runtime_arguments(parse_arguments())
    validate_configuration()
    watcher = GradeWatcher()
    watcher.ensure_logged_in(force_check=True, resend_link=True)
    threading.Thread(target=scheduler, args=(watcher,), name="grade-scheduler", daemon=True).start()
    httpd = ThreadingHTTPServer((BIND_HOST, BIND_PORT), Handler)
    httpd.watcher = watcher  # type: ignore[attr-defined]
    httpd.serve_forever()


if __name__ == "__main__":
    try:
        main()
    except WatcherError as exc:
        print(f"Configuration error: {exc}")
        raise SystemExit(2)
