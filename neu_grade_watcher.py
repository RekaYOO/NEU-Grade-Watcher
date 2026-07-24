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
import ssl
import threading
import time
import uuid
from dataclasses import dataclass, asdict
from datetime import datetime, timedelta, timezone
from email.header import Header
from email.mime.text import MIMEText
from email.utils import formatdate, make_msgid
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
PUBLIC_BASE_URL = ""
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
QR_FLOW_TTL_SECONDS = 5 * 60
EXCEPTION_EMAIL_COOLDOWN_SECONDS = 6 * 60 * 60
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


class CredentialRejectedError(WatcherError):
    """统一认证明确拒绝了当前账号或密码。"""


class FatalWatcherError(WatcherError):
    """服务无法安全继续运行，需要发送通知后停止。"""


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


def atomic_text_write(path: Path, value: str) -> None:
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(value, encoding="ascii")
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
        self.use_webvpn = USE_WEBVPN
        self.use_qr_login = USE_QR_LOGIN
        self.stop_event = threading.Event()
        self.stop_callback: Optional[Any] = None
        self.fatal_error: Optional[str] = None
        self.fatal_message_id: Optional[str] = None
        self.session = requests.Session()
        self.session.headers.update(DEFAULT_HEADERS)
        self._qr_flow: Optional[Dict[str, Any]] = None
        self._link_login_thread: Optional[threading.Thread] = None
        self.state_path = DATA_DIR / "state.json"
        self.session_path = DATA_DIR / "auth_session.enc"
        self.scores_path = DATA_DIR / "scores.json"
        self.outbox_path = DATA_DIR / "email_outbox.enc"
        self.state = read_json(self.state_path, {"login_link": None, "awaiting_login": False})
        self._email_outbox = self._load_email_outbox()
        pending_fatal = next(
            (item for item in self._email_outbox if item.get("kind") == "fatal_error"),
            None,
        )
        if pending_fatal:
            self.fatal_error = str(pending_fatal.get("fatal_reason") or "上次运行遇到致命错误")
            self.fatal_message_id = str(pending_fatal["id"])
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

    # ------------------------------ 持久化邮件队列 ------------------------------
    def _load_email_outbox(self) -> List[Dict[str, Any]]:
        if not self.outbox_path.exists():
            return []
        try:
            payload = json.loads(decrypt_bytes(self.outbox_path.read_text(encoding="ascii")))
            return list(payload.get("messages", []))
        except Exception as exc:
            raise FatalWatcherError(f"邮件队列文件无法解密或已经损坏：{type(exc).__name__}") from exc

    def _save_email_outbox(self) -> None:
        payload = json.dumps({"messages": self._email_outbox}, ensure_ascii=False).encode("utf-8")
        atomic_text_write(self.outbox_path, encrypt_bytes(payload))

    def _queue_email(self, kind: str, subject: str, body: str, dedupe_key: str) -> str:
        with self._lock:
            existing = next(
                (item for item in self._email_outbox if item.get("dedupe_key") == dedupe_key),
                None,
            )
            if existing:
                return str(existing["id"])
            message_id = str(uuid.uuid4())
            self._email_outbox.append(
                {
                    "id": message_id,
                    "kind": kind,
                    "dedupe_key": dedupe_key,
                    "subject": subject,
                    "body": body,
                    "status": "pending",
                    "attempts": 0,
                    "created_at": iso_now(),
                }
            )
            self._save_email_outbox()
            return message_id

    def _flush_email_outbox(self) -> bool:
        with self._lock:
            priorities = {
                "fatal_error": 0,
                "login_link": 1,
                "password_failure": 1,
                "runtime_exception": 2,
                "score_update": 3,
                "score_initial": 3,
            }
            ordered_messages = sorted(
                self._email_outbox,
                key=lambda item: (
                    priorities.get(str(item.get("kind")), 4),
                    str(item.get("created_at", "")),
                ),
            )
            for item in ordered_messages:
                if item.get("status") == "sent":
                    continue
                try:
                    send_email(str(item["subject"]), str(item["body"]))
                except Exception as exc:
                    item["attempts"] = int(item.get("attempts", 0)) + 1
                    item["last_error_type"] = type(exc).__name__
                    item["last_attempt_at"] = iso_now()
                    self._save_email_outbox()
                    self._set_runtime_status(
                        "email_delivery_failed",
                        "邮件发送失败，程序将在下一个检查周期重试",
                        {"kind": item.get("kind"), "error_type": type(exc).__name__},
                    )
                    return False
                item["status"] = "sent"
                item["sent_at"] = iso_now()
                item.pop("last_error_type", None)
                self._save_email_outbox()
            return True

    def _remove_email(self, message_id: str) -> None:
        with self._lock:
            original_count = len(self._email_outbox)
            self._email_outbox = [
                item
                for item in self._email_outbox
                if not (item.get("id") == message_id and item.get("status") == "sent")
            ]
            if len(self._email_outbox) != original_count:
                self._save_email_outbox()

    def _email_was_sent(self, message_id: str) -> bool:
        with self._lock:
            return any(
                item.get("id") == message_id and item.get("status") == "sent"
                for item in self._email_outbox
            )

    def _cleanup_sent_score_emails(self) -> None:
        with self._lock:
            self._email_outbox = [
                item
                for item in self._email_outbox
                if not (str(item.get("kind", "")).startswith("score_") and item.get("status") == "sent")
            ]
            self._save_email_outbox()

    def process_email_outbox(self) -> None:
        self._flush_email_outbox()
        with self._lock:
            sent_initial_snapshot = any(
                item.get("status") == "sent" and item.get("kind") == "score_initial"
                for item in self._email_outbox
            )
            sent_exceptions = [
                item
                for item in self._email_outbox
                if item.get("status") == "sent"
                and item.get("kind") == "runtime_exception"
                and str(item.get("dedupe_key", "")).startswith("exception:")
            ]
            if sent_exceptions:
                notifications = self.state.setdefault("exception_notifications", {})
                for item in sent_exceptions:
                    notifications[str(item["dedupe_key"]).partition(":")[2]] = time.time()
                self._save_state()
            if sent_initial_snapshot and not self.state.get("initial_snapshot_notified"):
                self.state["initial_snapshot_notified"] = True
                self._save_state()
            removable = [
                str(item["id"])
                for item in self._email_outbox
                if item.get("status") == "sent"
            ]
        for message_id in removable:
            self._remove_email(message_id)

    def notify_exception(self, context: str, error: Exception) -> None:
        if isinstance(error, requests.RequestException):
            safe_message = type(error).__name__
        else:
            safe_message = str(error) or type(error).__name__
        fingerprint = hashlib.sha256(
            f"{context}|{type(error).__name__}|{safe_message}".encode("utf-8")
        ).hexdigest()
        notifications = self.state.setdefault("exception_notifications", {})
        last_sent_at = float(notifications.get(fingerprint, 0) or 0)
        if time.time() - last_sent_at < EXCEPTION_EMAIL_COOLDOWN_SECONDS:
            return
        message_id = self._queue_email(
            "runtime_exception",
            "[NEU 成绩监控] 运行异常",
            f"运行阶段：{context}\n"
            f"异常类型：{type(error).__name__}\n"
            f"异常信息：{safe_message}\n"
            f"发生时间：{iso_now()}\n\n"
            "程序会在后续周期继续尝试；若持续发生，请检查 state.json。",
            f"exception:{fingerprint}",
        )
        self._flush_email_outbox()
        if self._email_was_sent(message_id):
            notifications[fingerprint] = time.time()
            cutoff = time.time() - 30 * 24 * 60 * 60
            self.state["exception_notifications"] = {
                key: value
                for key, value in notifications.items()
                if float(value or 0) >= cutoff
            }
            self._save_state()
            self._remove_email(message_id)

    def request_fatal_stop(self, message: str, details: Optional[Dict[str, Any]] = None) -> None:
        if self.fatal_error:
            return
        self.fatal_error = message
        fingerprint = hashlib.sha256(message.encode("utf-8")).hexdigest()
        self.fatal_message_id = self._queue_email(
            "fatal_error",
            "[NEU 成绩监控] 服务已停止",
            f"服务遇到无法自动恢复的错误：\n{message}\n\n"
            f"运行模式：{'WebVPN' if self.use_webvpn else '直连'} + "
            f"{'二维码' if self.use_qr_login else '账密'}\n"
            f"发生时间：{iso_now()}\n\n"
            "请修正配置或网络环境后重新启动脚本。",
            f"fatal:{fingerprint}",
        )
        with self._lock:
            for item in self._email_outbox:
                if item.get("id") == self.fatal_message_id:
                    item["fatal_reason"] = message
                    break
            self._save_email_outbox()
        self._set_runtime_status("fatal_pending_email", message, details)
        self.process_fatal_notification()

    def process_fatal_notification(self) -> None:
        if not self.fatal_error or not self.fatal_message_id:
            return
        self._flush_email_outbox()
        if not self._email_was_sent(self.fatal_message_id):
            return
        self._remove_email(self.fatal_message_id)
        self._set_runtime_status("fatal_stopped", self.fatal_error)
        self.stop_event.set()
        if self.stop_callback:
            self.stop_callback()

    def _serialize_cookies(self) -> List[Dict[str, Any]]:
        return [
            {
                "name": cookie.name, "value": cookie.value, "domain": cookie.domain,
                "path": cookie.path, "secure": cookie.secure, "expires": cookie.expires,
            }
            for cookie in self.session.cookies
        ]

    def _save_session(self) -> None:
        document = {"saved_at": iso_now(), "access_mode": "webvpn" if self.use_webvpn else "direct", "cookies": self._serialize_cookies()}
        temporary = self.session_path.with_suffix(self.session_path.suffix + ".tmp")
        temporary.write_text(encrypt_bytes(json.dumps(document).encode("utf-8")), encoding="ascii")
        os.replace(temporary, self.session_path)

    def _restore_session(self) -> None:
        if not self.session_path.exists():
            return
        try:
            document = json.loads(decrypt_bytes(self.session_path.read_text(encoding="ascii")))
            if document.get("access_mode") != ("webvpn" if self.use_webvpn else "direct"):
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
        message_id = self._queue_email(
            "login_link",
            "[NEU 成绩监控] 请打开链接扫码恢复教务登录",
            "检测到教务会话未登录或已失效。\n\n"
            "请在浏览器中打开下面的登录页面，再使用微信扫描页面中的二维码：\n"
            f"{login_url}\n\n"
            "链接没有时间限制，只会在认证成功后失效。请不要转发此链接。",
            f"login:{hashlib.sha256(token.encode('utf-8')).hexdigest()}",
        )
        self._flush_email_outbox()
        self._remove_email(message_id)

    @staticmethod
    def _has_public_login_page() -> bool:
        return bool(PUBLIC_BASE_URL.strip())

    def _email_direct_qr_login(self, reason: str) -> bool:
        token = secrets.token_urlsafe(32)
        self.state["login_link"] = {
            "token_hash": hashlib.sha256(token.encode("utf-8")).hexdigest(),
            "token_enc": encrypt_bytes(token.encode("utf-8")),
            "reason": reason,
            "issued_at": iso_now(),
        }
        self.state["awaiting_login"] = True
        self._save_state()

        try:
            flow = self.start_qr(token)
            with self._lock:
                flow_uuid = str((self._qr_flow or {}).get("uuid", ""))
            send_email(
                "[NEU 成绩监控] 请在五分钟内确认登录",
                "成绩监控无法访问教务系统。\n\n"
                "请在五分钟内使用装有 NEU Pass 的手机打开下面的统一认证链接并确认登录：\n"
                f"{flow['qr_content']}\n\n"
                "该链接对应本次一次性二维码，五分钟后自动失效。"
                "如果未能及时完成，请等待下一个成绩检查间隔，届时会收到新的登录邮件。",
            )
        except Exception as exc:
            self._qr_flow = None
            self._invalidate_login_link()
            self._set_runtime_status(
                "login_qr_email_failed",
                "一次性登录链接生成或发送失败，将在下一个检查间隔重试",
                {"error_type": type(exc).__name__},
            )
            return False

        self._set_runtime_status(
            "awaiting_email_qr",
            "一次性登录邮件已发送，五分钟内等待 NEU Pass 确认",
        )
        deadline = time.time() + min(int(flow.get("expires_in", QR_FLOW_TTL_SECONDS)), 5 * 60)
        while time.time() < deadline and not self.stop_event.is_set():
            try:
                status = self.qr_status(
                    token,
                    expected_uuid=flow_uuid,
                    trigger_sync=False,
                ).get("status")
            except (WatcherError, requests.RequestException) as exc:
                self._set_runtime_status(
                    "qr_poll_retry",
                    "统一认证状态查询暂时失败，三秒后重试",
                    {"error_type": type(exc).__name__},
                )
                self.stop_event.wait(3)
                continue
            if status == "authenticated":
                return True
            if status in {"expired", "error", "fallback_webvpn", "superseded"}:
                break
            self.stop_event.wait(3)

        self._qr_flow = None
        self._invalidate_login_link()
        self._set_runtime_status(
            "email_qr_expired",
            "本次登录二维码已失效，将在下一个检查间隔重新发送",
        )
        return False

    def _issue_login_link(self, reason: str, resend: bool = False) -> bool:
        if not self._has_public_login_page():
            return self._email_direct_qr_login(reason)

        if self._valid_login_link():
            token = self._stored_login_token()
            if token is not None:
                if not self.state.get("awaiting_login"):
                    self.state["awaiting_login"] = True
                    self._save_state()
                if resend:
                    self._send_login_link_email(token)
                return False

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
        return False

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
        if self.use_webvpn:
            page = self.session.get(WEBVPN_ENTRY_URL, timeout=REQUEST_TIMEOUT_SECONDS, allow_redirects=True)
            page.raise_for_status()
            if not (urlparse(page.url).hostname == "webvpn.neu.edu.cn" and "/tpass/login" in urlparse(page.url).path):
                user = self._current_user()
                if user:
                    return user
                raise WatcherError("未能打开 WebVPN 统一认证账密页面")
            response = self._submit_password_form(page.url, page.text)
            if urlparse(response.url).hostname == "webvpn.neu.edu.cn" and "/tpass/login" in urlparse(response.url).path:
                raise CredentialRejectedError(f"统一认证账密登录失败：{self._extract_login_error(response.text)}")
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
                raise CredentialRejectedError(f"统一认证账密登录失败：{self._extract_login_error(response.text)}")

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
            {"error_type": type(error).__name__, "access_mode": "webvpn" if self.use_webvpn else "direct"},
        )
        if self.state.get("password_failure_notified"):
            return
        message_id = self._queue_email(
            "password_failure",
            "[NEU 成绩监控] 自动账密登录失败",
            f"成绩监控服务自动登录失败：{message}\n\n"
            "若服务器位于校外，WebVPN 可能要求短信二次验证，建议改用 WebVPN + 二维码模式。",
            f"password-failure:{type(error).__name__}:{hashlib.sha256(message.encode('utf-8')).hexdigest()}",
        )
        self._flush_email_outbox()
        self._remove_email(message_id)
        self.state["password_failure_notified"] = True
        self._save_state()

    def _activate_qr_fallback(self, error: WatcherError) -> bool:
        self.use_qr_login = True
        self._clear_session()
        self.state["password_failure_notified"] = True
        self.state["fallback_reason"] = type(error).__name__
        self._save_state()
        authenticated = self._issue_login_link(f"账密登录无法继续：{error}", resend=True)
        if not authenticated:
            self._set_runtime_status(
                "fallback_qr",
                "账密登录无法继续，已自动切换为二维码登录",
                {
                    "reason": type(error).__name__,
                    "access_mode": "webvpn" if self.use_webvpn else "direct",
                },
            )
        return authenticated

    def _switch_to_webvpn_qr(self, error: Exception) -> None:
        self.use_webvpn = True
        self.use_qr_login = True
        self._clear_session()
        self.state["fallback_reason"] = type(error).__name__
        self._save_state()
        token = self._stored_login_token()
        if token and self._has_public_login_page():
            self._send_login_link_email(token)
        self._set_runtime_status(
            "fallback_webvpn",
            "直连二维码登录未能建立会话，已切换 WebVPN；将在下一周期重新认证",
            {"reason": type(error).__name__},
        )

    def handle_qr_failure(self, error: Exception) -> bool:
        """返回 True 表示已经切换模式，可以重新生成二维码。"""
        if not self.use_webvpn:
            self._switch_to_webvpn_qr(error)
            return True
        self.request_fatal_stop(
            f"WebVPN 二维码登录仍然失败：{type(error).__name__}",
            {"error_type": type(error).__name__},
        )
        return False

    # -------------------------- CAS 微信认证与会话建立 --------------------------
    def _service_url(self) -> str:
        return WEBVPN_ENTRY_URL if self.use_webvpn else JWXT_HOME_URL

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
                "expires_at": time.time() + QR_FLOW_TTL_SECONDS,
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
        return {"qr_content": content, "expires_in": QR_FLOW_TTL_SECONDS}

    def begin_link_login(self, token: str) -> None:
        """微信打开跳转链接期间，在服务器会话中轮询 CAS 认证结果。"""
        with self._lock:
            if not self._qr_flow:
                raise WatcherError("二维码流程尚未创建")
            flow_uuid = str(self._qr_flow["uuid"])

        def wait_for_completion() -> None:
            consecutive_request_failures = 0
            while self._token_is_valid(token) and not self.stop_event.is_set():
                try:
                    status = self.qr_status(token, expected_uuid=flow_uuid).get("status")
                except WatcherError as exc:
                    self._set_runtime_status("qr_failed", str(exc), {"error_type": type(exc).__name__})
                    self.handle_qr_failure(exc)
                    return
                except requests.RequestException as exc:
                    consecutive_request_failures += 1
                    if consecutive_request_failures >= 3:
                        self.handle_qr_failure(exc)
                        return
                    self._set_runtime_status(
                        "qr_poll_retry",
                        "统一认证状态查询暂时失败，程序将在三秒后重试",
                        {
                            "error_type": type(exc).__name__,
                            "attempt": consecutive_request_failures,
                        },
                    )
                    self.stop_event.wait(3)
                    continue
                except Exception as exc:
                    self._set_runtime_status(
                        "qr_internal_error",
                        "统一认证处理发生程序异常",
                        {"error_type": type(exc).__name__},
                    )
                    self.notify_exception("二维码登录轮询", exc)
                    self.request_fatal_stop(
                        f"二维码登录处理发生内部异常：{type(exc).__name__}",
                        {"error_type": type(exc).__name__},
                    )
                    return
                consecutive_request_failures = 0
                if status in {"authenticated", "error", "expired", "fallback_webvpn", "superseded"}:
                    return
                self.stop_event.wait(3)

        self._link_login_thread = threading.Thread(target=wait_for_completion, name="webvpn-link-login", daemon=True)
        self._link_login_thread.start()

    def qr_status(
        self,
        token: str,
        expected_uuid: Optional[str] = None,
        trigger_sync: bool = True,
    ) -> Dict[str, Any]:
        with self._lock:
            if not self._token_is_valid(token):
                return {"status": "expired", "message": "登录链接已失效"}
            flow = self._qr_flow
            if not flow:
                return {"status": "not_started"}
            if expected_uuid and str(flow.get("uuid")) != expected_uuid:
                return {"status": "superseded"}
            if time.time() >= float(flow["expires_at"]):
                self._qr_flow = None
                self._set_runtime_status(
                    "qr_expired",
                    "本次二维码已超过五分钟，请刷新页面重新生成",
                )
                return {"status": "expired", "message": "本次二维码已失效，请刷新页面重新生成"}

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
            if self.use_webvpn:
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
                failure = WatcherError("统一认证完成但未能建立教务系统会话")
                if self.handle_qr_failure(failure):
                    return {
                        "status": "fallback_webvpn",
                        "message": "直连登录失败，已切换 WebVPN，请刷新页面重新生成二维码",
                    }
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
            if trigger_sync:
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
        target_url = convert_to_webvpn(url) if self.use_webvpn else url
        response = self.session.request(method, target_url, headers=headers, timeout=timeout, allow_redirects=True, **kwargs)
        response.raise_for_status()
        if is_login_url(response.url):
            if handle_session_expiry:
                self._clear_session()
                if self.use_qr_login:
                    if self._issue_login_link("查询期间登录失效"):
                        return self._request_jwxt(
                            method,
                            url,
                            handle_session_expiry=False,
                            use_ajax_headers=use_ajax_headers,
                            headers=headers,
                            timeout=timeout,
                            **kwargs,
                        )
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
            if (
                self.use_qr_login
                and self._has_public_login_page()
                and not force_check
                and self.state.get("awaiting_login")
                and self._valid_login_link()
            ):
                return False
            user = self._current_user()
            if user:
                self._save_session()
                if not self.use_qr_login and self._valid_login_link():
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
            if self.use_qr_login:
                authenticated = self._issue_login_link("会话失效", resend=resend_link)
                if not authenticated:
                    self._set_runtime_status("awaiting_login", "教务会话无效，等待下一次登录恢复")
                return authenticated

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
                    {"user_id": user.get("user_id", ""), "access_mode": "webvpn" if self.use_webvpn else "direct"},
                )
                return True
            except (CredentialRejectedError, SMSVerificationRequiredError) as exc:
                return self._activate_qr_fallback(exc)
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

    @staticmethod
    def _exclude_scored_courses(
        pending: List[Dict[str, str]],
        courses: List[Course],
    ) -> List[Dict[str, str]]:
        """Use the authoritative score response to remove stale plan entries.

        The training-plan endpoint can keep a newly graded course at status 03
        for a while. Match within the same term so that a completed historical
        attempt does not hide a genuinely pending retake.
        """
        scored = [course for course in courses if str(course.score).strip()]

        def normalize(value: Any) -> str:
            return re.sub(r"\s+", "", str(value or "")).casefold()

        def is_same_attempt(item: Dict[str, str], course: Course) -> bool:
            pending_id = normalize(item.get("course_id"))
            pending_name = normalize(item.get("name"))
            pending_term = normalize(item.get("term"))
            score_id = normalize(course.course_id)
            score_name = normalize(course.name)
            score_term = normalize(course.term)

            same_course = (
                bool(pending_id and score_id and pending_id == score_id)
                or bool(pending_name and score_name and pending_name == score_name)
            )
            same_term = not pending_term or not score_term or pending_term == score_term
            return same_course and same_term

        return [
            item
            for item in pending
            if not any(is_same_attempt(item, course) for course in scored)
        ]

    def check_grades(self) -> None:
        with self._lock:
            if not self.ensure_logged_in():
                return
            try:
                courses, new_gpa = self._fetch_scores()
            except SessionExpiredError:
                if not self.use_qr_login:
                    self.ensure_logged_in(force_check=True)
                return
            except (requests.RequestException, ValueError, KeyError) as exc:
                self._set_runtime_status(
                    "grade_sync_failed",
                    "主成绩同步失败，程序将在下一个检查周期重试",
                    {"error_type": type(exc).__name__},
                )
                self.notify_exception("主成绩同步", exc)
                return
            except WatcherError as exc:
                self._set_runtime_status("grade_sync_failed", str(exc))
                self.notify_exception("主成绩同步", exc)
                return

            previous = read_json(self.scores_path, {})
            pending_warning: Optional[str] = None
            try:
                pending = self._fetch_pending_courses()
            except SessionExpiredError:
                if self.use_qr_login:
                    self._set_runtime_status("grade_sync_failed", "查询培养计划时登录失效，等待重新登录")
                else:
                    self.ensure_logged_in(force_check=True)
                return
            except (WatcherError, requests.RequestException, ValueError, KeyError) as exc:
                pending = list(previous.get("pending_courses", []))
                pending_warning = type(exc).__name__
                self.notify_exception("培养计划同步", exc)

            # 培养计划状态存在同步延迟，以本轮成绩接口为准去掉已经出分的课程。
            pending = self._exclude_scored_courses(pending, courses)

            old_courses = {item["key"]: item for item in previous.get("courses", [])}
            new_courses = {course.key: {"key": course.key, **asdict(course)} for course in courses}
            additions = [new_courses[key] for key in new_courses.keys() - old_courses.keys()]
            changes = [new_courses[key] for key in new_courses.keys() & old_courses.keys() if self._course_changed(old_courses[key], new_courses[key])]
            snapshot_content = {
                "overall_gpa": new_gpa,
                "courses": list(new_courses.values()),
                "pending_courses": pending,
            }
            snapshot = {"updated_at": iso_now(), **snapshot_content}

            if "initial_snapshot_notified" not in self.state:
                self.state["initial_snapshot_notified"] = bool(previous)
                self._save_state()

            message_id: Optional[str] = None
            snapshot_hash = hashlib.sha256(
                json.dumps(snapshot_content, ensure_ascii=False, sort_keys=True).encode("utf-8")
            ).hexdigest()
            if not self.state.get("initial_snapshot_notified"):
                message_id = self._queue_email(
                    "score_initial",
                    "[NEU 成绩监控] 首次成绩同步完成",
                    self._initial_snapshot_email(new_gpa, list(new_courses.values()), pending),
                    f"score-initial:{snapshot_hash}",
                )
            elif additions or changes:
                message_id = self._queue_email(
                    "score_update",
                    "[NEU 成绩监控] 检测到成绩更新",
                    self._grade_email(previous.get("overall_gpa"), new_gpa, additions, changes, pending),
                    f"score-update:{snapshot_hash}",
                )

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

            self._flush_email_outbox()
            message_sent = bool(message_id and self._email_was_sent(message_id))
            if message_id and message_sent:
                if not self.state.get("initial_snapshot_notified"):
                    self.state["initial_snapshot_notified"] = True
                    self._save_state()
                self._remove_email(message_id)
            self._cleanup_sent_score_emails()

            if not previous:
                return
            if not additions and not changes:
                return
            if message_id and not message_sent:
                self._set_runtime_status(
                    "email_delivery_failed",
                    "成绩已经保存，但更新邮件尚未发送成功，程序将自动重试",
                )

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
    message["Date"] = formatdate(localtime=True)
    message["Message-ID"] = make_msgid(domain=str(SMTP_CONFIG["from"]).partition("@")[2] or None)
    tls_context = ssl.create_default_context()
    if SMTP_CONFIG["use_ssl"]:
        with smtplib.SMTP_SSL(
            SMTP_CONFIG["host"],
            SMTP_CONFIG["port"],
            timeout=20,
            context=tls_context,
        ) as client:
            client.ehlo()
            client.login(SMTP_CONFIG["username"], password)
            client.sendmail(SMTP_CONFIG["from"], [SMTP_CONFIG["to"]], message.as_string())
    else:
        with smtplib.SMTP(SMTP_CONFIG["host"], SMTP_CONFIG["port"], timeout=20) as client:
            client.ehlo()
            client.starttls(context=tls_context)
            client.ehlo()
            client.login(SMTP_CONFIG["username"], password)
            client.sendmail(SMTP_CONFIG["from"], [SMTP_CONFIG["to"]], message.as_string())


def render_qr_login_page(token: str, qr_content: str, expires_in: int) -> bytes:
    """生成只驻留在内存中的二维码登录页面。"""
    status_url = f"/login/{quote(token, safe='')}/status"
    image_uri = qr_code_data_uri(qr_content)
    status_url_json = json.dumps(status_url, ensure_ascii=False)
    safe_image_uri = html.escape(image_uri, quote=True)
    page = f"""<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
  <meta name="theme-color" content="#eef3f8">
  <title>NEU 成绩监控登录</title>
  <style>
    :root {{ color-scheme: light; font-family: Inter,-apple-system,BlinkMacSystemFont,"Segoe UI","Microsoft YaHei",sans-serif; }}
    * {{ box-sizing: border-box; }}
    [hidden] {{ display: none !important; }}
    body {{
      margin: 0;
      min-height: 100vh;
      min-height: 100dvh;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: max(14px, env(safe-area-inset-top)) max(12px, env(safe-area-inset-right)) max(14px, env(safe-area-inset-bottom)) max(12px, env(safe-area-inset-left));
      color: #102a43;
      background:
        radial-gradient(circle at 15% 12%, rgba(22,119,255,.11), transparent 30rem),
        radial-gradient(circle at 88% 86%, rgba(49,130,206,.09), transparent 27rem),
        #eef3f8;
    }}
    main {{
      width: min(440px, 100%);
      padding: clamp(20px, 4vw, 30px);
      overflow: hidden;
      border: 1px solid rgba(190,205,220,.9);
      border-radius: 24px;
      background: rgba(255,255,255,.96);
      box-shadow: 0 22px 60px rgba(36,59,83,.16), 0 2px 8px rgba(36,59,83,.05);
      text-align: center;
    }}
    .brand {{ display: flex; align-items: center; justify-content: center; gap: 11px; margin-bottom: 16px; }}
    .mark {{
      width: 44px;
      height: 44px;
      flex: 0 0 auto;
      display: grid;
      place-items: center;
      border-radius: 14px;
      color: #fff;
      background: linear-gradient(145deg,#2584ff,#0752be);
      box-shadow: 0 8px 18px rgba(22,119,255,.25);
      font-size: 13px;
      font-weight: 800;
      letter-spacing: .04em;
    }}
    .brand-text {{ text-align: left; }}
    .eyebrow {{ margin: 0 0 2px; color: #1677ff; font-size: 11px; font-weight: 750; letter-spacing: .12em; }}
    h1 {{ margin: 0; color: #102a43; font-size: clamp(21px, 5vw, 25px); line-height: 1.25; }}
    .hint {{ margin: 0 auto 16px; max-width: 340px; color: #627d98; font-size: 14px; line-height: 1.6; }}
    .qr-wrap {{
      position: relative;
      width: min(236px, calc(100vw - 92px), 36dvh);
      min-width: 176px;
      margin: 0 auto;
      padding: 10px;
      border: 1px solid #d8e3ee;
      border-radius: 20px;
      background: #fff;
      box-shadow: 0 8px 26px rgba(50,80,110,.09);
      transition: border-color .25s, box-shadow .25s, opacity .25s;
    }}
    .qr-wrap img {{ display: block; width: 100%; height: auto; border-radius: 10px; }}
    .qr-wrap.success {{ border-color: #8ed2a6; box-shadow: 0 8px 28px rgba(22,128,60,.13); opacity: .68; }}
    .countdown {{
      display: inline-flex;
      align-items: center;
      gap: 6px;
      margin-top: 11px;
      padding: 5px 10px;
      border-radius: 999px;
      color: #486581;
      background: #f2f6fa;
      font-size: 12px;
      font-variant-numeric: tabular-nums;
    }}
    .countdown::before {{ content: ""; width: 6px; height: 6px; border-radius: 50%; background: #1677ff; box-shadow: 0 0 0 4px rgba(22,119,255,.1); }}
    .status-box {{
      min-height: 58px;
      margin-top: 12px;
      padding: 10px 12px;
      display: flex;
      align-items: center;
      justify-content: center;
      gap: 9px;
      border-radius: 14px;
      color: #486581;
      background: #f7f9fc;
      font-size: 14px;
      line-height: 1.45;
    }}
    .status-icon {{
      width: 16px;
      height: 16px;
      flex: 0 0 auto;
      display: grid;
      place-items: center;
      border: 2px solid #a9bdd0;
      border-top-color: #1677ff;
      border-radius: 50%;
      color: transparent;
      font-size: 12px;
      font-weight: 800;
      animation: spin .9s linear infinite;
    }}
    main[data-state="success"] .status-box {{ color: #126b38; background: #edf9f1; }}
    main[data-state="success"] .status-icon {{ border: 0; color: #16803c; animation: none; }}
    main[data-state="warning"] .status-box {{ color: #8a5700; background: #fff8e8; }}
    main[data-state="warning"] .status-icon,
    main[data-state="error"] .status-icon {{ border: 0; color: currentColor; animation: none; }}
    main[data-state="error"] .status-box {{ color: #b42318; background: #fff1f0; }}
    .actions {{ margin-top: 12px; }}
    button {{
      width: 100%;
      min-height: 42px;
      padding: 10px 16px;
      border: 0;
      border-radius: 12px;
      color: #fff;
      background: linear-gradient(135deg,#1677ff,#0958c9);
      box-shadow: 0 8px 18px rgba(22,119,255,.2);
      font: inherit;
      font-weight: 650;
      cursor: pointer;
    }}
    button:active {{ transform: translateY(1px); }}
    .privacy {{ margin: 4px 0 0; color: #8aa0b5; font-size: 12px; line-height: 1.5; }}
    @keyframes spin {{ to {{ transform: rotate(360deg); }} }}
    @media (max-height: 640px) {{
      main {{ padding-top: 17px; padding-bottom: 17px; border-radius: 20px; }}
      .brand {{ margin-bottom: 10px; }}
      .mark {{ width: 38px; height: 38px; border-radius: 12px; }}
      .hint {{ margin-bottom: 11px; line-height: 1.45; }}
      .qr-wrap {{ width: min(210px, calc(100vw - 92px), 33dvh); min-width: 158px; padding: 8px; }}
      .status-box {{ min-height: 48px; margin-top: 9px; padding: 8px 10px; }}
      .actions {{ margin-top: 8px; }}
    }}
    @media (max-width: 360px) {{
      main {{ padding-left: 17px; padding-right: 17px; border-radius: 19px; }}
      .brand {{ justify-content: flex-start; }}
      .hint {{ text-align: left; }}
    }}
    @media (prefers-reduced-motion: reduce) {{
      *, *::before, *::after {{ animation-duration: .01ms !important; animation-iteration-count: 1 !important; transition: none !important; }}
    }}
  </style>
</head>
<body>
  <main id="card" data-state="pending">
    <div class="brand">
      <div class="mark" aria-hidden="true">NEU</div>
      <div class="brand-text">
        <p class="eyebrow">GRADE WATCHER</p>
        <h1>恢复教务系统登录</h1>
      </div>
    </div>
    <p class="hint">使用微信扫描下方二维码，并在东北大学统一认证页面确认登录。</p>
    <div id="qr" class="qr-wrap"><img src="{safe_image_uri}" alt="东北大学统一认证二维码"></div>
    <div id="countdown" class="countdown" aria-live="polite">本次认证剩余 03:00</div>
    <div class="status-box" role="status" aria-live="polite">
      <span id="statusIcon" class="status-icon" aria-hidden="true"></span>
      <span id="status">等待微信扫码确认…</span>
    </div>
    <div id="actions" class="actions" hidden>
      <button id="refreshButton" type="button" onclick="location.reload()" hidden>重新生成二维码</button>
    </div>
    <p class="privacy">登录凭证仅加密保存在当前服务器；本页面不接收统一认证密码。</p>
  </main>
  <script>
    const statusUrl = {status_url_json};
    const expiresAt = Date.now() + {max(1, int(expires_in))} * 1000;
    const card = document.getElementById('card');
    const qrNode = document.getElementById('qr');
    const statusNode = document.getElementById('status');
    const statusIcon = document.getElementById('statusIcon');
    const countdownNode = document.getElementById('countdown');
    const actionsNode = document.getElementById('actions');
    const refreshButton = document.getElementById('refreshButton');
    let stopped = false;

    function setState(state, message) {{
      card.dataset.state = state;
      statusNode.textContent = message;
      if (state === 'success') {{
        statusIcon.textContent = '✓';
        qrNode.classList.add('success');
      }} else if (state === 'warning' || state === 'error') {{
        statusIcon.textContent = '!';
      }}
    }}

    function stopPolling(state, message, allowRefresh) {{
      stopped = true;
      setState(state, message);
      countdownNode.hidden = state === 'success';
      actionsNode.hidden = !allowRefresh;
      refreshButton.hidden = !allowRefresh;
    }}

    function updateCountdown() {{
      if (stopped) return;
      const seconds = Math.max(0, Math.ceil((expiresAt - Date.now()) / 1000));
      const minutesText = String(Math.floor(seconds / 60)).padStart(2, '0');
      const secondsText = String(seconds % 60).padStart(2, '0');
      countdownNode.textContent = `本次认证剩余 ${{minutesText}}:${{secondsText}}`;
      if (seconds <= 0) {{
        stopPolling('error', '本次二维码已失效，请重新生成后扫码。', true);
      }}
    }}

    async function poll() {{
      if (stopped) return;
      try {{
        const response = await fetch(statusUrl, {{
          cache: 'no-store',
          credentials: 'same-origin',
          headers: {{'Accept': 'application/json'}}
        }});
        const data = await response.json();
        if (data.status === 'authenticated') {{
          stopPolling('success', data.message || '登录成功，成绩监控已恢复。', false);
          return;
        }}
        if (data.status === 'fallback_webvpn') {{
          stopPolling('warning', data.message || '已切换 WebVPN，请重新生成二维码。', true);
          return;
        }}
        if (data.status === 'error' || data.status === 'expired') {{
          stopPolling('error', data.message || '本次登录未完成，请重新生成二维码。', true);
          return;
        }}
        setState('pending', data.message || '等待微信扫码确认…');
      }} catch (_) {{
        setState('warning', '暂时无法读取登录状态，正在重试…');
      }}
      if (!stopped) setTimeout(poll, 2500);
    }}
    updateCountdown();
    setInterval(updateCountdown, 1000);
    setTimeout(poll, 1000);
  </script>
</body>
</html>"""
    return page.encode("utf-8")


def render_login_failure_page(message: str) -> bytes:
    """生成统一认证启动失败时的响应式错误页面。"""
    safe_message = html.escape(message)
    return f"""<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
  <title>登录暂时不可用</title>
  <style>
    * {{ box-sizing: border-box; }}
    body {{ margin:0; min-height:100vh; min-height:100dvh; display:flex; align-items:center; justify-content:center; padding:16px; color:#102a43; background:#eef3f8; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","Microsoft YaHei",sans-serif; }}
    main {{ width:min(420px,100%); padding:28px; border:1px solid #d8e3ee; border-radius:22px; background:#fff; box-shadow:0 20px 55px rgba(36,59,83,.15); text-align:center; }}
    .icon {{ width:48px; height:48px; margin:0 auto 14px; display:grid; place-items:center; border-radius:15px; color:#b42318; background:#fff1f0; font-size:24px; font-weight:800; }}
    h1 {{ margin:0; font-size:23px; }}
    p {{ margin:11px 0 20px; color:#627d98; font-size:14px; line-height:1.65; }}
    button {{ width:100%; min-height:44px; border:0; border-radius:12px; color:#fff; background:#1677ff; font:inherit; font-weight:650; cursor:pointer; }}
  </style>
</head>
<body>
  <main>
    <div class="icon" aria-hidden="true">!</div>
    <h1>登录暂时不可用</h1>
    <p>{safe_message}</p>
    <button type="button" onclick="location.reload()">重新尝试</button>
  </main>
</body>
</html>""".encode("utf-8")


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
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'none'; img-src data:; style-src 'unsafe-inline'; "
            "script-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; "
            "frame-ancestors 'none'; form-action 'none'",
        )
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
            elif stage == "qr_expired":
                self._json(HTTPStatus.OK, {"status": "expired", "message": runtime.get("message", "本次二维码已失效，请刷新页面。")})
            elif stage == "fallback_webvpn":
                self._json(HTTPStatus.OK, {"status": "fallback_webvpn", "message": runtime.get("message", "已切换 WebVPN，请刷新页面。")})
            elif stage in {"fatal_pending_email", "fatal_stopped"}:
                self._json(HTTPStatus.OK, {"status": "error", "message": "登录自动恢复失败，服务已发送异常通知并停止。"})
            elif stage in {"qr_failed", "qr_internal_error", "jwxt_session_failed", "login_handler_error"}:
                self._json(HTTPStatus.OK, {"status": "error", "message": runtime.get("message", "登录失败，请刷新重试。")})
            else:
                self._json(HTTPStatus.OK, {"status": "pending", "message": runtime.get("message", "等待微信扫码确认…")})
            return
        if token and path == f"/login/{token}":
            if not self.watcher.use_qr_login:
                self._send(HTTPStatus.NOT_FOUND, "text/plain; charset=utf-8", b"Not Found")
                return
            if not self.watcher._token_is_valid(token):
                self._send(HTTPStatus.GONE, "text/plain; charset=utf-8", "链接已失效，请等待新的邮件。".encode("utf-8"))
                return
            try:
                try:
                    flow = self.watcher.start_qr(token)
                except (WatcherError, requests.RequestException) as error:
                    if not self.watcher.handle_qr_failure(error):
                        raise
                    try:
                        flow = self.watcher.start_qr(token)
                    except (WatcherError, requests.RequestException) as fallback_error:
                        self.watcher.handle_qr_failure(fallback_error)
                        raise
                self.watcher.begin_link_login(token)
                self._send(
                    HTTPStatus.OK,
                    "text/html; charset=utf-8",
                    render_qr_login_page(token, flow["qr_content"], int(flow["expires_in"])),
                )
            except (WatcherError, requests.RequestException):
                self._send(
                    HTTPStatus.BAD_GATEWAY,
                    "text/html; charset=utf-8",
                    render_login_failure_page("无法连接学校统一认证。系统已尝试切换访问方式；请稍后重新打开本页面。"),
                )
            except Exception as exc:
                self.watcher._set_runtime_status(
                    "login_handler_error",
                    "登录链接处理发生程序异常",
                    {"error_type": type(exc).__name__},
                )
                self.watcher.notify_exception("登录页面处理", exc)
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
    while not watcher.stop_event.is_set():
        if watcher.fatal_error:
            watcher.process_fatal_notification()
            watcher.stop_event.wait(30)
            continue
        watcher.process_email_outbox()
        wait_seconds = seconds_until_query_window()
        if wait_seconds > 0:
            watcher.stop_event.wait(min(wait_seconds, 60))
            continue
        try:
            watcher.check_grades()
        except FatalWatcherError as exc:
            watcher.request_fatal_stop(str(exc), {"error_type": type(exc).__name__})
        except Exception as exc:
            try:
                watcher.notify_exception("成绩调度器", exc)
            except Exception:
                watcher._set_runtime_status(
                    "exception_notification_failed",
                    "调度器发生异常，且异常通知邮件暂时无法入队",
                    {"error_type": type(exc).__name__},
                )
        watcher.stop_event.wait(CHECK_INTERVAL_SECONDS)


def validate_configuration() -> None:
    placeholders = {"https://grades.example.com", "smtp.example.com", "watcher@example.com", "recipient@example.com"}
    values = {SMTP_CONFIG["host"], SMTP_CONFIG["username"], SMTP_CONFIG["from"], SMTP_CONFIG["to"]}
    if values & placeholders:
        raise WatcherError("请先填写脚本顶部的用户配置")
    if PUBLIC_BASE_URL and urlparse(PUBLIC_BASE_URL).scheme != "https":
        raise WatcherError("PUBLIC_BASE_URL 必须使用 HTTPS")
    if not isinstance(USE_WEBVPN, bool):
        raise WatcherError("USE_WEBVPN 必须填写 True 或 False")
    if not isinstance(USE_QR_LOGIN, bool):
        raise WatcherError("USE_QR_LOGIN 必须填写 True 或 False")
    if not USE_QR_LOGIN:
        get_academic_credentials()
    if not 1 <= BIND_PORT <= 65535:
        raise WatcherError("启动端口必须在 1 到 65535 之间")
    if CHECK_INTERVAL_SECONDS < 5 * 60:
        raise WatcherError("成绩检查间隔至少为 300 秒（五分钟）")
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
    if arguments.check_interval_seconds < 5 * 60:
        raise WatcherError("成绩检查间隔至少为 300 秒（五分钟）")
    CHECK_INTERVAL_SECONDS = arguments.check_interval_seconds


def main() -> None:
    apply_runtime_arguments(parse_arguments())
    validate_configuration()
    watcher = GradeWatcher()
    if watcher.fatal_error:
        watcher.process_fatal_notification()
    else:
        watcher.process_email_outbox()
        watcher.ensure_logged_in(force_check=True, resend_link=True)
    httpd = ThreadingHTTPServer((BIND_HOST, BIND_PORT), Handler)
    httpd.watcher = watcher  # type: ignore[attr-defined]
    watcher.stop_callback = httpd.shutdown
    threading.Thread(target=scheduler, args=(watcher,), name="grade-scheduler", daemon=True).start()
    if watcher.stop_event.is_set():
        httpd.server_close()
        raise FatalWatcherError(watcher.fatal_error or "服务已停止")
    try:
        httpd.serve_forever()
    finally:
        httpd.server_close()
    if watcher.fatal_error:
        raise FatalWatcherError(watcher.fatal_error)


if __name__ == "__main__":
    try:
        main()
    except FatalWatcherError as exc:
        print(f"Fatal error: {exc}")
        raise SystemExit(1)
    except WatcherError as exc:
        print(f"Configuration error: {exc}")
        raise SystemExit(2)
