import os
import sys
import json
import time
import re
import socket
import ssl
import http.client
import ipaddress
import urllib.request
import urllib.error
import urllib.parse
import subprocess
import shutil
import pathlib
import mimetypes
import random
import threading
import collections
import base64
import hashlib
import html
import concurrent.futures
from typing import Optional, List, Dict, Any, Tuple, Callable

# Configuration
JOB_ID = os.environ.get("JOB_ID", "").strip()
WORKER_URL = os.environ.get("WORKER_URL", "").strip().rstrip("/")
API_SECRET = os.environ.get("API_SECRET", "").strip()

GDRIVE_CLIENT_ID = os.environ.get("GDRIVE_CLIENT_ID", "").strip()
GDRIVE_CLIENT_SECRET = os.environ.get("GDRIVE_CLIENT_SECRET", "").strip()
GDRIVE_REFRESH_TOKEN = os.environ.get("GDRIVE_REFRESH_TOKEN", "").strip()

CHUNK_SIZE = 64 * 1024 * 1024  # 64 MiB default (128/256 MiB fallback; exact multiple of 256 KiB)
UPLOAD_STREAM_BLOCK_SIZE = 4 * 1024 * 1024  # 4 MiB streaming block size
RUNNER_START_TIME = time.monotonic()

_CURRENT_SUBPROC: Optional[subprocess.Popen] = None
_CURRENT_SESSION_URL: Optional[str] = None
_SESSION_LOCK = threading.Lock()
_ACTIVE_SESSION_URLS: Dict[str, str] = {}


class ControlAbort(Exception):
    """Raised when Cloudflare Edge returns a control signal to abort execution cooperatively."""
    def __init__(self, signal: str):
        self.signal = signal
        super().__init__(f"Aborted by control signal: {signal}")


def abort_active_resources(session_url: Optional[str] = None, job_id: Optional[str] = None) -> None:
    global _CURRENT_SUBPROC, _CURRENT_SESSION_URL
    if job_id is None and _CURRENT_SUBPROC and _CURRENT_SUBPROC.poll() is None:
        try:
            _CURRENT_SUBPROC.terminate()
            _CURRENT_SUBPROC.wait(timeout=2.0)
        except Exception:
            try:
                _CURRENT_SUBPROC.kill()
            except Exception:
                pass
        _CURRENT_SUBPROC = None

    targets: List[str] = []
    with _SESSION_LOCK:
        if session_url:
            targets.append(session_url)
        elif job_id:
            s_url = _ACTIVE_SESSION_URLS.pop(job_id, None)
            if s_url:
                targets.append(s_url)
        else:
            targets.extend(_ACTIVE_SESSION_URLS.values())
            _ACTIVE_SESSION_URLS.clear()
            if _CURRENT_SESSION_URL:
                targets.append(_CURRENT_SESSION_URL)
            _CURRENT_SESSION_URL = None

    for target_session in targets:
        try:
            req = urllib.request.Request(target_session, headers={"Content-Length": "0"}, method="DELETE")
            with urllib.request.urlopen(req, timeout=10) as _:
                pass
        except Exception:
            pass


def log_state(job_id: str, state: str, code: Optional[str] = None) -> None:
    """Strictly silent public log: prints ONLY opaque job_id prefix and state name (and optional code)."""
    jid = job_id[:8] if job_id else "unknown"
    if code:
        sys.stdout.write(f"[dg] job={jid} state={state} code={code}\n")
    else:
        sys.stdout.write(f"[dg] job={jid} state={state}\n")
    sys.stdout.flush()


def sanitize_text(text: str) -> str:
    if not text:
        return ""
    cleaned = str(text)
    for secret in [API_SECRET, GDRIVE_CLIENT_SECRET, GDRIVE_REFRESH_TOKEN, GDRIVE_CLIENT_ID]:
        if secret and len(secret) > 4:
            cleaned = cleaned.replace(secret, "[REDACTED]")
    cleaned = re.sub(r'(\?|&)(token|key|sig|secret|auth|signature)=[^&\s]+', r'\1\2=[REDACTED]', cleaned, flags=re.IGNORECASE)
    return cleaned[:1000]


def is_drive_retryable_error(status: int, body: str) -> bool:
    """Checks whether a Google Drive error should trigger exponential backoff retry."""
    if "storageQuotaExceeded" in body:
        return False
    if status in (429, 500, 502, 503, 504):
        return True
    if status == 403:
        b_low = body.lower()
        b_no_space = b_low.replace(" ", "")
        retryable_tokens = (
            "ratelimitexceeded",
            "userratelimitexceeded",
            "quota exceeded",
            "quotaexceeded",
            "queries",
            "backenderror",
            "sharingratelimitexceeded"
        )
        return any(t in b_low or t in b_no_space for t in retryable_tokens)
    return False


def is_ssrf_safe_url(url_str: str) -> bool:
    try:
        parsed = urllib.parse.urlparse(url_str)
        if parsed.scheme not in ("http", "https"):
            return False
        hostname = parsed.hostname
        if not hostname:
            return False
        addr_info = socket.getaddrinfo(hostname, None)
        for entry in addr_info:
            ip_str = entry[4][0]
            ip_obj = ipaddress.ip_address(ip_str)
            if not ip_obj.is_global or ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local:
                return False
        return True
    except Exception:
        return False


def validate_public_url(url_str: str) -> bool:
    return is_ssrf_safe_url(url_str)


def is_cyberdrop_supported_host(url: str) -> bool:
    if not url:
        return False
    try:
        host = (urllib.parse.urlparse(url).hostname or "").lower()
        patterns = (
            "bunkr.", "bunkrr.", "cyberdrop.", "gofile.io", "pixeldrain.com",
            "saint.", "saint2.", "coomer.", "kemono.", "mediafire.com",
            "mega.nz", "jpg5.", "simpcity."
        )
        return any(p in host for p in patterns)
    except Exception:
        return False


def extract_root_host(url_str: str) -> str:
    try:
        host = urllib.parse.urlparse(url_str).hostname.lower()
        parts = host.split('.')
        if len(parts) <= 2:
            return host
        two_part_tlds = {'co', 'com', 'org', 'net', 'gov', 'edu'}
        if parts[-2] in two_part_tlds and len(parts) >= 3:
            return f"{parts[-3]}.{parts[-2]}.{parts[-1]}"
        return f"{parts[-2]}.{parts[-1]}"
    except Exception:
        return "unknown"


def sanitize_filename(name: str, max_len: int = 120) -> str:
    if not name:
        return ""
    clean = re.sub(r'[\x00-\x1f\x7f]', '', name)
    clean = re.sub(r'[\\/*?:"<>|]', '', clean)
    clean = re.sub(r'\s+', ' ', clean)
    clean = clean.strip(" .-")
    if len(clean) > max_len:
        clean = clean[:max_len].strip(" .-")
    return clean


def format_size(bytes_val: int) -> str:
    if bytes_val <= 0:
        return ""
    if bytes_val < 1024 * 1024:
        return f"{(bytes_val / 1024):.1f} KB"
    if bytes_val < 1024 * 1024 * 1024:
        return f"{(bytes_val / (1024 * 1024)):.1f} MB"
    return f"{(bytes_val / (1024 * 1024 * 1024)):.2f} GB"


def call_api(endpoint: str, data: Optional[dict] = None) -> dict:
    url = f"{WORKER_URL}{endpoint}"
    req_body = json.dumps(data).encode("utf-8") if data is not None else None
    headers = {
        "X-API-Key": API_SECRET,
        "Accept": "application/json",
        "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    }
    if req_body:
        headers["Content-Type"] = "application/json"

    res_data: dict = {}
    for attempt in range(1, 4):
        try:
            req = urllib.request.Request(url, data=req_body, headers=headers, method="POST")
            with urllib.request.urlopen(req, timeout=30) as resp:
                if resp.status == 204:
                    res_data = {}
                    break
                resp_bytes = resp.read()
                res_data = json.loads(resp_bytes.decode("utf-8")) if resp_bytes else {}
                break
        except urllib.error.HTTPError as he:
            if he.code == 204:
                res_data = {}
                break
            if attempt == 3:
                raise
        except Exception:
            if attempt == 3:
                raise
        time.sleep(1.5 * attempt)

    # Cooperative control signal check
    control = res_data.get("control", "")
    if control in ("pause", "stop", "deleted"):
        raise ControlAbort(control)

    return res_data


_HTTP_429_RE = re.compile(
    r'(?:http\s+error\s+429|status(?:\s+code)?[:=\s]+429|errorcode=22[^0-9\n]*429|\b429\s+too\s+many\s+requests|too\s+many\s+requests)',
    re.IGNORECASE,
)
_HTTP_503_RE = re.compile(
    r'(?:http\s+error\s+503|status(?:\s+code)?[:=\s]+503|errorcode=22[^0-9\n]*503|\b503\s+service\s+unavailable)',
    re.IGNORECASE,
)
_HOST_OVERLOAD_RE = re.compile(
    r'(?:http\s+error\s+(?:503|509)|status(?:\s+code)?[:=\s]+(?:503|509)|\b503\s+service\s+unavailable|'
    r'bandwidth\s+limit\s+exceeded|too\s+many\s+connections|rate[\s_-]*limit(?:ed)?|slow\s+down)',
    re.IGNORECASE,
)


def _is_http_429(text: str) -> bool:
    return bool(text and _HTTP_429_RE.search(text))


def _is_host_overload(text: str) -> bool:
    return bool(text and _HOST_OVERLOAD_RE.search(text))


def _is_transient_rate_limit(text: str) -> bool:
    return bool(text and (_HTTP_429_RE.search(text) or _HTTP_503_RE.search(text)))


def report_host_cooldown(host: str, seconds: int = 60, reason: str = "") -> None:
    try:
        call_api("/internal/host_cooldown", {
            "host": host,
            "cooldown_seconds": seconds,
            "reason": reason
        })
    except Exception:
        pass


def maybe_report_host_cooldown(root_host: str, err_text: str) -> None:
    if not root_host or not err_text:
        return
    if _is_http_429(err_text):
        report_host_cooldown(root_host, 60, "Rate limited (429)")
    elif _is_host_overload(err_text):
        report_host_cooldown(root_host, 30, "Origin overloaded (503/rate-limit)")


class GoogleDriveUploader:
    def __init__(self, client_id: str, client_secret: str, refresh_token: str):
        self.client_id = client_id
        self.client_secret = client_secret
        self.refresh_token = refresh_token
        self.access_token: Optional[str] = None
        self.token_expiry: float = 0.0
        self._token_lock = threading.Lock()
        self._folder_lock = threading.Lock()
        self._folder_cache: Dict[str, Tuple[float, set]] = {}

    @staticmethod
    def _split_filename_stem_ext(name: str) -> Tuple[str, str]:
        trimmed = (name or "").strip()
        if not trimmed:
            return ("File", "")
        m_comp = re.search(r'\.(part\d+\.rar|tar\.gz|tar\.bz2|tar\.xz)$', trimmed, re.IGNORECASE)
        if m_comp:
            stem = trimmed[:m_comp.start()].strip() or "File"
            return (stem, m_comp.group(0))
        m_single = re.search(
            r'\.(mp4|mkv|webm|mov|m4v|ts|avi|flv|wmv|zip|rar|7z|gz|tgz|001|jpg|jpeg|png|webp|gif|bmp|mp3|m4a|flac|wav|aac|ogg|pdf|txt|json|csv|doc|docx|xls|xlsx|epub|apk)$',
            trimmed,
            re.IGNORECASE,
        )
        if m_single:
            stem = trimmed[:m_single.start()].strip() or "File"
            return (stem, m_single.group(0))
        return (trimmed, "")

    def list_folder_filenames_lower(self, folder_id: str) -> set:
        names = set()
        if not folder_id:
            return names
        page_token: Optional[str] = None
        pages = 0
        try:
            token = self.get_access_token()
            while pages < 5:
                q = f"'{folder_id}' in parents and trashed = false"
                url = (
                    "https://www.googleapis.com/drive/v3/files"
                    f"?q={urllib.parse.quote(q)}&fields=nextPageToken,files(name)&pageSize=1000"
                )
                if page_token:
                    url += f"&pageToken={urllib.parse.quote(page_token)}"
                req = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}"})
                with urllib.request.urlopen(req, timeout=15) as resp:
                    data = json.loads(resp.read().decode("utf-8", errors="replace"))
                    for f in data.get("files") or []:
                        n = (f.get("name") or "").strip().lower()
                        if n:
                            names.add(n)
                    page_token = data.get("nextPageToken")
                    pages += 1
                    if not page_token:
                        break
        except Exception:
            pass
        return names

    def ensure_unique_drive_filename(self, filename: str, folder_id: str) -> str:
        clean_fn = (filename or "File").strip() or "File"
        target_folder = folder_id or "root"
        with self._folder_lock:
            now = time.monotonic()
            cached = self._folder_cache.get(target_folder)
            if cached is None or (now - cached[0]) > 45.0:
                live_names = self.list_folder_filenames_lower(target_folder)
                prev_names = cached[1] if cached is not None else set()
                merged = set(prev_names) | set(live_names)
                self._folder_cache[target_folder] = (now, merged)
            else:
                merged = cached[1]

            if clean_fn.lower() not in merged:
                merged.add(clean_fn.lower())
                return clean_fn

            stem, ext = self._split_filename_stem_ext(clean_fn)
            base_stem = re.sub(r'\s+\(\d+\)$', '', stem).strip() or stem
            for n in range(1, 10000):
                cand = f"{base_stem} ({n}){ext}"
                if cand.lower() not in merged:
                    merged.add(cand.lower())
                    return cand

            fallback = f"{base_stem} ({int(time.time())}){ext}"
            merged.add(fallback.lower())
            return fallback

    def get_access_token(self, force_refresh: bool = False) -> str:
        with self._token_lock:
            now = time.monotonic()
            if not force_refresh and self.access_token and now < self.token_expiry - 60:
                return self.access_token

            token_url = "https://oauth2.googleapis.com/token"
            params = urllib.parse.urlencode({
                "client_id": self.client_id,
                "client_secret": self.client_secret,
                "refresh_token": self.refresh_token,
                "grant_type": "refresh_token"
            }).encode("utf-8")

            req = urllib.request.Request(token_url, data=params, headers={"Content-Type": "application/x-www-form-urlencoded"})
            with urllib.request.urlopen(req, timeout=30) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                self.access_token = data["access_token"]
                expires_in = int(data.get("expires_in", 3600))
                self.token_expiry = now + expires_in
                return self.access_token

    @staticmethod
    def select_chunk_size(file_size: int) -> int:
        return (256 * 1024 * 1024) if file_size >= (256 * 1024 * 1024) else (128 * 1024 * 1024)

    def initiate_resumable_session(self, filename: str, folder_id: str, content_type: str, file_size: int, job_id: str) -> str:
        url = "https://www.googleapis.com/upload/drive/v3/files?uploadType=resumable&fields=id,name,size"
        metadata: Dict[str, Any] = {"name": filename}
        if folder_id and folder_id != "root":
            metadata["parents"] = [folder_id]

        body = json.dumps(metadata).encode("utf-8")

        for attempt in range(1, 9):
            token = self.get_access_token()
            headers = {
                "Authorization": f"Bearer {token}",
                "Content-Type": "application/json; charset=UTF-8",
                "X-Upload-Content-Type": content_type or "application/octet-stream",
                "X-Upload-Content-Length": str(file_size)
            }
            req = urllib.request.Request(url, data=body, headers=headers, method="POST")
            try:
                with urllib.request.urlopen(req, timeout=30) as resp:
                    loc = resp.headers.get("Location")
                    if not loc:
                        raise RuntimeError("No Location header returned in Google Drive resumable session")
                    return loc
            except urllib.error.HTTPError as he:
                err_body = he.read().decode("utf-8", errors="replace")
                if he.code == 401 and attempt == 1:
                    self.get_access_token(force_refresh=True)
                    continue
                if is_drive_retryable_error(he.code, err_body) and attempt < 8:
                    retry_after = he.headers.get("Retry-After")
                    if retry_after and retry_after.isdigit():
                        delay = min(90.0, float(retry_after))
                    else:
                        delay = min(90.0, (2 ** attempt) * 2.5) + random.uniform(0.5, 2.5)
                    call_api(f"/internal/update/{job_id}", {
                        "phase_detail": f"Drive quota backoff ({int(delay)}s)..."
                    })
                    log_state(job_id, "retry_backoff", f"DRIVE_{he.code}")
                    time.sleep(delay)
                    continue
                raise RuntimeError(f"Google Drive initiate session error {he.code}: {err_body[:200]}")
            except Exception:
                if attempt < 8:
                    delay = min(90.0, (2 ** attempt) * 2.5) + random.uniform(0.5, 2.5)
                    time.sleep(delay)
                    continue
                raise
        raise RuntimeError("Google Drive initiate session failed after retries")

    def _start_resumable_session(
        self,
        filename: str,
        folder_id: str,
        content_type: str,
        file_size: int,
        job_id: str
    ) -> Tuple[str, urllib.parse.ParseResult, str]:
        upload_uri = self.initiate_resumable_session(filename, folder_id, content_type, file_size, job_id)
        parsed_uri = urllib.parse.urlparse(upload_uri)
        path_and_query = parsed_uri.path + (f"?{parsed_uri.query}" if parsed_uri.query else "")
        return upload_uri, parsed_uri, path_and_query

    @staticmethod
    def _open_conn(parsed_uri: urllib.parse.ParseResult) -> http.client.HTTPConnection:
        host = parsed_uri.hostname or ""
        if parsed_uri.scheme == "http" and host in ("127.0.0.1", "localhost"):
            conn: http.client.HTTPConnection = http.client.HTTPConnection(host, parsed_uri.port or 80, timeout=60)
        else:
            conn = http.client.HTTPSConnection(
                host,
                parsed_uri.port or 443,
                timeout=60,
                context=ssl.create_default_context()
            )
        conn.connect()
        try:
            if conn.sock:
                conn.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                conn.sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 16 * 1024 * 1024)
        except Exception:
            pass
        return conn

    @staticmethod
    def _query_resumable_offset(
        conn: http.client.HTTPConnection,
        path_and_query: str,
        access_token: str,
        file_size: int
    ) -> Tuple[str, Any]:
        conn.putrequest("PUT", path_and_query)
        if access_token:
            conn.putheader("Authorization", f"Bearer {access_token}")
        conn.putheader("Content-Length", "0")
        conn.putheader("Content-Range", f"bytes */{file_size}")
        conn.putheader("Connection", "keep-alive")
        conn.endheaders()
        resp = conn.getresponse()
        resp_body = resp.read()
        if resp.status == 308:
            range_hdr = resp.getheader("Range") or ""
            m = re.search(r'bytes=0-(\d+)', range_hdr)
            return ("resume", int(m.group(1)) + 1) if m else ("resume", 0)
        if resp.status in (200, 201):
            data = json.loads(resp_body.decode("utf-8", errors="replace")) if resp_body else {}
            return ("done", data)
        if resp.status == 401:
            return ("unauthorized", None)
        if resp.status in (404, 410):
            return ("expired", None)
        raise RuntimeError(f"Drive offset query failed (HTTP {resp.status})")

    @staticmethod
    def _parse_curl_size_bytes(tok: str) -> float:
        s = (tok or "").strip()
        if not s or s == "--":
            return 0.0
        m = re.match(r'^(\d+(?:\.\d+)?)([kKmMgGtT]?)$', s)
        if not m:
            return 0.0
        val = float(m.group(1))
        unit = m.group(2).lower()
        mult = {"": 1.0, "k": 1024.0, "m": 1024.0 ** 2, "g": 1024.0 ** 3, "t": 1024.0 ** 4}.get(unit, 1.0)
        return val * mult

    _CURL_HTTP2_CACHE: Dict[str, bool] = {}

    @classmethod
    def _curl_supports_http2(cls, curl_bin: str) -> bool:
        if curl_bin in cls._CURL_HTTP2_CACHE:
            return cls._CURL_HTTP2_CACHE[curl_bin]
        supported = False
        try:
            proc = subprocess.run(
                [curl_bin, "-V"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=5,
            )
            out_txt = (proc.stdout or b"").decode("utf-8", errors="replace")
            supported = "HTTP2" in out_txt
        except Exception:
            supported = False
        cls._CURL_HTTP2_CACHE[curl_bin] = supported
        return supported

    def _upload_via_curl_http2(
        self,
        file_path: str,
        upload_uri: str,
        parsed_uri: urllib.parse.ParseResult,
        token: str,
        content_type: str,
        file_size: int,
        job_id: str,
        prog_lock: Optional[threading.Lock] = None,
        prog_state: Optional[Dict[str, Any]] = None,
        abort_holder: Optional[List[Optional[BaseException]]] = None,
        on_progress=None,
    ) -> Optional[Dict[str, Any]]:
        curl_bin = shutil.which("curl")
        if not curl_bin:
            return None

        cmd: List[str] = [curl_bin]
        if parsed_uri.scheme == "https" and self._curl_supports_http2(curl_bin):
            cmd.append("--http2")
        cmd.extend([
            "--tcp-nodelay",
            "--progress-meter",
            "--show-error",
            "-X", "PUT",
            "-T", file_path,
        ])
        if token:
            cmd.extend(["-H", f"Authorization: Bearer {token}"])
        cmd.extend([
            "-H", f"Content-Type: {content_type}",
            "-H", f"Content-Range: bytes 0-{file_size - 1}/{file_size}",
            "-H", "Expect:",
            "-w", "\nDG_HTTP_CODE:%{http_code}\n",
            upload_uri,
        ])

        local_abort: List[Optional[BaseException]] = [None]
        stdout_chunks: List[bytes] = []
        last_direct_prog_t = [0.0]

        try:
            proc = subprocess.Popen(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
        except Exception:
            return None

        def _read_stdout():
            try:
                if proc.stdout is not None:
                    while True:
                        chunk = proc.stdout.read(65536)
                        if not chunk:
                            break
                        stdout_chunks.append(chunk)
            except Exception:
                pass

        def _read_stderr():
            buf = ""
            try:
                if proc.stderr is None:
                    return
                while True:
                    chunk = proc.stderr.read(512)
                    if not chunk:
                        break
                    buf += chunk.decode("utf-8", errors="replace")
                    parts_lines = re.split(r'[\r\n]+', buf)
                    buf = parts_lines.pop() if parts_lines else ""
                    for line in parts_lines:
                        parts = line.split()
                        if len(parts) >= 12 and parts[0].isdigit():
                            pct_tot = float(parts[0])
                            pct_xfer = float(parts[4]) if parts[4].isdigit() else 0.0
                            pct = max(pct_tot, pct_xfer)
                            xferd_bytes = int(self._parse_curl_size_bytes(parts[5]))
                            uploaded_b = max(0, min(file_size, max(xferd_bytes, int((pct / 100.0) * file_size))))
                            if prog_lock is not None and prog_state is not None:
                                with prog_lock:
                                    if uploaded_b > int(prog_state.get("uploaded", 0)):
                                        prog_state["uploaded"] = uploaded_b
                            elif on_progress is not None:
                                now_m = time.monotonic()
                                if now_m - last_direct_prog_t[0] >= 0.5:
                                    spd_bps = self._parse_curl_size_bytes(parts[11]) or self._parse_curl_size_bytes(parts[7])
                                    if spd_bps >= 1024 * 1024:
                                        spd_text = f"{(spd_bps / (1024 * 1024)):.1f} MB/s"
                                    elif spd_bps > 0:
                                        spd_text = f"{(spd_bps / 1024):.0f} KB/s"
                                    else:
                                        spd_text = ""
                                    try:
                                        try:
                                            on_progress(min(99.0, pct), uploaded_b, file_size, spd_text)
                                        except TypeError:
                                            on_progress(min(99.0, pct), uploaded_b, file_size)
                                        last_direct_prog_t[0] = now_m
                                    except ControlAbort as ca:
                                        local_abort[0] = ca
                                        break
                                    except Exception:
                                        pass
            except Exception:
                pass

        t_out = threading.Thread(target=_read_stdout, daemon=True)
        t_err = threading.Thread(target=_read_stderr, daemon=True)
        t_out.start()
        t_err.start()

        deadline = time.monotonic() + max(300.0, file_size / (64 * 1024))
        timed_out = False
        try:
            while proc.poll() is None:
                ext_abort = abort_holder[0] if (abort_holder is not None) else None
                if ext_abort is not None or local_abort[0] is not None:
                    try:
                        proc.terminate()
                        proc.wait(timeout=2.0)
                    except Exception:
                        try:
                            proc.kill()
                        except Exception:
                            pass
                    raise (ext_abort or local_abort[0])  # type: ignore[misc]
                if time.monotonic() > deadline:
                    timed_out = True
                    try:
                        proc.terminate()
                        proc.wait(timeout=2.0)
                    except Exception:
                        try:
                            proc.kill()
                        except Exception:
                            pass
                    break
                time.sleep(0.15)
        finally:
            t_out.join(timeout=5.0)
            t_err.join(timeout=5.0)

        ext_abort = abort_holder[0] if (abort_holder is not None) else None
        if ext_abort is not None:
            raise ext_abort
        if local_abort[0] is not None:
            raise local_abort[0]
        if timed_out or proc.returncode != 0:
            return None

        stdout_text = b"".join(stdout_chunks).decode("utf-8", errors="replace")
        m_code = re.search(r'(?:\r?\n)?DG_HTTP_CODE:(\d+)\s*$', stdout_text)
        if not m_code:
            return None
        http_code = int(m_code.group(1))
        body_text = stdout_text[:m_code.start()].strip()
        if http_code in (200, 201):
            if not body_text:
                return {}
            try:
                parsed_json = json.loads(body_text)
                return parsed_json if isinstance(parsed_json, dict) else {}
            except Exception:
                return None
        return None

    def upload_file(
        self,
        file_path: str,
        filename: str,
        folder_id: str,
        job_id: str,
        on_progress=None,
        chunk_size_override: Optional[int] = None
    ) -> Dict[str, Any]:
        global _CURRENT_SESSION_URL
        file_size = os.path.getsize(file_path)
        if file_size <= 0:
            raise RuntimeError("Cannot upload empty file")

        content_type, _ = mimetypes.guess_type(file_path)
        if not content_type:
            content_type = "video/mp4" if file_path.lower().endswith((".mp4", ".mkv", ".webm")) else "application/octet-stream"

        chunk_size = (
            chunk_size_override
            if (chunk_size_override and chunk_size_override > 0)
            else self.select_chunk_size(file_size)
        )

        upload_uri, parsed_uri, path_and_query = self._start_resumable_session(
            filename, folder_id, content_type, file_size, job_id
        )
        with _SESSION_LOCK:
            _ACTIVE_SESSION_URLS[job_id] = upload_uri
            _CURRENT_SESSION_URL = upload_uri

        prog_lock = threading.Lock()
        prog_state: Dict[str, Any] = {
            "uploaded": 0,
            "last_sent_bytes": -1,
            "last_sent_t": 0.0,
        }
        stop_event = threading.Event()
        abort_holder: List[Optional[BaseException]] = [None]
        reporter_thread: Optional[threading.Thread] = None

        if on_progress is not None:
            def _reporter():
                prev_bytes = 0
                prev_t = time.monotonic()
                ema_bps = 0.0
                speed_text = ""
                while not stop_event.wait(0.50):
                    now = time.monotonic()
                    with prog_lock:
                        uploaded = int(prog_state["uploaded"])
                        last_sent_bytes = int(prog_state["last_sent_bytes"])
                        last_sent_t = float(prog_state["last_sent_t"])

                    dt = now - prev_t
                    delta = uploaded - prev_bytes
                    if delta > 0 and dt >= 0.2:
                        inst_bps = delta / dt
                        ema_bps = inst_bps if ema_bps <= 0.0 else (0.6 * inst_bps + 0.4 * ema_bps)
                        if ema_bps >= 1024 * 1024:
                            speed_text = f"{(ema_bps / (1024 * 1024)):.1f} MB/s"
                        else:
                            speed_text = f"{(ema_bps / 1024):.0f} KB/s"
                        prev_bytes = uploaded
                        prev_t = now
                    elif delta < 0:
                        prev_bytes = uploaded
                        prev_t = now

                    if uploaded != last_sent_bytes or (now - last_sent_t) >= 1.2:
                        pct = min(99.0, (uploaded / max(1, file_size)) * 100.0)
                        try:
                            try:
                                on_progress(pct, uploaded, file_size, speed_text)
                            except TypeError:
                                on_progress(pct, uploaded, file_size)
                            with prog_lock:
                                prog_state["last_sent_bytes"] = uploaded
                                prog_state["last_sent_t"] = now
                        except ControlAbort as ca:
                            abort_holder[0] = ca
                            stop_event.set()
                            break
                        except Exception:
                            pass

            reporter_thread = threading.Thread(target=_reporter, daemon=True)
            reporter_thread.start()

        class _RetryableChunkError(Exception):
            pass

        conn: Optional[http.client.HTTPConnection] = None
        offset = 0
        retries = 0
        max_retries = 6
        session_restarts = 0
        max_session_restarts = 2

        def _close_conn():
            nonlocal conn
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
                conn = None

        try:
            if chunk_size_override is None and shutil.which("curl"):
                curl_token = self.get_access_token()
                curl_res = self._upload_via_curl_http2(
                    file_path, upload_uri, parsed_uri, curl_token, content_type, file_size, job_id,
                    prog_lock=prog_lock, prog_state=prog_state, abort_holder=abort_holder,
                )
                if curl_res is not None:
                    with prog_lock:
                        prog_state["uploaded"] = file_size
                    _CURRENT_SESSION_URL = None
                    return curl_res
                try:
                    token = self.get_access_token()
                    conn = self._open_conn(parsed_uri)
                    q_status, q_val = self._query_resumable_offset(conn, path_and_query, token, file_size)
                    if q_status == "unauthorized":
                        _close_conn()
                        token = self.get_access_token(force_refresh=True)
                        conn = self._open_conn(parsed_uri)
                        q_status, q_val = self._query_resumable_offset(conn, path_and_query, token, file_size)
                    if q_status == "done":
                        with prog_lock:
                            prog_state["uploaded"] = file_size
                        _CURRENT_SESSION_URL = None
                        return q_val
                    if q_status == "resume":
                        offset = int(q_val)
                        with prog_lock:
                            prog_state["uploaded"] = offset
                    elif q_status == "expired":
                        _close_conn()
                        if session_restarts < max_session_restarts:
                            session_restarts += 1
                            upload_uri, parsed_uri, path_and_query = self._start_resumable_session(
                                filename, folder_id, content_type, file_size, job_id
                            )
                            _CURRENT_SESSION_URL = upload_uri
                            offset = 0
                            with prog_lock:
                                prog_state["uploaded"] = 0
                        else:
                            raise RuntimeError("Drive upload session expired during recovery")
                except (ControlAbort, RuntimeError):
                    raise
                except Exception:
                    _close_conn()

            with open(file_path, "rb") as f:
                while offset < file_size:
                    if abort_holder[0] is not None:
                        raise abort_holder[0]

                    try:
                        if conn is None:
                            conn = self._open_conn(parsed_uri)
                        token = self.get_access_token()

                        f.seek(offset)
                        chunk_len = min(chunk_size, file_size - offset)
                        end = offset + chunk_len - 1

                        conn.putrequest("PUT", path_and_query)
                        if token:
                            conn.putheader("Authorization", f"Bearer {token}")
                        conn.putheader("Content-Length", str(chunk_len))
                        conn.putheader("Content-Type", "application/octet-stream")
                        conn.putheader("Content-Range", f"bytes {offset}-{end}/{file_size}")
                        conn.putheader("Connection", "keep-alive")
                        conn.endheaders()

                        sent_in_chunk = 0
                        while sent_in_chunk < chunk_len:
                            if abort_holder[0] is not None:
                                raise abort_holder[0]
                            block = f.read(min(UPLOAD_STREAM_BLOCK_SIZE, chunk_len - sent_in_chunk))
                            if not block:
                                raise IOError("Unexpected EOF while streaming upload chunk")
                            conn.send(block)
                            sent_in_chunk += len(block)
                            with prog_lock:
                                prog_state["uploaded"] = offset + sent_in_chunk

                        resp = conn.getresponse()
                        resp_body = resp.read()
                        resp_status = resp.status
                        conn_hdr = (resp.getheader("Connection") or "").lower()
                        range_hdr = resp.getheader("Range") or ""

                        if resp_status in (200, 201):
                            data = json.loads(resp_body.decode("utf-8", errors="replace")) if resp_body else {}
                            with prog_lock:
                                prog_state["uploaded"] = file_size
                            _CURRENT_SESSION_URL = None
                            return data

                        if resp_status == 308:
                            m = re.search(r'bytes=0-(\d+)', range_hdr)
                            offset = (int(m.group(1)) + 1) if m else (end + 1)
                            with prog_lock:
                                prog_state["uploaded"] = offset
                            retries = 0
                            if conn_hdr == "close":
                                _close_conn()
                            continue

                        if resp_status == 401:
                            _close_conn()
                            retries += 1
                            if retries > max_retries:
                                raise RuntimeError("Drive upload failed (HTTP 401)")
                            token = self.get_access_token(force_refresh=True)
                            conn = self._open_conn(parsed_uri)
                            q_status, q_val = self._query_resumable_offset(conn, path_and_query, token, file_size)
                            if q_status == "done":
                                _CURRENT_SESSION_URL = None
                                return q_val
                            if q_status == "resume":
                                offset = int(q_val)
                                with prog_lock:
                                    prog_state["uploaded"] = offset
                                continue
                            if q_status == "expired":
                                _close_conn()
                                if session_restarts < max_session_restarts:
                                    session_restarts += 1
                                    upload_uri, parsed_uri, path_and_query = self._start_resumable_session(
                                        filename, folder_id, content_type, file_size, job_id
                                    )
                                    _CURRENT_SESSION_URL = upload_uri
                                    offset = 0
                                    retries = 0
                                    with prog_lock:
                                        prog_state["uploaded"] = 0
                                    continue
                                raise RuntimeError("Drive upload session expired (HTTP 401)")
                            continue

                        if resp_status in (404, 410):
                            _close_conn()
                            if session_restarts < max_session_restarts:
                                session_restarts += 1
                                upload_uri, parsed_uri, path_and_query = self._start_resumable_session(
                                    filename, folder_id, content_type, file_size, job_id
                                )
                                _CURRENT_SESSION_URL = upload_uri
                                offset = 0
                                retries = 0
                                with prog_lock:
                                    prog_state["uploaded"] = 0
                                continue
                            raise RuntimeError(f"Drive upload session expired (HTTP {resp_status})")

                        err_text = resp_body.decode("utf-8", errors="replace")
                        is_retryable_403 = (
                            resp_status == 403
                            and "storageQuotaExceeded" not in err_text
                            and any(tok in err_text for tok in ("rateLimitExceeded", "userRateLimitExceeded", "Queries"))
                        )
                        if resp_status in (429, 500, 502, 503, 504) or is_retryable_403:
                            raise _RetryableChunkError(f"HTTP {resp_status}")

                        raise RuntimeError(f"Drive upload failed (HTTP {resp_status})")

                    except (ControlAbort, RuntimeError):
                        raise
                    except (http.client.HTTPException, OSError, ssl.SSLError, _RetryableChunkError) as exc:
                        _close_conn()
                        retries += 1
                        if retries > max_retries:
                            raise RuntimeError(f"Drive upload failed after {max_retries} retries ({type(exc).__name__})")
                        delay = min(30.0, 2.0 ** retries) + random.uniform(0.0, 1.0)
                        time.sleep(delay)
                        if abort_holder[0] is not None:
                            raise abort_holder[0]
                        try:
                            token = self.get_access_token()
                            conn = self._open_conn(parsed_uri)
                            q_status, q_val = self._query_resumable_offset(conn, path_and_query, token, file_size)
                            if q_status == "unauthorized":
                                _close_conn()
                                token = self.get_access_token(force_refresh=True)
                                conn = self._open_conn(parsed_uri)
                                q_status, q_val = self._query_resumable_offset(conn, path_and_query, token, file_size)
                            if q_status == "done":
                                _CURRENT_SESSION_URL = None
                                return q_val
                            if q_status == "expired":
                                _close_conn()
                                if session_restarts < max_session_restarts:
                                    session_restarts += 1
                                    upload_uri, parsed_uri, path_and_query = self._start_resumable_session(
                                        filename, folder_id, content_type, file_size, job_id
                                    )
                                    _CURRENT_SESSION_URL = upload_uri
                                    offset = 0
                                    retries = 0
                                    with prog_lock:
                                        prog_state["uploaded"] = 0
                                    continue
                                raise RuntimeError("Drive upload session expired during recovery")
                            if q_status == "resume":
                                offset = int(q_val)
                                with prog_lock:
                                    prog_state["uploaded"] = offset
                        except (ControlAbort, RuntimeError):
                            raise
                        except Exception:
                            _close_conn()
                            continue

            _CURRENT_SESSION_URL = None
            return {}
        finally:
            stop_event.set()
            if reporter_thread is not None:
                reporter_thread.join(timeout=5.0)
            with _SESSION_LOCK:
                _ACTIVE_SESSION_URLS.pop(job_id, None)
            _close_conn()
            if abort_holder[0] is not None:
                raise abort_holder[0]


def rebuild_video(input_path: str) -> str:
    """Lossless rebuild via ffmpeg to sanitize PTS timestamps and faststart moov atom."""
    if not os.path.exists(input_path) or os.path.getsize(input_path) < 10240:
        return input_path

    if shutil.which("ffmpeg") is None:
        return input_path

    rebuilt_path = f"{input_path}.rebuilt.mp4"
    cmd = [
        "ffmpeg", "-y", "-err_detect", "ignore_err",
        "-i", input_path,
        "-c", "copy",
        "-avoid_negative_ts", "make_zero",
        "-movflags", "+faststart",
        rebuilt_path
    ]
    global _CURRENT_SUBPROC
    try:
        proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        _CURRENT_SUBPROC = proc
        proc.wait(timeout=600)
        _CURRENT_SUBPROC = None
        if proc.returncode == 0 and os.path.exists(rebuilt_path) and os.path.getsize(rebuilt_path) > 10240:
            shutil.move(rebuilt_path, input_path)
            return input_path
    except Exception:
        pass
    finally:
        _CURRENT_SUBPROC = None
        if os.path.exists(rebuilt_path):
            try:
                os.remove(rebuilt_path)
            except Exception:
                pass
    return input_path


def verify_video_integrity(file_path: str) -> bool:
    """3-point real-frame seek decoding verification (1s, 50%, end-5s)."""
    if not os.path.exists(file_path) or os.path.getsize(file_path) < 10240:
        return False

    if shutil.which("ffprobe") is None or shutil.which("ffmpeg") is None:
        return os.path.getsize(file_path) > 10240

    cmd_probe = [
        "ffprobe", "-v", "error",
        "-show_entries", "format=duration",
        "-of", "default=noprint_wrappers=1:nokey=1",
        file_path
    ]
    try:
        res = subprocess.run(cmd_probe, capture_output=True, text=True, timeout=30)
        if res.returncode != 0:
            return False
        dur_str = res.stdout.strip()
        duration = float(dur_str) if dur_str else 0.0
        if duration <= 1.0:
            return False

        points = [1.0, round(duration / 2.0, 2), max(1.0, round(duration - 5.0, 2))]
        for pt in points:
            check_cmd = [
                "ffmpeg", "-v", "error",
                "-ss", str(pt),
                "-i", file_path,
                "-vframes", "1",
                "-f", "null", "-"
            ]
            c_res = subprocess.run(check_cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20)
            if c_res.returncode != 0:
                return False
        return True
    except Exception:
        return False


def _parse_size_bytes(val_str: str, unit_str: str) -> int:
    try:
        val = float(val_str)
        u = unit_str.upper().strip()
        if "G" in u:
            return int(val * 1024 * 1024 * 1024)
        if "M" in u:
            return int(val * 1024 * 1024)
        if "K" in u:
            return int(val * 1024)
        return int(val)
    except Exception:
        return 0


def parse_dg_progress_line(line: str) -> Optional[Dict[str, Any]]:
    if not line:
        return None
    line_clean = re.sub(r'\x1b\[[0-9;]*[a-zA-Z]', '', line).strip()
    if "DG_PROG|" in line_clean:
        idx = line_clean.find("DG_PROG|")
        rest = line_clean[idx + len("DG_PROG|"):]
        parts = rest.split("|")
        if len(parts) >= 7:
            pct_str, dl_b_str, tot_b_str, tot_est_str, frag_idx_str, frag_cnt_str, spd_str = [p.strip() for p in parts[:7]]

            dl_bytes = int(dl_b_str) if dl_b_str.isdigit() else 0
            tot_bytes = int(tot_b_str) if tot_b_str.isdigit() else (int(tot_est_str) if tot_est_str.isdigit() else 0)

            dl_pct = 0.0
            pct_clean = pct_str.replace("%", "").strip()
            try:
                dl_pct = float(pct_clean)
            except ValueError:
                if dl_bytes > 0 and tot_bytes > 0:
                    dl_pct = (dl_bytes / tot_bytes) * 100.0
                elif frag_idx_str.isdigit() and frag_cnt_str.isdigit() and int(frag_cnt_str) > 0:
                    dl_pct = (int(frag_idx_str) / int(frag_cnt_str)) * 100.0

            speed_text = ""
            if spd_str and spd_str.upper() not in ("NA", "UNKNOWN", "N/A"):
                m_spd = re.search(r'([\d\.]+)\s*([KMG]i?B)/s', spd_str, re.IGNORECASE)
                if m_spd:
                    val = m_spd.group(1)
                    unit = m_spd.group(2).upper().replace("I", "")
                    speed_text = f"{val} {unit}/s"
                else:
                    speed_text = spd_str.replace("MiB/s", " MB/s").replace("KiB/s", " KB/s").replace("GiB/s", " GB/s").strip()

            return {
                "dl_pct": min(100.0, max(0.0, dl_pct)),
                "downloaded_bytes": dl_bytes,
                "total_bytes": tot_bytes,
                "exact_total_bytes": int(tot_b_str) if tot_b_str.isdigit() else 0,
                "speed_text": speed_text
            }

    # aria2c console progress line: [#abc123 64MiB/250MiB(25%) CN:16 DL:18.4MiB]
    m_aria = re.search(
        r'\[#[0-9a-fA-F]+\s+([\d\.]+)\s*([A-Za-z]+)/([\d\.]+)\s*([A-Za-z]+)\((\d+(?:\.\d+)?)%\)(?:.*?DL:([\d\.]+)\s*([A-Za-z/]+))?',
        line_clean
    )
    if not m_aria:
        m_aria = re.search(
            r'([\d\.]+)\s*([A-Za-z]+)/([\d\.]+)\s*([A-Za-z]+)\((\d+(?:\.\d+)?)%\).*?DL:([\d\.]+)\s*([A-Za-z/]+)',
            line_clean
        )
    if m_aria:
        dl_val, dl_unit, tot_val, tot_unit, pct_str, spd_val, spd_unit = m_aria.groups()
        dl_bytes = _parse_size_bytes(dl_val, dl_unit)
        tot_bytes = _parse_size_bytes(tot_val, tot_unit)
        try:
            dl_pct = float(pct_str)
        except Exception:
            dl_pct = 0.0
        speed_text = ""
        if spd_val and spd_unit:
            u_clean = spd_unit.upper().replace("/S", "").replace("I", "").strip()
            speed_text = f"{spd_val} {u_clean}/s"
        return {
            "dl_pct": min(100.0, max(0.0, dl_pct)),
            "downloaded_bytes": dl_bytes,
            "total_bytes": tot_bytes,
            "exact_total_bytes": tot_bytes,
            "speed_text": speed_text
        }

    m = re.search(r'\[download\]\s+([\d\.]+)%\s+of\s+~?([\d\.]+\s*[KMG]i?B)(?:\s+at\s+([\d\.]+\s*[KMG]i?B/s))?', line_clean)
    if m:
        try:
            dl_pct = float(m.group(1))
            spd = m.group(3) or ""
            speed_text = ""
            if spd:
                m_spd = re.search(r'([\d\.]+)\s*([KMG]i?B)/s', spd, re.IGNORECASE)
                if m_spd:
                    val = m_spd.group(1)
                    unit = m_spd.group(2).upper().replace("I", "")
                    speed_text = f"{val} {unit}/s"
                else:
                    speed_text = spd.replace("MiB/s", " MB/s").replace("KiB/s", " KB/s").replace("GiB/s", " GB/s").strip()
            return {
                "dl_pct": min(100.0, max(0.0, dl_pct)),
                "downloaded_bytes": 0,
                "total_bytes": 0,
                "exact_total_bytes": 0,
                "speed_text": speed_text
            }
        except Exception:
            pass

    return None


def _clear_job_dir(job_dir: str) -> None:
    """Removes all files and subdirectories inside job_dir while preserving job_dir itself."""
    if not os.path.exists(job_dir):
        os.makedirs(job_dir, exist_ok=True)
        return
    for item in os.listdir(job_dir):
        item_path = os.path.join(job_dir, item)
        try:
            if os.path.isdir(item_path) and not os.path.islink(item_path):
                shutil.rmtree(item_path, ignore_errors=True)
            else:
                os.remove(item_path)
        except Exception:
            pass
    os.makedirs(job_dir, exist_ok=True)


_IP_BOUND_WAF_COOKIE_PREFIXES = (
    "bunny_shield",
    "cf_chl_",
    "_px",
)
_IP_BOUND_WAF_COOKIE_EXACT = {
    "cf_clearance",
    "__cf_bm",
    "datadome",
    "_abck",
    "bm_sz",
    "ak_bmsc",
    "kt_acctoken",
}


def strip_ip_bound_waf_cookies(cookie_str: Optional[str]) -> str:
    if not cookie_str:
        return ""
    kept: List[str] = []
    for part in str(cookie_str).split(";"):
        piece = part.strip()
        if not piece or "=" not in piece:
            continue
        name, _val = piece.split("=", 1)
        name_low = name.strip().lower()
        if not name_low:
            continue
        if name_low in _IP_BOUND_WAF_COOKIE_EXACT or any(
            name_low.startswith(pref) for pref in _IP_BOUND_WAF_COOKIE_PREFIXES
        ):
            continue
        kept.append(piece)
    return "; ".join(kept)


def build_ytdlp_cmd(
    target_url: str,
    job_dir: str,
    out_tmpl: str,
    target_height: int = 1080,
    user_agent: Optional[str] = None,
    referer: Optional[str] = None,
    cookies: Optional[str] = None,
    use_aria2: bool = True,
    impersonate: Optional[str] = None,
    aria2_conns: int = 16,
    allow_unsafe_ext: bool = False,
    retries_override: Optional[int] = None,
    socket_timeout_override: Optional[int] = None,
    concurrent_fragments: Optional[int] = None,
    continue_partial: bool = False,
) -> List[str]:
    non_av1 = "[vcodec!*=?av01][vcodec!*=?av1][format_id!*=av1]"
    format_spec = (
        f"bv*[height<={target_height}][ext=mp4]{non_av1}+ba[ext=m4a]/"
        f"b[height<={target_height}][ext=mp4]{non_av1}/"
        f"bv*[height<={target_height}]{non_av1}+ba/"
        f"b[height<={target_height}]{non_av1}/"
        f"bv*[height<={target_height}][ext=mp4]+ba[ext=m4a]/"
        f"b[height<={target_height}][ext=mp4]/"
        f"bv*[height<={target_height}]+ba/b[height<={target_height}]/best"
    )
    parsed_path = (urllib.parse.urlparse(target_url).path or "").lower()
    url_low = target_url.lower()
    is_manifest = parsed_path.endswith((".m3u8", ".m3u", ".mpd"))
    is_php_endpoint = parsed_path.endswith((".php", ".php5", ".phtml", ".ashx"))
    is_single_use_php = (
        "acctoken=" in url_low
        or "one_time=" in url_low
        or "once=1" in url_low
    )

    sock_to = str(socket_timeout_override or 20)
    retries_val = str(retries_override if retries_override is not None else (12 if is_manifest else 6))
    frag_conns = (
        str(max(1, min(32, int(concurrent_fragments))))
        if concurrent_fragments is not None
        else ("8" if is_manifest else "32")
    )
    cmd = [
        sys.executable, "-m", "yt_dlp",
        "-f", format_spec,
        "--no-playlist",
        "--socket-timeout", sock_to,
        "--force-ipv4",
        "--abort-on-unavailable-fragments",
        "--concurrent-fragments", frag_conns,
        "--fragment-retries", "15",
        "--retries", retries_val,
        "--newline",
        "--progress-template", "download:DG_PROG|%(progress._percent_str)s|%(progress.downloaded_bytes)s|%(progress.total_bytes)s|%(progress.total_bytes_estimate)s|%(progress.fragment_index)s|%(progress.fragment_count)s|%(progress._speed_str)s",
        "--merge-output-format", "mp4",
        "-P", job_dir,
        "-o", out_tmpl,
    ]
    if continue_partial:
        cmd.append("--continue")

    if use_aria2 and aria2_conns > 1 and not is_manifest and not is_single_use_php and shutil.which("aria2c"):
        conns = str(max(2, min(16, int(aria2_conns))))
        max_tries, retry_wait = ("3", "1") if int(aria2_conns) >= 8 else ("5", "2")
        cmd.extend([
            "--downloader", "http:aria2c",
            "--downloader", "https:aria2c",
            "--downloader-args", (
                f"aria2c:-x {conns} -s {conns} -k 1M --disk-cache=64M "
                f"--disable-ipv6=true --file-allocation=none --connect-timeout=15 --timeout=25 "
                f"--max-tries={max_tries} --retry-wait={retry_wait} "
                f"--show-console-readout=true --summary-interval=1"
            )
        ])

    if impersonate:
        cmd.extend(["--impersonate", impersonate])
    else:
        if user_agent:
            cmd.extend(["--user-agent", user_agent])
    cmd.extend(["--add-header", "Accept-Language:en-US,en;q=0.9"])

    if referer:
        cmd.extend(["--add-header", f"Referer:{referer}"])
    if cookies:
        cmd.extend(["--add-header", f"Cookie:{cookies}"])

    if allow_unsafe_ext or is_php_endpoint or "/get_file/" in parsed_path or "/get_video/" in parsed_path or "/get_stream/" in parsed_path:
        cmd.extend(["--compat-options", "allow-unsafe-ext"])

    cmd.extend(["--", target_url])
    return cmd


def run_process_with_heartbeat(
    cmd: List[str],
    job_id: str,
    phase_detail: str,
    timeout_sec: float = 2100.0,
    heartbeat_interval: float = 0.45,
    stall_timeout_sec: Optional[float] = 120.0,
    watch_dir: Optional[str] = None,
    stats_out: Optional[Dict[str, Any]] = None
) -> Tuple[int, str]:
    global _CURRENT_SUBPROC

    env = os.environ.copy()
    env.update({"TERM": "dumb", "NO_COLOR": "1", "CI": "1"})

    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        errors="replace",
        bufsize=1,
        env=env
    )
    _CURRENT_SUBPROC = proc

    tail_lines: collections.deque = collections.deque(maxlen=40)
    latest_prog: Dict[str, Any] = {}
    prog_lock = threading.Lock()

    last_activity = time.monotonic()
    last_reported_dl_bytes = 0
    last_reported_dl_pct = 0.0
    max_exact_total_bytes = 0

    def get_watch_dir_bytes(wdir: Optional[str]) -> int:
        if not wdir or not os.path.isdir(wdir):
            return 0
        total = 0
        try:
            for entry in os.scandir(wdir):
                if entry.is_file(follow_symlinks=False):
                    try:
                        total += entry.stat().st_size
                    except OSError:
                        pass
        except OSError:
            pass
        return total

    last_disk_bytes = get_watch_dir_bytes(watch_dir)

    def reader():
        nonlocal last_activity, last_reported_dl_bytes, last_reported_dl_pct, max_exact_total_bytes
        try:
            if proc.stdout:
                for line in proc.stdout:
                    line_str = line.strip()
                    if not line_str:
                        continue
                    tail_lines.append(line_str)
                    prog = parse_dg_progress_line(line_str)
                    if prog:
                        with prog_lock:
                            latest_prog.update(prog)
                            ex_tot = int(prog.get("exact_total_bytes", 0) or 0)
                            if ex_tot > max_exact_total_bytes:
                                max_exact_total_bytes = ex_tot
                            dl_b = prog.get("downloaded_bytes", 0)
                            dl_p = prog.get("dl_pct", 0.0)
                            if dl_b > last_reported_dl_bytes or dl_p > last_reported_dl_pct:
                                last_reported_dl_bytes = max(last_reported_dl_bytes, dl_b)
                                last_reported_dl_pct = max(last_reported_dl_pct, dl_p)
                                last_activity = time.monotonic()
                    else:
                        with prog_lock:
                            if latest_prog.get("downloaded_bytes", 0) == 0:
                                last_activity = time.monotonic()
        except Exception:
            pass

    t = threading.Thread(target=reader, daemon=True)
    t.start()

    last_hb = time.monotonic()
    start_time = time.monotonic()

    try:
        while proc.poll() is None:
            time.sleep(0.2)
            now = time.monotonic()

            if watch_dir:
                cur_disk_bytes = get_watch_dir_bytes(watch_dir)
                if cur_disk_bytes > last_disk_bytes:
                    last_disk_bytes = cur_disk_bytes
                    last_activity = now

            if stall_timeout_sec is not None and (now - last_activity > stall_timeout_sec):
                proc.kill()
                _CURRENT_SUBPROC = None
                t.join(timeout=2.0)
                if stats_out is not None:
                    stats_out["max_exact_total_bytes"] = max_exact_total_bytes
                stderr_text = "\n".join(tail_lines)
                return 124, stderr_text + "\nProcess stalled with no progress"

            if now - start_time > timeout_sec:
                proc.kill()
                _CURRENT_SUBPROC = None
                raise RuntimeError(f"Process timed out after {timeout_sec}s")

            if now - last_hb >= heartbeat_interval:
                last_hb = now
                with prog_lock:
                    cur_prog = dict(latest_prog)

                dl_pct = cur_prog.get("dl_pct", 0.0)
                overall_prog = min(99.0, max(0.0, dl_pct))

                update_payload: Dict[str, Any] = {
                    "progress": overall_prog,
                    "phase_detail": "Downloading" if dl_pct > 0 else phase_detail
                }
                if cur_prog.get("downloaded_bytes"):
                    update_payload["downloaded_bytes"] = cur_prog["downloaded_bytes"]
                if cur_prog.get("total_bytes"):
                    update_payload["total_bytes"] = cur_prog["total_bytes"]
                if cur_prog.get("speed_text"):
                    update_payload["speed_text"] = cur_prog["speed_text"]

                call_api(f"/internal/update/{job_id}", update_payload)

    except ControlAbort:
        if proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=2.0)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        _CURRENT_SUBPROC = None
        raise
    finally:
        _CURRENT_SUBPROC = None

    t.join(timeout=2.0)
    if stats_out is not None:
        stats_out["max_exact_total_bytes"] = max_exact_total_bytes
    stderr_text = "\n".join(tail_lines)
    return proc.returncode, stderr_text


def _is_non_downloader_ytdlp_error(stderr_text: str) -> bool:
    if not stderr_text:
        return False
    markers = (
        "Unsupported URL:",
        "unusual and will be skipped for safety reasons",
        "No video formats found",
        "Video unavailable",
        "Requested format is not available",
        "HTTP Error 403:",
        "HTTP Error 404:",
        "HTTP Error 410:",
        "Unable to extract",
        "Authorization failed",
        "Eporner said:",
    )
    return any(m in stderr_text for m in markers)


def _is_zero_byte_connect_timeout(stderr_text: str, dl_stats: Dict[str, Any], job_dir: str) -> bool:
    if not stderr_text:
        return False
    low = stderr_text.lower()
    if not any(
        tok in low
        for tok in (
            "connection timed out",
            "connect timeout",
            "curl: (28)",
            "failed to connect",
            "timed out",
            "timeout.",
            "errorcode=2",
            "errorcode=6",
            "errorcode=19",
            "download aborted",
            "failed to resolve",
            "address family for hostname not supported",
            "errno -9",
            "name or service not known",
            "temporary failure in name resolution",
            "nodename nor servname provided",
        )
    ):
        return False
    if dl_stats.get("max_exact_total_bytes", 0) > 0:
        return False
    try:
        for f in pathlib.Path(job_dir).rglob("*"):
            if f.is_file() and f.stat().st_size > 50 * 1024:
                return False
    except Exception:
        pass
    return True


def _should_retry_unsafe_ext(stderr_text: str) -> bool:
    if not stderr_text or "unusual and will be skipped for safety reasons" not in stderr_text:
        return False
    m = re.search(r"extracted extension \((['\"])(.*?)\1\)", stderr_text)
    if not m:
        return False
    ext = m.group(2)
    return bool(re.fullmatch(r"[A-Za-z0-9]{1,12}", ext))


def probe_video_duration_sec(file_path: str) -> float:
    try:
        proc = subprocess.run(
            [
                "ffprobe", "-v", "error",
                "-show_entries", "format=duration",
                "-of", "default=noprint_wrappers=1:nokey=1",
                str(file_path)
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=20,
        )
        if proc.returncode != 0:
            return 0.0
        raw = proc.stdout.decode("utf-8", errors="replace").strip()
        if not raw or raw.upper() == "N/A":
            return 0.0
        val = float(raw)
        return val if val > 0.0 else 0.0
    except Exception:
        return 0.0


def validate_transfer_completeness(
    file_path: pathlib.Path,
    expected_size_bytes: int,
    expected_duration_sec: int,
    reported_exact_total_bytes: int,
    enforce_expected_size: bool
) -> Tuple[bool, str]:
    try:
        actual_size = file_path.stat().st_size
    except OSError:
        return False, "Downloaded file missing"

    is_video = file_path.suffix.lower() in (".mp4", ".mkv", ".webm", ".mov", ".m4v", ".ts", ".avi", ".flv")

    # Check 1: Exact transfer total mismatch
    if reported_exact_total_bytes >= 5 * 1024 * 1024 and actual_size < int(reported_exact_total_bytes * 0.95):
        return False, f"Downloaded file truncated ({format_size(actual_size)} of {format_size(reported_exact_total_bytes)})"

    # Check 2: Expected direct file size mismatch
    if enforce_expected_size and expected_size_bytes >= 5 * 1024 * 1024 and actual_size < int(expected_size_bytes * 0.85):
        return False, f"Downloaded file truncated ({format_size(actual_size)} vs expected {format_size(expected_size_bytes)})"

    # Check 3: Expected duration mismatch
    if is_video and expected_duration_sec >= 60:
        actual_dur = probe_video_duration_sec(str(file_path))
        if actual_dur > 0.0 and actual_dur < (expected_duration_sec * 0.70):
            return False, f"Downloaded video shorter than expected ({int(actual_dur)}s vs expected {expected_duration_sec}s)"

    return True, ""


def _select_complete_candidate(
    job_dir: str,
    plugin: str,
    expected_is_direct_doc: bool,
    expected_size_bytes: int,
    expected_duration_sec: int,
    reported_exact_total_bytes: int,
    enforce_expected_size: bool
) -> Tuple[Optional[pathlib.Path], str]:
    candidates = valid_upload_candidates(job_dir, plugin, expected_is_direct_doc)
    if not candidates:
        return None, ""
    largest = max(candidates, key=lambda f: f.stat().st_size)
    ok, reason = validate_transfer_completeness(
        largest,
        expected_size_bytes=expected_size_bytes,
        expected_duration_sec=expected_duration_sec,
        reported_exact_total_bytes=reported_exact_total_bytes,
        enforce_expected_size=enforce_expected_size,
    )
    if ok:
        return largest, ""
    return None, reason


def _run_ytdlp_with_speed_ladder(
    target_url: str,
    job_dir: str,
    out_tmpl: str,
    job_id: str,
    plugin: str,
    expected_is_direct_doc: bool,
    target_height: int = 1080,
    user_agent: Optional[str] = None,
    referer: Optional[str] = None,
    cookies: Optional[str] = None,
    impersonate: Optional[str] = None,
    timeout_sec: float = 2100.0,
    initial_phase_detail: str = "Downloading via yt-dlp...",
    expected_size_bytes: int = 0,
    expected_duration_sec: int = 0,
    enforce_expected_size: bool = False,
    root_host: str = "",
) -> Tuple[bool, str, str]:
    completeness_err = ""

    def _verify_or_retry_single(cmd_used: List[str], err_text: str, dl_stats_dict: Dict[str, Any]) -> Tuple[bool, str, str]:
        nonlocal completeness_err
        cand, reason = _select_complete_candidate(
            job_dir, plugin, expected_is_direct_doc,
            expected_size_bytes=expected_size_bytes,
            expected_duration_sec=expected_duration_sec,
            reported_exact_total_bytes=dl_stats_dict.get("max_exact_total_bytes", 0),
            enforce_expected_size=enforce_expected_size,
        )
        if cand is not None:
            return True, err_text, ""
        if reason:
            completeness_err = reason
        # Skip wasted single-connection retry when the server returned a tiny "error" / HTML body
        tiny_files = [f for f in pathlib.Path(job_dir).rglob("*") if f.is_file()]
        if tiny_files and all(f.stat().st_size < 1024 for f in tiny_files):
            try:
                sample_text = tiny_files[0].read_bytes()[:512].decode("utf-8", errors="replace").strip().lower()
                if sample_text == "error" or sample_text.startswith(("<html", "<!doctype", "<?xml")):
                    _clear_job_dir(job_dir)
                    return False, err_text, "Host returned 'error' instead of media"
            except Exception:
                pass
        _clear_job_dir(job_dir)
        if "--downloader" in cmd_used:
            log_state(job_id, "retry_single_connection")
            call_api(f"/internal/update/{job_id}", {
                "progress": 0.0,
                "downloaded_bytes": 0,
                "total_bytes": 0,
                "speed_text": "",
                "phase_detail": "Retrying with standard connection..."
            })
            cmd_retry = build_ytdlp_cmd(
                target_url, job_dir, out_tmpl, target_height, user_agent, referer, cookies,
                use_aria2=False, impersonate=impersonate
            )
            dl_stats_retry: Dict[str, Any] = {}
            ret_r, stderr_r = run_process_with_heartbeat(
                cmd_retry, job_id, "Downloading via yt-dlp (standard connection)...",
                timeout_sec=timeout_sec, watch_dir=job_dir, stats_out=dl_stats_retry
            )
            maybe_report_host_cooldown(root_host, stderr_r)
            if ret_r == 0:
                cand_r, reason_r = _select_complete_candidate(
                    job_dir, plugin, expected_is_direct_doc,
                    expected_size_bytes=expected_size_bytes,
                    expected_duration_sec=expected_duration_sec,
                    reported_exact_total_bytes=dl_stats_retry.get("max_exact_total_bytes", 0),
                    enforce_expected_size=enforce_expected_size,
                )
                if cand_r is not None:
                    return True, stderr_r, ""
                if reason_r:
                    completeness_err = reason_r
                _clear_job_dir(job_dir)
            elif stderr_r:
                err_text = stderr_r
        return False, err_text, completeness_err

    # Tier 1: 16 connections (8 concurrent fragments for HLS manifests)
    is_manifest_target = (urllib.parse.urlparse(target_url).path or "").lower().endswith((".m3u8", ".m3u", ".mpd"))
    cmd = build_ytdlp_cmd(
        target_url, job_dir, out_tmpl, target_height, user_agent, referer, cookies,
        use_aria2=True, impersonate=impersonate, aria2_conns=16,
        concurrent_fragments=(8 if is_manifest_target else None),
    )
    used_downloader = "--downloader" in cmd
    dl_stats: Dict[str, Any] = {}
    ret, stderr = run_process_with_heartbeat(
        cmd, job_id, initial_phase_detail,
        timeout_sec=timeout_sec, watch_dir=job_dir, stats_out=dl_stats
    )
    combined_stderr = stderr or ""
    maybe_report_host_cooldown(root_host, stderr)
    if ret == 0:
        return _verify_or_retry_single(cmd, stderr, dl_stats)

    # Tier 2: Step down 8 -> 4 -> 1 only when aria2c ran and yt-dlp did not fail before download
    if ret != 0 and used_downloader and not _is_non_downloader_ytdlp_error(stderr):
        fast_connect_fail = _is_zero_byte_connect_timeout(stderr, dl_stats, job_dir)
        step_tiers = (
            (1, False, "retry_single_connection", "CDN timed out — trying standard connection...", "Downloading via yt-dlp (standard connection)..."),
        ) if fast_connect_fail else (
            (8, True, "retry_8_connections", "Retrying with 8 connections...", "Downloading via yt-dlp (8 connections)..."),
            (4, True, "retry_4_connections", "Retrying with 4 connections...", "Downloading via yt-dlp (4 connections)..."),
            (1, False, "retry_single_connection", "Retrying with standard connection...", "Downloading via yt-dlp (standard connection)..."),
        )
        for tier_idx, (conns, use_a2, state_tag, detail_msg, proc_msg) in enumerate(step_tiers):
            if ret == 0 or _is_non_downloader_ytdlp_error(stderr):
                break
            if _is_transient_rate_limit(stderr):
                backoff_s = min(12, 4 * (tier_idx + 1))
                call_api(f"/internal/update/{job_id}", {
                    "phase_detail": f"Rate limited — backing off {backoff_s}s..."
                })
                time.sleep(backoff_s)
            _clear_job_dir(job_dir)
            log_state(job_id, state_tag)
            call_api(f"/internal/update/{job_id}", {
                "progress": 0.0,
                "downloaded_bytes": 0,
                "total_bytes": 0,
                "speed_text": "",
                "phase_detail": detail_msg
            })
            cmd = build_ytdlp_cmd(
                target_url, job_dir, out_tmpl, target_height, user_agent, referer, cookies,
                use_aria2=use_a2, impersonate=impersonate, aria2_conns=conns,
                retries_override=(3 if fast_connect_fail else None),
                socket_timeout_override=(15 if fast_connect_fail else None),
            )
            dl_stats = {}
            ret, stderr = run_process_with_heartbeat(
                cmd, job_id, proc_msg,
                timeout_sec=timeout_sec, watch_dir=job_dir, stats_out=dl_stats
            )
            if stderr and stderr != combined_stderr:
                combined_stderr = f"{combined_stderr}\n{stderr}".strip() if combined_stderr else stderr
            maybe_report_host_cooldown(root_host, stderr)
            if ret == 0:
                return _verify_or_retry_single(cmd, stderr, dl_stats)
            if _is_zero_byte_connect_timeout(stderr, dl_stats, job_dir):
                break

    # Tier 2b: HLS manifest step-down + --continue resume ladder (8 -> 4 -> 1)
    if (
        ret != 0
        and is_manifest_target
        and not _is_non_downloader_ytdlp_error(stderr)
        and not _is_zero_byte_connect_timeout(stderr, dl_stats, job_dir)
    ):
        hls_tiers = (
            (4, "retry_hls_4_frags", "Retrying HLS stream (4 fragments)...", "Downloading HLS stream (4 fragments)..."),
            (1, "retry_hls_1_frag", "Retrying HLS stream (single fragment)...", "Downloading HLS stream (single fragment)..."),
        )
        for tier_idx, (frag_c, state_tag, detail_msg, proc_msg) in enumerate(hls_tiers):
            if ret == 0 or _is_non_downloader_ytdlp_error(stderr):
                break
            err_low = (stderr or "").lower()
            if _is_transient_rate_limit(stderr) or any(
                tok in err_low
                for tok in ("process stalled", "http error 429", "http error 503", "503 service", "too many requests")
            ):
                backoff_s = min(10, 4 * (tier_idx + 1))
                call_api(f"/internal/update/{job_id}", {
                    "phase_detail": f"HLS transient error — backing off {backoff_s}s..."
                })
                time.sleep(backoff_s)
            # Clear only if job_dir contains nothing but tiny error responses; otherwise preserve .part/.ytdl for --continue
            try:
                cur_files = [f for f in pathlib.Path(job_dir).rglob("*") if f.is_file()]
                if cur_files and all(f.stat().st_size < 1024 for f in cur_files):
                    _clear_job_dir(job_dir)
            except Exception:
                pass
            log_state(job_id, state_tag)
            call_api(f"/internal/update/{job_id}", {
                "speed_text": "",
                "phase_detail": detail_msg
            })
            cmd = build_ytdlp_cmd(
                target_url, job_dir, out_tmpl, target_height, user_agent, referer, cookies,
                use_aria2=False, impersonate=impersonate,
                concurrent_fragments=frag_c, continue_partial=True,
                retries_override=15, socket_timeout_override=25,
            )
            dl_stats = {}
            ret, stderr = run_process_with_heartbeat(
                cmd, job_id, proc_msg,
                timeout_sec=timeout_sec, watch_dir=job_dir, stats_out=dl_stats
            )
            if stderr and stderr != combined_stderr:
                combined_stderr = f"{combined_stderr}\n{stderr}".strip() if combined_stderr else stderr
            maybe_report_host_cooldown(root_host, stderr)
            if ret == 0:
                return _verify_or_retry_single(cmd, stderr, dl_stats)
            if _is_zero_byte_connect_timeout(stderr, dl_stats, job_dir):
                break

    # Tier 3: Retry once with allow-unsafe-ext only for clean alphanumeric unusual extensions
    if ret != 0 and _should_retry_unsafe_ext(stderr) and "--compat-options" not in cmd:
        _clear_job_dir(job_dir)
        log_state(job_id, "retry_allow_unsafe_ext")
        cmd = build_ytdlp_cmd(
            target_url, job_dir, out_tmpl, target_height, user_agent, referer, cookies,
            use_aria2=False, impersonate=impersonate, allow_unsafe_ext=True
        )
        dl_stats = {}
        ret, stderr = run_process_with_heartbeat(
            cmd, job_id, "Retrying unusual extension stream...",
            timeout_sec=timeout_sec, watch_dir=job_dir, stats_out=dl_stats
        )
        if stderr and stderr != combined_stderr:
            combined_stderr = f"{combined_stderr}\n{stderr}".strip() if combined_stderr else stderr
        maybe_report_host_cooldown(root_host, stderr)
        if ret == 0:
            return _verify_or_retry_single(cmd, stderr, dl_stats)

    return False, (stderr if stderr else combined_stderr), completeness_err


def _infer_media_height_and_fps(text: str) -> Tuple[int, int]:
    if not text:
        return 0, 0
    low = text.lower()
    fps = 60 if re.search(r'(?:p60|60fps|60p)(?![a-z0-9])', low) else 0
    if re.search(r'(?<![a-z0-9])4k(?![a-z0-9])', low):
        return 2160, fps
    m_p = re.search(r'(?<![a-z0-9])(2160|1440|1080|720|540|480|360|240)p(?:\d{2})?(?![a-z0-9])', low)
    if m_p:
        return int(m_p.group(1)), fps
    m_wh = re.search(r'(?<![a-z0-9])(\d{3,4})x(\d{3,4})(?![a-z0-9])', low)
    if m_wh:
        w, h = int(m_wh.group(1)), int(m_wh.group(2))
        short_side, long_side = min(w, h), max(w, h)
        if 240 <= long_side <= 7680 and 144 <= short_side <= 2160:
            return short_side, fps
    m_seg = re.search(r'(?<![a-z0-9])(2160|1440|1080|720|540|480|360|240)(?![a-z0-9])', low)
    if m_seg:
        return int(m_seg.group(1)), fps
    return 0, fps


def _rank_media_candidate_key(height: int, url: str, eff_target: int, fps: int = 0) -> Tuple[int, int, int, int, int, int]:
    u_low = url.lower()
    if ".m3u8" in u_low:
        fmt_score = 3 if "master" in u_low else 2
    elif ".mp4" in u_low:
        fmt_score = 2
    elif ".mpd" in u_low or ".webm" in u_low or ".mkv" in u_low:
        fmt_score = 1
    else:
        fmt_score = 0
    non_av1 = 0 if ("-av1." in u_low or "_av1." in u_low) else 1
    signed_score = 1 if any(tok in u_low for tok in ("acctoken=", "token=", "sig=", "rnd=", "cv=", "hash=", "expires=")) else 0
    if 0 < height <= eff_target:
        return (0, -height, -signed_score, -fmt_score, -non_av1, -fps)
    if height > eff_target:
        return (1, height, -signed_score, -fmt_score, -non_av1, -fps)
    return (2, -signed_score, -fmt_score, -non_av1, -fps, 0)


_JUNK_EMBED_HOST_TOKENS = (
    "hcaptcha.com", "recaptcha.net", "google.com/recaptcha", "challenges.cloudflare.com",
    "chaturbate.com", "dreamserve.dev", "vesexihutunujo", "bingebang.domains",
    "doubleclick", "googlesyndication", "exoclick", "juicyads",
    "tsyndicate", "trafficjunky", "adtng", "popads", "adsterra",
    "popcash", "propellerads", "hilltopads", "clickadu", "monetag", "admaven",
    "addtoany.com", "sharethis.com", "addthis.com", "disqus.com",
    "platform.twitter.com", "twitter.com/widgets", "connect.facebook.net",
    "facebook.com/plugins", "googletagmanager", "google-analytics"
)


def _is_junk_embed_url(url_str: str) -> bool:
    if not url_str or not isinstance(url_str, str):
        return True
    low = url_str.strip().lower()
    if not low.startswith(("http://", "https://")):
        return True
    try:
        host = (urllib.parse.urlparse(low).hostname or "").lower()
    except Exception:
        return True
    if not host:
        return True
    return any(tok in host or tok in low for tok in _JUNK_EMBED_HOST_TOKENS)


def extract_media_urls_from_html(
    html: str,
    base_url: str,
    target_height: int = 1080
) -> List[Tuple[int, str]]:
    if not html:
        return []
    eff_target = target_height if (target_height and target_height > 0) else 1080
    clean_html = html
    for _ in range(3):
        prev = clean_html
        clean_html = (
            clean_html
            .replace("\\u002f", "/").replace("\\u002F", "/")
            .replace("\\u0022", '"').replace("\\u0027", "'")
            .replace("\\x2f", "/").replace("\\x2F", "/")
            .replace("\\x22", '"').replace("\\x27", "'")
            .replace("&quot;", '"').replace("&#34;", '"').replace("&#x22;", '"')
            .replace("&#39;", "'").replace("&#x27;", "'").replace("&amp;", "&")
        )
        clean_html = re.sub(r'\\+(["\'/])', r'\1', clean_html)
        if clean_html == prev:
            break

    ad_hosts = (
        "doubleclick", "googlesyndication", "exoclick", "juicyads",
        "tsyndicate", "trafficjunky", "adtng", "popads", "adsterra",
        "popcash", "propellerads", "hilltopads", "clickadu", "monetag", "admaven",
        "vesexihutunujo", "chaturbate", "dreamserve", "hcaptcha", "recaptcha"
    )
    junk_tokens = (
        "preview", "thumb", "sprite", "poster", "storyboard",
        "teaser", "trailer", "avatar", "banner", "/vast", "vast?", "preroll", "ad_video",
        "upgrade=true", ".vtt", ".jpg", ".jpeg", ".png", ".webp", ".gif"
    )

    raw_items: List[Tuple[str, str]] = []

    # 0. KVS / kt_player inline config pairs: video_url / video_alt_urlN + video_*_text
    kvs_urls: Dict[str, str] = {}
    kvs_texts: Dict[str, str] = {}
    for m in re.finditer(r"""\b(video_(?:alt_)?url\d*)(_text)?\s*[:=]\s*['"]([^'"]+)['"]""", clean_html, re.IGNORECASE):
        key_base = m.group(1).lower()
        is_text = bool(m.group(2))
        val = m.group(3).strip()
        if is_text:
            kvs_texts[key_base] = val
        elif (
            val.startswith(("http://", "https://", "//", "/"))
            or "get_stream/" in val.lower()
            or "get_file/" in val.lower()
            or any(ext in val.lower() for ext in (".mp4", ".m3u8", ".mpd"))
        ):
            kvs_urls[key_base] = val
    for k_base, k_url in kvs_urls.items():
        k_low = k_url.lower()
        # Skip non-media upsell links (e.g. ?upgrade=true)
        if not (
            "/get_file/" in k_low
            or "get_stream/" in k_low
            or any(ext in k_low for ext in (".mp4", ".m3u8", ".mpd", ".webm", ".mkv", ".mov"))
        ):
            continue
        raw_items.append((k_url, kvs_texts.get(k_base, "")))

    # 1. <source ... src="..." ...> (quoted or unquoted src)
    for m in re.finditer(r'<source\b([^>]+)>', clean_html, re.IGNORECASE):
        attrs = m.group(1)
        m_src = re.search(r'\bsrc\s*=\s*(?:["\']([^"\']+)["\']|([^\s>"\']+))', attrs, re.IGNORECASE)
        if not m_src:
            continue
        src_val = (m_src.group(1) or m_src.group(2) or "").strip()
        if not src_val:
            continue
        hint_parts: List[str] = []
        for attr_name in ("label", "res", "title", "size", "data-res", "data-quality"):
            m_attr = re.search(rf'\b{attr_name}\s*=\s*(?:["\']([^"\']+)["\']|([^\s>"\']+))', attrs, re.IGNORECASE)
            if m_attr:
                val = (m_attr.group(1) or m_attr.group(2) or "").strip()
                if val:
                    hint_parts.append(val)
        raw_items.append((src_val, " ".join(hint_parts)))

    # 2. <video ... src="..."> (quoted or unquoted src)
    for m in re.finditer(r'<video\b([^>]+)>', clean_html, re.IGNORECASE):
        attrs = m.group(1)
        m_src = re.search(r'\bsrc\s*=\s*(?:["\']([^"\']+)["\']|([^\s>"\']+))', attrs, re.IGNORECASE)
        if not m_src:
            continue
        src_val = (m_src.group(1) or m_src.group(2) or "").strip()
        if not src_val:
            continue
        hint_parts = []
        for attr_name in ("label", "res", "title", "size", "data-res"):
            m_attr = re.search(rf'\b{attr_name}\s*=\s*(?:["\']([^"\']+)["\']|([^\s>"\']+))', attrs, re.IGNORECASE)
            if m_attr:
                val = (m_attr.group(1) or m_attr.group(2) or "").strip()
                if val:
                    hint_parts.append(val)
        raw_items.append((src_val, " ".join(hint_parts)))

    # 3. Quoted direct media URLs inside inline player scripts (absolute & root-relative)
    for m in re.finditer(
        r'''["']((?:https?:)?//[^"'<>\s]+?\.(?:m3u8|mpd|mp4|webm|mkv|mov)(?:[?/#][^"'<>\s]*)?)["']''',
        clean_html,
        re.IGNORECASE,
    ):
        raw_items.append((m.group(1), ""))

    # 3b. Direct download anchors (/dload/, /get_file/, /get_video/) including relative hrefs
    for m in re.finditer(
        r'''<a\b[^>]+href\s*=\s*["']([^"'<>\s]*(?:/dload/|/get_file/|/get_video/)[^"'<>\s]*)["']''',
        clean_html,
        re.IGNORECASE,
    ):
        raw_items.append((m.group(1), ""))

    # 3c. Root-relative quoted direct media paths
    for m in re.finditer(
        r'''["'](/[^"'<>\s]+?\.(?:m3u8|mpd|mp4|webm|mkv|mov)(?:[?/#][^"'<>\s]*)?)["']''',
        clean_html,
        re.IGNORECASE,
    ):
        raw_items.append((m.group(1), ""))

    # 3d. Relative KVS get_stream/ paths (e.g. real4kporn.com: "get_stream/10561-2160.mp4?md5=...")
    for m in re.finditer(
        r'''["']((?:\./|/)?get_stream/[^"'<>\s]+?\.(?:mp4|m3u8|webm)(?:[?/#][^"'<>\s]*)?)["']''',
        clean_html,
        re.IGNORECASE,
    ):
        raw_items.append((m.group(1), ""))

    best_by_url: Dict[str, Tuple[int, int]] = {}
    for raw_u, hint in raw_items:
        u_trimmed = raw_u.strip().rstrip("\\\"'")
        if not u_trimmed or u_trimmed.startswith(("data:", "blob:", "javascript:")):
            continue
        abs_u = urllib.parse.urljoin(base_url or "", u_trimmed).strip().rstrip("\\\"'")
        if not abs_u.startswith(("http://", "https://")):
            continue
        try:
            p = urllib.parse.urlparse(abs_u)
        except Exception:
            continue
        host_low = (p.hostname or "").lower()
        if not host_low or any(ad in host_low for ad in ad_hosts):
            continue
        # Eporner /dload/ links redirect 302 -> /login/ without an account; use native HTTPS /xhr/video/ instead
        if "eporner.com" in host_low and "/dload/" in (p.path or "").lower():
            continue
        pq_low = f"{p.path or ''}?{p.query or ''}".lower()
        if any(jt in pq_low for jt in junk_tokens):
            continue
        if not is_ssrf_safe_url(abs_u):
            continue

        h_hint, fps_hint = _infer_media_height_and_fps(hint)
        h_url, fps_url = _infer_media_height_and_fps(abs_u)
        height = h_hint if h_hint > 0 else h_url
        fps = max(fps_hint, fps_url)

        prev = best_by_url.get(abs_u)
        if prev is None or (height, fps) > prev:
            best_by_url[abs_u] = (height, fps)

    ranked = sorted(
        [(h, fps, u) for u, (h, fps) in best_by_url.items()],
        key=lambda item: _rank_media_candidate_key(item[0], item[2], eff_target, item[1])
    )
    return [(h, u) for h, _fps, u in ranked]


def _is_stream_proxy_url(url: str) -> bool:
    if not url:
        return False
    try:
        path_low = (urllib.parse.urlparse(url).path or "").lower()
    except Exception:
        return False
    if any(tok in path_low for tok in ("/get_stream/", "/get_file/", "/get_video/", "remote_control.php")):
        return True
    return path_low.endswith(".php")


def _unwrap_stream_proxy_url(
    url: str,
    referer: str = "",
    cookies: Optional[str] = None,
    user_agent: Optional[str] = None,
) -> Tuple[str, str, str]:
    if not url or not is_ssrf_safe_url(url):
        return ("unknown", url, "")

    req_headers: Dict[str, str] = {
        "Range": "bytes=0-0",
        "Accept": "*/*",
        "Sec-Fetch-Dest": "video",
        "Sec-Fetch-Mode": "no-cors",
        "Sec-Fetch-Site": "same-origin",
    }
    if referer:
        req_headers["Referer"] = referer
    if cookies:
        req_headers["Cookie"] = cookies

    class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None

    for attempt in range(2):
        status = 0
        location = ""
        ct_hdr = ""
        body_bytes = b""
        fetched = False

        try:
            from curl_cffi import requests as cffi_requests  # type: ignore
            resp = None
            try:
                resp = cffi_requests.get(
                    url,
                    headers=req_headers,
                    impersonate="chrome",
                    timeout=15,
                    allow_redirects=False,
                    stream=True,
                )
                fetched = True
                status = int(getattr(resp, "status_code", 0) or 0)
                hdrs = getattr(resp, "headers", None) or {}
                location = str(hdrs.get("location") or hdrs.get("Location") or "")
                ct_hdr = str(hdrs.get("content-type") or hdrs.get("Content-Type") or "")
                ct_low_tmp = ct_hdr.split(";", 1)[0].strip().lower()
                if status in (200, 206) and ct_low_tmp in ("text/html", "text/plain", ""):
                    buf = bytearray()
                    for chunk in resp.iter_content(chunk_size=256):
                        if not chunk:
                            continue
                        rem = 512 - len(buf)
                        if rem <= 0:
                            break
                        buf.extend(chunk[:rem])
                        if len(buf) >= 512:
                            break
                    body_bytes = bytes(buf)
            finally:
                if resp is not None:
                    try:
                        resp.close()
                    except Exception:
                        pass
        except ImportError:
            fetched = False
        except Exception:
            fetched = False

        if not fetched:
            ua = (
                user_agent
                if (user_agent and "Mozilla" in user_agent and "Mobile" not in user_agent)
                else "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
            )
            u_headers = dict(req_headers)
            u_headers["User-Agent"] = ua
            opener = urllib.request.build_opener(_NoRedirectHandler())
            req = urllib.request.Request(url, headers=u_headers)
            try:
                with opener.open(req, timeout=15) as resp:
                    status = int(getattr(resp, "status", 200) or 200)
                    location = resp.headers.get("Location") or ""
                    ct_hdr = resp.headers.get("Content-Type") or ""
                    ct_low_tmp = ct_hdr.split(";", 1)[0].strip().lower()
                    if status in (200, 206) and ct_low_tmp in ("text/html", "text/plain", ""):
                        body_bytes = resp.read(512)
            except urllib.error.HTTPError as he:
                status = int(getattr(he, "code", 0) or 0)
                location = (he.headers.get("Location") if getattr(he, "headers", None) else "") or ""
                ct_hdr = (he.headers.get("Content-Type") if getattr(he, "headers", None) else "") or ""
                try:
                    ct_low_tmp = ct_hdr.split(";", 1)[0].strip().lower()
                    if status in (200, 206) and ct_low_tmp in ("text/html", "text/plain", ""):
                        body_bytes = he.read(512)
                except Exception:
                    pass
            except Exception:
                status = 0

        if status in (0, 520, 502, 503, 504) and attempt == 0:
            time.sleep(1.5)
            continue

        if status in (301, 302, 303, 307, 308) and location:
            loc_url = urllib.parse.urljoin(url, location.strip())
            if not loc_url.startswith(("http://", "https://")) or not is_ssrf_safe_url(loc_url):
                return ("unknown", url, "")
            loc_path_low = (urllib.parse.urlparse(loc_url).path or "").lower()
            if any(bad in loc_path_low for bad in ("/login", "/signin", "/register", "/404", "/error")):
                return ("rejected", "", "Redirected to login/error page")
            return ("redirect", loc_url, "")

        ct_low = ct_hdr.split(";", 1)[0].strip().lower()
        if status in (200, 206):
            if any(tok in ct_low for tok in ("video/", "application/octet-stream", "audio/", "mpegurl", "mp2t")):
                return ("direct", url, "")
            if ct_low in ("text/html", "text/plain", ""):
                body_text = body_bytes.decode("utf-8", errors="replace").strip()
                if len(body_bytes) <= 256 and (not body_text or "error" in body_text.lower()):
                    return ("dead", "", "Video unavailable on host (upstream server returned 'error')")
            return ("unknown", url, "")

        if status in (403, 404, 410):
            return ("rejected", "", f"HTTP {status}")

        return ("unknown", url, "")

    return ("unknown", url, "")


def _aes256_cbc_decrypt(ct_bytes: bytes, key: bytes, iv: bytes) -> bytes:
    """Zero-dependency AES-256-CBC decryption with PKCS#7 unpadding (never logs key/iv/plaintext)."""
    if not ct_bytes or len(key) != 32 or len(iv) != 16:
        raise ValueError("Invalid AES-256-CBC parameters")

    # 1. cryptography (if installed)
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes  # type: ignore
        cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
        dec = cipher.decryptor()
        pt = dec.update(ct_bytes) + dec.finalize()
        if not pt:
            raise ValueError("Empty plaintext")
        pad = pt[-1]
        if pad < 1 or pad > 16 or pt[-pad:] != bytes([pad]) * pad:
            raise ValueError("Invalid PKCS#7 padding")
        return pt[:-pad]
    except ImportError:
        pass

    # 2. PyCryptodome (if installed)
    try:
        from Crypto.Cipher import AES  # type: ignore
        cipher = AES.new(key, AES.MODE_CBC, iv)
        pt = cipher.decrypt(ct_bytes)
        if not pt:
            raise ValueError("Empty plaintext")
        pad = pt[-1]
        if pad < 1 or pad > 16 or pt[-pad:] != bytes([pad]) * pad:
            raise ValueError("Invalid PKCS#7 padding")
        return pt[:-pad]
    except ImportError:
        pass

    # 3. openssl CLI (pre-installed on Ubuntu/macOS runners)
    openssl_bin = shutil.which("openssl")
    if openssl_bin:
        try:
            proc = subprocess.run(
                [openssl_bin, "enc", "-d", "-aes-256-cbc", "-K", key.hex(), "-iv", iv.hex()],
                input=ct_bytes,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=10,
            )
            if proc.returncode == 0 and proc.stdout:
                return proc.stdout
        except Exception:
            pass

    # 4. Node.js crypto fallback (pass payload via stdin so nothing leaks in argv)
    node_bin = shutil.which("node")
    if node_bin:
        payload = json.dumps({
            "k": key.hex(),
            "iv": iv.hex(),
            "ct": base64.b64encode(ct_bytes).decode("ascii"),
        }).encode("utf-8")
        js = (
            "const c=require('crypto'),fs=require('fs');"
            "const d=JSON.parse(fs.readFileSync(0,'utf8'));"
            "const dec=c.createDecipheriv('aes-256-cbc',Buffer.from(d.k,'hex'),Buffer.from(d.iv,'hex'));"
            "process.stdout.write(Buffer.concat([dec.update(Buffer.from(d.ct,'base64')),dec.final()]));"
        )
        proc = subprocess.run(
            [node_bin, "-e", js],
            input=payload,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=10,
        )
        if proc.returncode == 0 and proc.stdout:
            return proc.stdout

    raise RuntimeError("No AES-256-CBC backend available")


def _extract_generate_mp4_streams(
    html_text: str,
    page_url: str,
    target_height: int = 1080,
) -> Tuple[List[str], str]:
    """Decode KVS generate_mp4(...) payloads directly into ranked okcdn.ru MP4 URLs."""
    try:
        if not html_text or "generate_mp4" not in html_text:
            return ([], "")
        m = re.search(
            r"generate_mp4\(\s*['\"]([^'\"]+)['\"]\s*,\s*['\"]([^'\"]+)['\"]\s*,\s*['\"]([^'\"]+)['\"]\s*,\s*['\"]([^'\"]+)['\"]\s*\)",
            html_text,
            re.IGNORECASE,
        )
        if not m:
            return ([], "")

        blob_b64, passphrase, ok_vid, _site_vid = m.groups()
        meta = json.loads(base64.b64decode(blob_b64).decode("utf-8"))
        salt_hex = str(meta.get("salt") or "")
        iv_hex = str(meta.get("iv") or "")
        ct_b64 = str(meta.get("ciphertext") or "")
        iters = int(meta.get("iterations") or 999)
        if iters <= 0:
            iters = 999
        if not salt_hex or not iv_hex or not ct_b64:
            return ([], "")

        key = hashlib.pbkdf2_hmac(
            "sha512",
            passphrase.encode("utf-8"),
            bytes.fromhex(salt_hex),
            iters,
            dklen=32,
        )
        session_key = _aes256_cbc_decrypt(
            base64.b64decode(ct_b64),
            key,
            bytes.fromhex(iv_hex),
        ).decode("utf-8", errors="strict").strip()
        if not session_key or not ok_vid:
            return ([], "")

        api_url = (
            "https://api.ok.ru/fb.do?application_key=CBAFJIICABABABABA"
            "&fields=video.url_tiny%2Cvideo.url_low%2Cvideo.url_high%2Cvideo.url_medium%2Cvideo.url_quadhd%2Cvideo.url_mobile%2Cvideo.url_ultrahd%2Cvideo.url_fullhd%2C"
            f"&method=video.get&session_key={urllib.parse.quote(session_key, safe='')}&vids={urllib.parse.quote(ok_vid, safe='')}"
        )
        if not is_ssrf_safe_url(api_url):
            return ([], "")

        req_headers = {
            "Accept": "application/json, text/plain, */*",
            "Referer": page_url or "",
        }
        raw_body = ""
        for attempt in range(2):
            status_code = 0
            fetched = False
            try:
                from curl_cffi import requests as cffi_requests  # type: ignore
                resp = None
                try:
                    resp = cffi_requests.get(
                        api_url,
                        headers=req_headers,
                        impersonate="chrome",
                        timeout=15,
                    )
                    fetched = True
                    status_code = int(getattr(resp, "status_code", 0) or 0)
                    raw_body = resp.text or ""
                finally:
                    if resp is not None:
                        try:
                            resp.close()
                        except Exception:
                            pass
            except ImportError:
                fetched = False
            except Exception:
                fetched = False

            if not fetched:
                u_headers = dict(req_headers)
                u_headers["User-Agent"] = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
                try:
                    req = urllib.request.Request(api_url, headers=u_headers)
                    with urllib.request.urlopen(req, timeout=15) as resp:
                        status_code = int(getattr(resp, "status", 200) or 200)
                        raw_body = resp.read(512 * 1024).decode("utf-8", errors="replace")
                except urllib.error.HTTPError as he:
                    status_code = int(getattr(he, "code", 0) or 0)
                    raw_body = ""
                except Exception:
                    status_code = 0
                    raw_body = ""

            if status_code in (0, 502, 503, 504, 520) and attempt == 0:
                time.sleep(1.0)
                continue
            if status_code == 200 and raw_body:
                break
            return ([], "")

        data = json.loads(raw_body)
        if not isinstance(data, dict):
            return ([], "")
        videos = data.get("videos")
        if not isinstance(videos, list):
            return ([], "")
        if len(videos) == 0 or not isinstance(videos[0], dict):
            return ([], "Video unavailable on host (removed from upstream server)")

        height_map = {
            "url_ultrahd": 2160,
            "url_quadhd": 1440,
            "url_fullhd": 1080,
            "url_high": 720,
            "url_medium": 480,
            "url_low": 360,
            "url_tiny": 240,
            "url_mobile": 144,
        }
        eff_target = target_height if (target_height and target_height > 0) else 1080
        cands: List[Tuple[int, str]] = []
        v0 = videos[0]
        for field, h_val in height_map.items():
            u_val = str(v0.get(field) or "").strip()
            if u_val.startswith(("http://", "https://")) and is_ssrf_safe_url(u_val):
                cands.append((h_val, u_val))

        if not cands:
            return ([], "Video unavailable on host (removed from upstream server)")

        cands.sort(key=lambda item: _rank_media_candidate_key(item[0], item[1], eff_target, 0))
        ordered_urls: List[str] = []
        for _h, u_val in cands:
            if u_val not in ordered_urls:
                ordered_urls.append(u_val)
        return (ordered_urls[:4], "")
    except Exception:
        return ([], "")


def resolve_media_from_page_http(
    target_url: str,
    referer: Optional[str] = None,
    cookies: Optional[str] = None,
    user_agent: Optional[str] = None,
    target_height: int = 1080,
    exclude_url: str = "",
) -> Optional[Dict[str, Any]]:
    if not target_url or not is_ssrf_safe_url(target_url):
        return None

    max_bytes = 1024 * 1024  # 1 MiB cap
    sanitized_cookies = strip_ip_bound_waf_cookies(cookies) or None
    base_headers: Dict[str, str] = {
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
        "Referer": referer or target_url,
    }

    def _is_text_like_ct(ct_val: str) -> bool:
        low = (ct_val or "").split(";", 1)[0].strip().lower()
        if not low:
            return True
        return (
            low.startswith("text/")
            or "application/xhtml" in low
            or "application/javascript" in low
            or "application/x-javascript" in low
            or "application/json" in low
        )

    def _looks_like_waf_challenge(text: str) -> bool:
        if not text:
            return False
        low = text[:32768].lower()
        return (
            "bunny_shield" in low
            or "bunny-shield" in low
            or "establishing a secure connection" in low
            or "cf-challenge" in low
            or "just a moment..." in low
            or "challenge-platform" in low
        )

    def _merge_cookies(base_cookie_str: Optional[str], extra_pairs: List[Tuple[str, str]]) -> str:
        jar: Dict[str, str] = {}
        if base_cookie_str:
            for part in base_cookie_str.split(";"):
                if "=" in part:
                    k, v = part.strip().split("=", 1)
                    if k.strip():
                        jar[k.strip()] = v.strip()
        for k, v in extra_pairs:
            if k and k.strip():
                jar[k.strip()] = (v or "").strip()
        return "; ".join(f"{k}={v}" for k, v in jar.items())

    def _fetch_once(cookie_hdr: Optional[str], url_override: Optional[str] = None, referer_override: Optional[str] = None) -> Tuple[int, str, str, List[Tuple[str, str]]]:
        fetch_url = url_override or target_url
        req_headers = dict(base_headers)
        if referer_override:
            req_headers["Referer"] = referer_override
        if cookie_hdr:
            req_headers["Cookie"] = cookie_hdr
        html_out = ""
        f_url = fetch_url
        r_cookies: List[Tuple[str, str]] = []
        status_code = 0
        fetched = False

        try:
            from curl_cffi import requests as cffi_requests  # type: ignore
            resp = None
            try:
                resp = cffi_requests.get(
                    fetch_url,
                    headers=req_headers,
                    impersonate="chrome",
                    timeout=20,
                    allow_redirects=True,
                    stream=True,
                )
                fetched = True
                status_code = int(getattr(resp, "status_code", 200) or 200)
                f_url = str(getattr(resp, "url", None) or fetch_url)
                if not is_ssrf_safe_url(f_url):
                    return (0, "", "", [])
                ct_hdr = resp.headers.get("content-type", "") if getattr(resp, "headers", None) else ""
                if status_code not in (401, 403) and not _is_text_like_ct(ct_hdr):
                    return (status_code, f_url, "", [])
                buf = bytearray()
                for chunk in resp.iter_content(chunk_size=32768):
                    if not chunk:
                        continue
                    remaining = max_bytes - len(buf)
                    if remaining <= 0:
                        break
                    buf.extend(chunk[:remaining])
                    if len(buf) >= max_bytes:
                        break
                html_out = buf.decode("utf-8", errors="replace")
                try:
                    if getattr(resp, "cookies", None):
                        for ck_k, ck_v in resp.cookies.items():
                            r_cookies.append((str(ck_k), str(ck_v)))
                except Exception:
                    pass
            finally:
                if resp is not None:
                    try:
                        resp.close()
                    except Exception:
                        pass
        except ImportError:
            fetched = False
        except Exception:
            fetched = False

        if not fetched:
            ua = (
                user_agent
                if (user_agent and "Mozilla" in user_agent and "Mobile" not in user_agent)
                else "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
            )
            urllib_headers = dict(req_headers)
            urllib_headers["User-Agent"] = ua
            try:
                req = urllib.request.Request(fetch_url, headers=urllib_headers)
                with urllib.request.urlopen(req, timeout=20) as resp:
                    status_code = int(getattr(resp, "status", 200) or 200)
                    f_url = resp.geturl() or fetch_url
                    if not is_ssrf_safe_url(f_url):
                        return (0, "", "", [])
                    ct_hdr = resp.headers.get("Content-Type", "")
                    if not _is_text_like_ct(ct_hdr):
                        return (status_code, f_url, "", [])
                    raw_bytes = resp.read(max_bytes)
                    html_out = raw_bytes.decode("utf-8", errors="replace")
                    try:
                        for sc in resp.headers.get_all("Set-Cookie") or []:
                            first_part = sc.split(";", 1)[0].strip()
                            if "=" in first_part:
                                ck_k, ck_v = first_part.split("=", 1)
                                r_cookies.append((ck_k.strip(), ck_v.strip()))
                    except Exception:
                        pass
            except urllib.error.HTTPError as he:
                return (int(getattr(he, "code", 0) or 0), fetch_url, "", [])
            except Exception:
                return (0, "", "", [])

        return (status_code, f_url, html_out, r_cookies)

    attempts: List[Optional[str]] = [sanitized_cookies, None] if sanitized_cookies else [None]
    ranked: List[Tuple[int, str]] = []
    final_url = target_url
    used_cookie_base: Optional[str] = None
    resp_cookie_pairs: List[Tuple[str, str]] = []

    for attempt_cookies in attempts:
        status_code, f_url, html_text, r_cookies = _fetch_once(attempt_cookies)
        if status_code in (0, 520, 502, 503, 504) or (status_code == 200 and not html_text):
            time.sleep(1.5)
            status_code, f_url, html_text, r_cookies = _fetch_once(attempt_cookies)
        if not f_url or not is_ssrf_safe_url(f_url):
            continue
        if status_code in (401, 403) or _looks_like_waf_challenge(html_text):
            continue
        if not html_text:
            continue
        gen_urls, gen_err = _extract_generate_mp4_streams(html_text, f_url, target_height=target_height)
        if gen_urls:
            merged_cookies = _merge_cookies(attempt_cookies, r_cookies)
            return {
                "urls": gen_urls[:3],
                "referer": f_url,
                "cookies": merged_cookies,
            }
        if gen_err:
            merged_cookies = _merge_cookies(attempt_cookies, r_cookies)
            return {
                "urls": [],
                "referer": f_url,
                "cookies": merged_cookies,
                "upstream_error": gen_err,
            }
        cand_ranked = extract_media_urls_from_html(html_text, f_url, target_height=target_height)
        if cand_ranked:
            ranked = cand_ranked
            final_url = f_url
            used_cookie_base = attempt_cookies
            resp_cookie_pairs = r_cookies
            break

        # Unwrap up to 2 non-junk player <iframe> embeds (e.g. real4kporn.com/embed/<id>) over HTTP before Playwright
        outer_root = extract_root_host(f_url)
        embed_candidates: List[str] = []
        seen_emb = set()
        for m_ifr in re.finditer(r'<iframe\b[^>]+src\s*=\s*(?:["\']([^"\']+)["\']|([^\s>"\']+))', html_text, re.IGNORECASE):
            raw_src = (m_ifr.group(1) or m_ifr.group(2) or "").strip()
            if not raw_src or raw_src.startswith(("data:", "about:", "javascript:")):
                continue
            emb_u = urllib.parse.urljoin(f_url, raw_src).strip()
            if emb_u in seen_emb or _is_junk_embed_url(emb_u) or not is_ssrf_safe_url(emb_u):
                continue
            seen_emb.add(emb_u)
            embed_candidates.append(emb_u)

        embed_candidates.sort(key=lambda u: (0 if extract_root_host(u) == outer_root else 1, 0 if "/embed" in u.lower() else 1))
        for emb_u in embed_candidates[:2]:
            emb_cookies = _merge_cookies(attempt_cookies, r_cookies) or None
            e_status, e_url, e_html, e_cookies = _fetch_once(emb_cookies, url_override=emb_u, referer_override=f_url)
            if e_status in (0, 520, 502, 503, 504):
                time.sleep(1.5)
                e_status, e_url, e_html, e_cookies = _fetch_once(emb_cookies, url_override=emb_u, referer_override=f_url)
            if not e_url or not e_html or e_status in (401, 403) or _looks_like_waf_challenge(e_html):
                continue
            e_gen_urls, e_gen_err = _extract_generate_mp4_streams(e_html, e_url, target_height=target_height)
            if e_gen_urls:
                merged_cookies = _merge_cookies(emb_cookies, e_cookies)
                return {
                    "urls": e_gen_urls[:3],
                    "referer": e_url,
                    "cookies": merged_cookies,
                }
            if e_gen_err:
                merged_cookies = _merge_cookies(emb_cookies, e_cookies)
                return {
                    "urls": [],
                    "referer": e_url,
                    "cookies": merged_cookies,
                    "upstream_error": e_gen_err,
                }
            emb_ranked = extract_media_urls_from_html(e_html, e_url, target_height=target_height)
            if emb_ranked:
                ranked = emb_ranked
                final_url = e_url
                used_cookie_base = emb_cookies
                resp_cookie_pairs = e_cookies
                break
        if ranked:
            break

    if not ranked:
        return None

    all_urls: List[str] = []
    for _h, u in ranked:
        if u not in all_urls:
            all_urls.append(u)
    non_excluded = [u for u in all_urls if not exclude_url or u != exclude_url]
    cand_pool = (non_excluded if non_excluded else all_urls)[:4]
    if not cand_pool:
        return None

    merged_cookies = _merge_cookies(used_cookie_base, resp_cookie_pairs)
    resolved_urls: List[str] = []
    dead_count = 0
    dead_reason = ""
    for u in cand_pool:
        if _is_stream_proxy_url(u):
            kind, out_u, reason = _unwrap_stream_proxy_url(
                u,
                referer=final_url,
                cookies=(merged_cookies or None),
                user_agent=user_agent,
            )
            if kind == "redirect" and out_u:
                if out_u not in resolved_urls:
                    resolved_urls.append(out_u)
                if len(resolved_urls) >= 2:
                    break
            elif kind == "direct":
                if u not in resolved_urls:
                    resolved_urls.append(u)
                if len(resolved_urls) >= 2:
                    break
            elif kind == "dead":
                dead_count += 1
                dead_reason = reason or dead_reason
                if not resolved_urls and dead_count >= 2:
                    break
            elif kind == "rejected":
                continue
            else:
                if u not in resolved_urls:
                    resolved_urls.append(u)
        else:
            if u not in resolved_urls:
                resolved_urls.append(u)
            if len(resolved_urls) >= 3:
                break

    if resolved_urls:
        return {
            "urls": resolved_urls[:3],
            "referer": final_url,
            "cookies": merged_cookies,
        }
    if dead_reason:
        return {
            "urls": [],
            "referer": final_url,
            "cookies": merged_cookies,
            "upstream_error": dead_reason,
        }
    return None


def _extract_eporner_video_id(url: str) -> str:
    if not url:
        return ""
    m = re.search(r'eporner\.com/(?:(?:hd-porn|embed|dload)/|video-)([A-Za-z0-9]+)', url, re.IGNORECASE)
    return m.group(1) if m else ""


def _eporner_calc_hash(hex_hash: str) -> str:
    chars = "0123456789abcdefghijklmnopqrstuvwxyz"
    out_parts: List[str] = []
    for i in range(0, 32, 8):
        n = int(hex_hash[i:i + 8], 16)
        buf = ""
        while n:
            n, r = divmod(n, 36)
            buf = chars[r] + buf
        out_parts.append(buf or "0")
    return "".join(out_parts)


def _extract_eporner_xhr_candidates(
    xhr_data: Dict[str, Any],
    target_height: int = 1080
) -> List[str]:
    if not isinstance(xhr_data, dict) or xhr_data.get("available") is False:
        return []
    sources = xhr_data.get("sources")
    if not isinstance(sources, dict):
        return []
    eff_target = target_height if (target_height and target_height > 0) else 1080

    mp4_ranked: List[Tuple[int, int, str]] = []
    hls_urls: List[str] = []

    mp4_dict = sources.get("mp4")
    if isinstance(mp4_dict, dict):
        for label, fdict in mp4_dict.items():
            if not isinstance(fdict, dict):
                continue
            src = (fdict.get("src") or "").strip()
            if not src.startswith(("http://", "https://")) or not is_ssrf_safe_url(src):
                continue
            h_lbl, fps_lbl = _infer_media_height_and_fps(str(label))
            h_url, fps_url = _infer_media_height_and_fps(src)
            h = h_lbl if h_lbl > 0 else h_url
            fps = max(fps_lbl, fps_url)
            mp4_ranked.append((h, fps, src))

    hls_dict = sources.get("hls")
    if isinstance(hls_dict, dict):
        for _label, fdict in hls_dict.items():
            if not isinstance(fdict, dict):
                continue
            src = (fdict.get("src") or "").strip()
            if src.startswith(("http://", "https://")) and is_ssrf_safe_url(src) and src not in hls_urls:
                hls_urls.append(src)

    mp4_ranked.sort(key=lambda item: _rank_media_candidate_key(item[0], item[2], eff_target, item[1]))
    mp4_urls = [u for _h, _fps, u in mp4_ranked]

    # Interleave host-diverse candidates: [best_H264_MP4 (vid-s*), HLS_master (dash-s*), backup_MP4]
    ordered: List[str] = []
    if mp4_urls:
        ordered.append(mp4_urls[0])
    for hu in hls_urls:
        if hu not in ordered:
            ordered.append(hu)
    for mu in mp4_urls[1:3]:
        if mu not in ordered:
            ordered.append(mu)
    return ordered


def resolve_eporner_streams(
    target_url: str,
    cookies: Optional[str] = None,
    user_agent: Optional[str] = None,
    target_height: int = 1080,
) -> Optional[Dict[str, Any]]:
    vid = _extract_eporner_video_id(target_url)
    if not vid:
        return None

    try:
        parsed_t = urllib.parse.urlparse(target_url)
        host = (parsed_t.hostname or "www.eporner.com").lower()
        if not host.endswith("eporner.com") or host.startswith(("vid-", "dash-")):
            host = "www.eporner.com"
    except Exception:
        host = "www.eporner.com"

    watch_url = target_url if ("/video-" in target_url or "/hd-porn/" in target_url) else f"https://{host}/video-{vid}/"
    embed_url = f"https://{host}/embed/{vid}/"
    page_candidates = [watch_url]
    if embed_url != watch_url:
        page_candidates.append(embed_url)

    ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

    def _http_get_with_cookies(req_url: str, ref: Optional[str], cookie_hdr: Optional[str]) -> Tuple[int, str, str, str]:
        hdrs: Dict[str, str] = {
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
        }
        if ref:
            hdrs["Referer"] = ref
        if cookie_hdr:
            hdrs["Cookie"] = cookie_hdr
        try:
            from curl_cffi import requests as cffi_requests  # type: ignore
            resp = cffi_requests.get(
                req_url,
                headers=hdrs,
                impersonate="chrome",
                timeout=18,
                allow_redirects=True,
            )
            f_url = str(getattr(resp, "url", None) or req_url)
            if not is_ssrf_safe_url(f_url):
                return (0, "", "", "")
            jar: Dict[str, str] = {}
            if cookie_hdr:
                for part in cookie_hdr.split(";"):
                    if "=" in part:
                        k, v = part.strip().split("=", 1)
                        if k.strip():
                            jar[k.strip()] = v.strip()
            if getattr(resp, "cookies", None):
                for ck_k, ck_v in resp.cookies.items():
                    if ck_k:
                        jar[str(ck_k)] = str(ck_v)
            merged_ck = "; ".join(f"{k}={v}" for k, v in jar.items())
            return (int(resp.status_code or 0), f_url, resp.text or "", merged_ck)
        except Exception:
            pass

        hdrs["User-Agent"] = ua
        try:
            req = urllib.request.Request(req_url, headers=hdrs)
            with urllib.request.urlopen(req, timeout=18) as resp:
                f_url = resp.geturl() or req_url
                if not is_ssrf_safe_url(f_url):
                    return (0, "", "", "")
                jar = {}
                if cookie_hdr:
                    for part in cookie_hdr.split(";"):
                        if "=" in part:
                            k, v = part.strip().split("=", 1)
                            if k.strip():
                                jar[k.strip()] = v.strip()
                for sc in (resp.headers.get_all("Set-Cookie") or []):
                    kv = sc.split(";", 1)[0]
                    if "=" in kv:
                        k, v = kv.split("=", 1)
                        if k.strip():
                            jar[k.strip()] = v.strip()
                merged_ck = "; ".join(f"{k}={v}" for k, v in jar.items())
                text_out = resp.read(1024 * 1024).decode("utf-8", errors="replace")
                return (int(resp.status or 200), f_url, text_out, merged_ck)
        except Exception:
            return (0, "", "", "")

    for page_u in page_candidates:
        st, final_u, body, ck_str = _http_get_with_cookies(page_u, None, None)
        if st != 200 or not body:
            continue
        m_hash = re.search(r'hash\s*[:=]\s*["\']([0-9a-f]{32})["\']', body, re.IGNORECASE)
        if not m_hash:
            continue
        m_vid = re.search(r'vid\s*[:=]\s*["\']([A-Za-z0-9]+)["\']', body, re.IGNORECASE)
        actual_vid = m_vid.group(1) if m_vid else vid
        xhr_hash = _eporner_calc_hash(m_hash.group(1))
        domain_host = (urllib.parse.urlparse(final_u).hostname or host).lower()
        is_emb = "true" if "/embed/" in final_u.lower() else "false"
        xhr_url = (
            f"https://{domain_host}/xhr/video/{actual_vid}"
            f"?hash={xhr_hash}&domain={domain_host}&fallback=false&embed={is_emb}&supportedFormats=hls,dash,mp4"
        )
        x_st, _x_url, x_body, x_ck = _http_get_with_cookies(xhr_url, final_u, ck_str)
        if x_st != 200 or not x_body:
            continue
        try:
            xhr_data = json.loads(x_body)
        except Exception:
            continue
        urls = _extract_eporner_xhr_candidates(xhr_data, target_height=target_height)
        if urls:
            return {
                "urls": urls,
                "referer": final_u,
                "cookies": x_ck or ck_str,
            }
    return None


def _resolve_host_ip_safe(host: str) -> str:
    if not host:
        return ""
    try:
        return socket.gethostbyname(host)
    except Exception:
        return ""


_RELAYABLE_DIRECT_EXTS = (
    ".mp4", ".mkv", ".webm", ".mov", ".m4v", ".ts", ".avi", ".flv",
    ".zip", ".rar", ".7z", ".tar", ".gz",
    ".mp3", ".m4a", ".flac", ".wav", ".pdf",
)


def _is_relayable_direct_url(url_str: str) -> bool:
    if not url_str or not isinstance(url_str, str):
        return False
    u = url_str.strip()
    if not u.startswith(("http://", "https://")):
        return False
    try:
        parsed = urllib.parse.urlparse(u)
    except Exception:
        return False
    path_low = (parsed.path or "").lower()
    if path_low.endswith((".m3u8", ".m3u", ".mpd")):
        return False
    if not is_ssrf_safe_url(u):
        return False
    if path_low.endswith(_RELAYABLE_DIRECT_EXTS):
        return True
    full_low = u.lower()
    return any(
        tok in full_low
        for tok in ("/get_file/", "/get_video/", "/get_stream/", "/dload/", "/download/", "/files/", "token=", "expiry=", "md5=")
    )


def _stream_via_edge_relay(
    relay_url: str,
    base_payload: Dict[str, Any],
    job_dir: str,
    preferred_name: str,
    job_id: str,
    state_tag: str = "edge_media_relay",
    default_ext: str = ".mp4",
    custom_relay_env_set: bool = False,
) -> Tuple[bool, str]:
    """Shared sticky-region resumable streaming relay for Azure-blackholed origins."""
    if not relay_url or not API_SECRET:
        return False, "Edge relay not configured"

    sanitized_pref = sanitize_filename(preferred_name or f"media_{job_id[:8]}")
    if not any(sanitized_pref.lower().endswith(ext) for ext in _RELAYABLE_DIRECT_EXTS):
        stem = _strip_media_ext(sanitized_pref) or f"media_{job_id[:8]}"
        sanitized_pref = f"{stem}{default_ext}"
    target_path = pathlib.Path(job_dir) / sanitized_pref
    _clear_job_dir(job_dir)

    downloaded = 0
    total_bytes = 0
    max_attempts = 18
    consecutive_connect_fails = 0
    last_err = ""

    log_state(job_id, state_tag)
    call_api(f"/internal/update/{job_id}", {
        "progress": 0.0,
        "downloaded_bytes": 0,
        "total_bytes": 0,
        "speed_text": "",
        "phase_detail": "CDN blocked on Azure — routing via Edge relay..."
    })

    edge_regions = ("", "eu-west-3", "eu-central-1", "eu-west-1")
    sticky_region: Optional[str] = None
    region_idx = 0
    for _attempt in range(max_attempts):
        if total_bytes > 0 and downloaded >= total_bytes:
            break
        if consecutive_connect_fails >= len(edge_regions):
            break

        payload = dict(base_payload)
        if downloaded > 0:
            payload["range"] = f"bytes={downloaded}-"

        req_headers = {
            "X-API-Key": API_SECRET,
            "Content-Type": "application/json",
            "User-Agent": "Mozilla/5.0",
        }
        if sticky_region is not None:
            reg = sticky_region
        else:
            reg = edge_regions[region_idx % len(edge_regions)]
            region_idx += 1
        if reg and not custom_relay_env_set:
            req_headers["x-region"] = reg

        req = urllib.request.Request(
            relay_url,
            data=json.dumps(payload).encode("utf-8"),
            headers=req_headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=25) as resp:
                if resp.status not in (200, 206):
                    last_err = f"Relay HTTP {resp.status}"
                    sticky_region = None
                    consecutive_connect_fails += 1
                    time.sleep(1.0)
                    continue

                hdr_tot = resp.headers.get("X-DG-Total-Bytes") or ""
                if hdr_tot.isdigit() and int(hdr_tot) > 0:
                    total_bytes = int(hdr_tot)
                elif total_bytes == 0:
                    cl = resp.headers.get("Content-Length") or ""
                    if cl.isdigit() and int(cl) > 0:
                        total_bytes = int(cl) + downloaded

                if downloaded > 0 and resp.status == 200:
                    downloaded = 0
                    mode = "wb"
                else:
                    mode = "ab" if downloaded > 0 else "wb"

                consecutive_connect_fails = 0
                pass_start = time.monotonic()
                last_hb = pass_start
                last_hb_bytes = downloaded
                got_bytes_this_pass = 0

                with open(target_path, mode) as out_f:
                    while True:
                        chunk = resp.read(256 * 1024)
                        if not chunk:
                            break
                        out_f.write(chunk)
                        n_b = len(chunk)
                        downloaded += n_b
                        got_bytes_this_pass += n_b
                        now = time.monotonic()
                        if now - last_hb >= 1.5:
                            elapsed = max(0.001, now - last_hb)
                            speed_bps = (downloaded - last_hb_bytes) / elapsed
                            speed_text = (
                                f"{speed_bps / (1024 * 1024):.1f} MB/s"
                                if speed_bps >= 1024 * 1024
                                else f"{speed_bps / 1024:.0f} KB/s"
                            )
                            last_hb = now
                            last_hb_bytes = downloaded
                            dl_pct = (downloaded / total_bytes * 100.0) if total_bytes > 0 else 0.0
                            call_api(f"/internal/update/{job_id}", {
                                "progress": min(99.0, max(0.0, dl_pct)),
                                "downloaded_bytes": downloaded,
                                "total_bytes": total_bytes,
                                "speed_text": speed_text,
                                "phase_detail": "Downloading via Edge relay..."
                            })
                        if (now - pass_start) >= 110.0 and total_bytes > 0 and downloaded < total_bytes:
                            break

                if got_bytes_this_pass > 0:
                    sticky_region = reg
                if total_bytes > 0 and downloaded >= total_bytes:
                    break
                if total_bytes == 0 and got_bytes_this_pass > 50 * 1024:
                    break
                if got_bytes_this_pass == 0:
                    sticky_region = None
                    consecutive_connect_fails += 1
                    time.sleep(1.0)
        except ControlAbort:
            raise
        except urllib.error.HTTPError as he:
            try:
                err_body = he.read().decode("utf-8", errors="ignore")[:200]
            except Exception:
                err_body = ""
            last_err = f"Relay HTTP {he.code}: {err_body}"
            sticky_region = None
            consecutive_connect_fails += 1
            time.sleep(1.0)
        except Exception as exc:
            last_err = f"Relay error: {exc}"
            sticky_region = None
            if downloaded == 0:
                consecutive_connect_fails += 1
            time.sleep(1.0)

    if target_path.is_file() and target_path.stat().st_size > 50 * 1024:
        actual_sz = target_path.stat().st_size
        if total_bytes >= 5 * 1024 * 1024 and actual_sz < int(total_bytes * 0.95):
            _clear_job_dir(job_dir)
            return False, f"Edge relay incomplete ({format_size(actual_sz)} of {format_size(total_bytes)})"
        return True, ""

    _clear_job_dir(job_dir)
    return False, last_err or "Edge relay download failed"


def download_eporner_via_edge_relay(
    video_id: str,
    job_dir: str,
    preferred_name: str,
    job_id: str,
    target_height: int = 1080,
) -> Tuple[bool, str]:
    """Fallback-only resumable streaming relay for Azure-blackholed Eporner storage nodes."""
    custom_env = os.environ.get("EPORNER_RELAY_URL", "").strip()
    relay_url = custom_env or (f"{WORKER_URL}/internal/eporner_stream" if WORKER_URL else "")
    if not video_id:
        return False, "Missing Eporner video_id"
    return _stream_via_edge_relay(
        relay_url=relay_url,
        base_payload={"video_id": video_id, "target_height": target_height},
        job_dir=job_dir,
        preferred_name=(preferred_name or f"eporner_{video_id}"),
        job_id=job_id,
        state_tag="eporner_edge_relay",
        default_ext=".mp4",
        custom_relay_env_set=bool(custom_env),
    )


def download_url_via_edge_relay(
    target_url: str,
    job_dir: str,
    preferred_name: str,
    job_id: str,
    referer: Optional[str] = None,
    cookies: Optional[str] = None,
    user_agent: Optional[str] = None,
) -> Tuple[bool, str]:
    """Universal fallback-only streaming relay for Azure-blackholed direct media/file URLs."""
    relay_url = f"{WORKER_URL}/internal/media_stream" if WORKER_URL else ""
    if not relay_url or not target_url:
        return False, "Edge media relay not configured"
    if not _is_relayable_direct_url(target_url):
        return False, "URL not eligible for Edge media relay"
    payload: Dict[str, Any] = {"url": target_url}
    if referer:
        payload["referer"] = referer
    if cookies:
        payload["cookies"] = cookies
    if user_agent:
        payload["user_agent"] = user_agent
    return _stream_via_edge_relay(
        relay_url=relay_url,
        base_payload=payload,
        job_dir=job_dir,
        preferred_name=(preferred_name or f"media_{job_id[:8]}"),
        job_id=job_id,
        state_tag="edge_media_relay",
        default_ext=".mp4",
        custom_relay_env_set=False,
    )


def format_concise_error(
    completeness_err: str,
    primary_stderr: str,
    fallback_stderr: str,
    rejection_reasons: List[str],
    download_succeeded: bool = False,
) -> str:
    if completeness_err:
        return sanitize_text(completeness_err)[:380]

    temp_ext_markers = (
        "forbidden file extension: .part",
        "forbidden file extension: .ytdl",
        "forbidden file extension: .aria2",
        "forbidden file extension: .tmp",
    )
    only_temp_rejections = bool(rejection_reasons) and all(
        any(tok in r.lower() for tok in temp_ext_markers)
        for r in rejection_reasons
    )
    has_stderr = bool((primary_stderr or "").strip() or (fallback_stderr or "").strip())

    if rejection_reasons and (
        download_succeeded
        or (not only_temp_rejections and not has_stderr)
    ):
        return sanitize_text(f"Rejected invalid download: {'; '.join(rejection_reasons[:2])}")[:380]

    def _strip_boilerplate(line_txt: str) -> str:
        cleaned = re.sub(
            r'\s*If you believe this is an error,\s*please report this issue on\b.*$',
            '',
            line_txt,
            flags=re.IGNORECASE
        )
        cleaned = re.sub(
            r'\s*;?\s*please report this issue on\b.*$',
            '',
            cleaned,
            flags=re.IGNORECASE
        )
        return cleaned.strip()

    def _cap_line(ln: str, max_len: int = 220) -> str:
        if len(ln) <= max_len:
            return ln
        return ln[: max_len - 3].rstrip(" |,.;:-") + "..."

    def _extract_error_lines(text: str) -> List[str]:
        if not text:
            return []
        out: List[str] = []
        for raw_line in text.splitlines():
            ln = _strip_boilerplate(raw_line.strip())
            if not ln:
                continue
            low = ln.lower()
            if "please consider loading cookies from a file or browser instead" in low:
                continue
            if "passing cookies as a header is a potential security risk" in low:
                continue
            if (
                "error:" in low
                or "http error" in low
                or "stalled" in low
                or "timed out" in low
                or "truncated" in low
                or "relay http" in low
                or "relay error" in low
                or "failed to resolve" in low
                or "unable to download" in low
                or "fragment" in low
                or "errorcode=" in low
                or "connection reset" in low
                or "giving up after" in low
                or "address family" in low
            ):
                capped = _cap_line(ln, 220)
                if capped not in out:
                    out.append(capped)
        return out

    primary_lines = _extract_error_lines(primary_stderr)
    fallback_lines = [ln for ln in _extract_error_lines(fallback_stderr) if ln not in primary_lines]

    if primary_lines and fallback_lines:
        lines = [primary_lines[0], fallback_lines[-1]]
    else:
        lines = primary_lines + fallback_lines

    if not lines:
        combined = (primary_stderr or fallback_stderr or "").strip()
        if not combined:
            if rejection_reasons:
                return sanitize_text(f"Rejected invalid download: {'; '.join(rejection_reasons[:2])}")[:380]
            return "Download failed"
        cand_lines = [
            _cap_line(_strip_boilerplate(ln.strip()), 220) for ln in combined.splitlines()
            if _strip_boilerplate(ln.strip())
            and "please consider loading cookies from a file or browser instead" not in ln.lower()
            and "passing cookies as a header is a potential security risk" not in ln.lower()
        ]
        lines = cand_lines[-3:] if cand_lines else ["Download failed"]

    joined = sanitize_text(" | ".join(lines))
    if len(joined) <= 380:
        return joined
    if len(lines) == 2:
        p_part = sanitize_text(lines[0])
        f_part = sanitize_text(lines[1])
        budget_f = min(len(f_part), 185)
        budget_p = max(120, 380 - 3 - budget_f)
        p_trim = p_part if len(p_part) <= budget_p else p_part[: budget_p - 3].rstrip(" |,.;:-") + "..."
        f_trim = f_part if len(f_part) <= budget_f else f_part[: budget_f - 3].rstrip(" |,.;:-") + "..."
        return f"{p_trim} | {f_trim}"[:380]
    trimmed = joined[:380]
    cut = max(trimmed.rfind(" | "), trimmed.rfind(" "))
    if cut >= 120:
        trimmed = trimmed[:cut].rstrip(" |,.;:-")
    return trimmed


def extract_archive_zipslip_safe(
    archive_path: str,
    extracted_dir: str,
    passwords: Optional[List[str]] = None,
    skip_junk: bool = True
) -> List[str]:
    """Extract archive using 7z with strict Zip-Slip and symlink defense."""
    os.makedirs(extracted_dir, exist_ok=True)
    seven_z = shutil.which("7z") or shutil.which("7za") or "7z"

    all_passwords = [""] + (passwords or [])
    success = False

    for pw in all_passwords:
        cmd = [seven_z, "x", "-y", f"-o{extracted_dir}"]
        if pw:
            cmd.append(f"-p{pw}")
        else:
            cmd.append("-p")
        cmd.append(archive_path)

        res = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if res.returncode == 0:
            success = True
            break

    if not success:
        raise RuntimeError("Archive extraction failed (unsupported format or password required)")

    # Zip-Slip and Symlink Defense
    extracted_root = pathlib.Path(extracted_dir).resolve()
    valid_files: List[str] = []

    junk_extensions = {".nfo", ".url", ".txt", ".sfv", ".diz", ".db"}
    junk_names = {"thumbs.db", ".ds_store"}

    for p in list(pathlib.Path(extracted_dir).rglob("*")):
        try:
            # Reject symlinks unconditionally
            if p.is_symlink():
                p.unlink(missing_ok=True)
                continue

            # Zip-Slip directory traversal check
            resolved = p.resolve()
            if not str(resolved).startswith(str(extracted_root)):
                if p.is_file():
                    p.unlink(missing_ok=True)
                elif p.is_dir():
                    shutil.rmtree(str(p), ignore_errors=True)
                continue

            if p.is_file():
                # Junk filter
                if skip_junk:
                    ext = p.suffix.lower()
                    name = p.name.lower()
                    if ext in junk_extensions or name in junk_names or "__MACOSX" in str(p):
                        p.unlink(missing_ok=True)
                        continue
                valid_files.append(str(p))
        except Exception:
            pass

    return valid_files


def resolve_with_playwright(
    candidate_urls: List[str],
    page_url: str,
    cookies: str = "",
    user_agent: str = "",
    target_height: int = 1080,
    referer: str = "",
    exclude_url: str = ""
) -> Optional[Dict[str, Any]]:
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return None

    eff_target = target_height if (target_height and target_height > 0) else 1080

    valid_urls: List[str] = []
    seen = set()
    for u in (candidate_urls or []):
        if not u or not isinstance(u, str):
            continue
        u_clean = u.strip()
        if u_clean and u_clean not in seen and is_ssrf_safe_url(u_clean):
            seen.add(u_clean)
            valid_urls.append(u_clean)

    if not valid_urls:
        return None

    pw_instance = None
    browser = None
    context = None
    try:
        pw_instance = sync_playwright().start()
        chrome_path = os.getenv("PLAYWRIGHT_CHROME_PATH")
        if chrome_path and not os.path.exists(chrome_path):
            chrome_path = None

        launch_kwargs: Dict[str, Any] = {
            "headless": True,
            "args": [
                "--no-sandbox",
                "--disable-dev-shm-usage",
                "--autoplay-policy=no-user-gesture-required",
                "--disable-blink-features=AutomationControlled",
            ]
        }
        if chrome_path:
            launch_kwargs["executable_path"] = chrome_path

        browser = pw_instance.chromium.launch(**launch_kwargs)

        ua = (
            user_agent
            if (user_agent and "Mozilla" in user_agent and "Mobile" not in user_agent)
            else "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
        )
        context = browser.new_context(
            user_agent=ua,
            viewport={"width": 1280, "height": 720},
            java_script_enabled=True
        )
        try:
            context.add_init_script("Object.defineProperty(navigator, 'webdriver', {get: () => undefined});")
        except Exception:
            pass

        clean_pw_cookies = strip_ip_bound_waf_cookies(cookies)
        if clean_pw_cookies and page_url and is_ssrf_safe_url(page_url):
            cookie_list = []
            for part in clean_pw_cookies.split(";"):
                if "=" in part:
                    k, v = part.strip().split("=", 1)
                    if k.strip():
                        cookie_list.append({
                            "name": k.strip(),
                            "value": v.strip(),
                            "url": page_url
                        })
            if cookie_list:
                try:
                    context.add_cookies(cookie_list)
                except Exception:
                    pass

        ad_hosts = (
            "doubleclick", "googlesyndication", "exoclick", "juicyads",
            "tsyndicate", "trafficjunky", "adtng", "popads", "adsterra",
            "popcash", "propellerads", "hilltopads", "clickadu", "monetag", "admaven",
            "vesexihutunujo", "chaturbate", "dreamserve", "hcaptcha", "recaptcha"
        )
        preview_junk_tokens = (
            "preview", "thumb", "sprite", "poster", "storyboard", "teaser", "trailer",
            "/vast", "vast?", "preroll", "ad_video"
        )
        page_roots = {extract_root_host(u) for u in valid_urls if u}
        if page_url:
            page_roots.add(extract_root_host(page_url))
        dns_cache: Dict[str, bool] = {}

        def handle_route(route):
            try:
                r_url = route.request.url
                p = urllib.parse.urlparse(r_url)
                if p.scheme not in ("http", "https"):
                    route.abort()
                    return
                h = (p.hostname or "").lower()
                if any(ad in h for ad in ad_hosts):
                    route.abort()
                    return
                pq_route = f"{p.path or ''}?{p.query or ''}".lower()
                if any(tok in pq_route for tok in ("/vast", "vast?", "preroll", "ad_video")):
                    route.abort()
                    return
                if route.request.resource_type in ("image", "font"):
                    route.abort()
                    return
                path_low = p.path.lower()
                if any(path_low.endswith(ext) for ext in (".ts", ".m4s", ".cmfv", ".cmfa")):
                    route.abort()
                    return
                if h not in dns_cache:
                    dns_cache[h] = is_ssrf_safe_url(r_url)
                if not dns_cache[h]:
                    route.abort()
                    return
                route.continue_()
            except Exception:
                try:
                    route.abort()
                except Exception:
                    pass

        context.route("**/*", handle_route)

        found_streams: List[Dict[str, Any]] = []
        dom_html_streams: List[Dict[str, Any]] = []

        def _parse_resp_total_bytes(headers: Optional[Dict[str, str]]) -> int:
            if not headers:
                return 0
            cr = headers.get("content-range") or headers.get("Content-Range") or ""
            m_cr = re.search(r'/(\d+)\s*$', cr)
            if m_cr:
                try:
                    return int(m_cr.group(1))
                except Exception:
                    pass
            cl = headers.get("content-length") or headers.get("Content-Length") or ""
            if cl.isdigit():
                try:
                    return int(cl)
                except Exception:
                    pass
            return 0

        def check_stream(
            u_target: str,
            status: Optional[int],
            headers: Optional[Dict[str, str]],
            frame_referer: str = ""
        ):
            if not u_target:
                return
            try:
                p_u = urllib.parse.urlparse(u_target)
                h_u = (p_u.hostname or "").lower()
                if any(ad in h_u for ad in ad_hosts):
                    return
                pq_low = f"{p_u.path or ''}?{p_u.query or ''}".lower()
                if any(jt in pq_low for jt in preview_junk_tokens):
                    return
            except Exception:
                pass
            t_low = u_target.lower()
            is_master = "master.m3u8" in t_low
            is_hls = ".m3u8" in t_low
            is_dash = ".mpd" in t_low
            ct = (headers.get("content-type") if headers else "") or ""
            ct_low = ct.lower()
            is_direct_media = (
                any(t_low.endswith(ext) or (f"{ext}?" in t_low) for ext in (".mp4", ".webm", ".mkv", ".mov", ".m4v"))
                or ("video/" in ct_low and "video/mp2t" not in ct_low)
            )

            if is_master or is_hls or is_dash or is_direct_media:
                total_b = _parse_resp_total_bytes(headers)
                u_root = extract_root_host(u_target)
                is_small_third_party = (
                    is_direct_media
                    and not (is_master or is_hls or is_dash)
                    and 0 < total_b < (15 * 1024 * 1024)
                    and u_root not in page_roots
                )
                if is_master and status in (200, 206):
                    prio = 0
                elif is_hls and status in (200, 206):
                    prio = 1
                elif is_hls:
                    prio = 2
                elif is_dash and status in (200, 206):
                    prio = 3
                elif is_dash:
                    prio = 4
                elif is_direct_media and status in (200, 206) and not is_small_third_party:
                    prio = 5
                elif is_direct_media and status in (200, 206):
                    prio = 7
                else:
                    prio = 6

                found_streams.append({
                    "url": u_target,
                    "prio": prio,
                    "status": status,
                    "content_length": total_b,
                    "is_small_third_party": is_small_third_party,
                    "headers": headers or {},
                    "referer": frame_referer or (headers.get("referer") if headers else "") or ""
                })

        def on_response(resp):
            try:
                f_ref = ""
                try:
                    f_ref = resp.request.headers.get("referer") or (resp.frame.url if resp.frame else "")
                except Exception:
                    pass
                check_stream(resp.url, resp.status, resp.headers, frame_referer=f_ref)
                # Capture Eporner /xhr/video/ JSON payloads directly from the live browser
                if "/xhr/video/" in (resp.url or "").lower() and resp.status == 200:
                    try:
                        xhr_json = resp.json()
                        for ep_u in _extract_eporner_xhr_candidates(xhr_json, target_height=eff_target):
                            ep_prio = 1 if ".m3u8" in ep_u.lower() else 5
                            found_streams.append({
                                "url": ep_u,
                                "prio": ep_prio,
                                "status": 200,
                                "content_length": 0,
                                "is_small_third_party": False,
                                "headers": {},
                                "referer": f_ref or page_url or ""
                            })
                    except Exception:
                        pass
                # Universal JSON media API sniffer (ok.ru + generic /ajax/, /api/, /player/, /sources, /stream)
                elif resp.status == 200 and "application/json" in ((resp.headers.get("content-type") or "").lower()):
                    try:
                        r_url_val = resp.url or ""
                        r_low = r_url_val.lower()
                        r_host = (urllib.parse.urlparse(r_url_val).hostname or "").lower()
                        if (
                            r_host
                            and not any(ad in r_host for ad in ad_hosts)
                            and any(tok in r_low for tok in ("api.ok.ru/fb.do", "/ajax/", "/api/", "/player/", "/sources", "/video_info", "/get_video", "/stream"))
                        ):
                            cl_hdr = resp.headers.get("content-length") or ""
                            if cl_hdr.isdigit() and int(cl_hdr) > 256 * 1024:
                                return
                            raw_json_txt = (resp.text() or "")[:256 * 1024]
                            if not raw_json_txt:
                                return
                            if "api.ok.ru/fb.do" in r_low:
                                j_obj = json.loads(raw_json_txt)
                                v_list = j_obj.get("videos") if isinstance(j_obj, dict) else None
                                if isinstance(v_list, list) and v_list and isinstance(v_list[0], dict):
                                    v0 = v_list[0]
                                    ok_hmap = {
                                        "url_ultrahd": 2160, "url_quadhd": 1440, "url_fullhd": 1080,
                                        "url_high": 720, "url_medium": 480, "url_low": 360,
                                    }
                                    ok_cands = []
                                    for fk, fh in ok_hmap.items():
                                        fu = str(v0.get(fk) or "").strip()
                                        if fu.startswith(("http://", "https://")) and is_ssrf_safe_url(fu):
                                            ok_cands.append((fh, fu))
                                    ok_cands.sort(key=lambda item: _rank_media_candidate_key(item[0], item[1], eff_target, 0))
                                    for _fh, fu in ok_cands[:3]:
                                        found_streams.append({
                                            "url": fu,
                                            "prio": 5,
                                            "status": 200,
                                            "content_length": 0,
                                            "is_small_third_party": False,
                                            "headers": {},
                                            "referer": f_ref or page_url or ""
                                        })
                            else:
                                unescaped_json = raw_json_txt.replace("\\/", "/")
                                for m_u in re.finditer(
                                    r'''["'](https?://[^"'\\\s<>]+?\.(?:m3u8|mpd|mp4|webm|mkv)(?:\?[^"'\\\s<>]*)?)["']''',
                                    unescaped_json,
                                    re.IGNORECASE,
                                ):
                                    ju = m_u.group(1).strip()
                                    jp = urllib.parse.urlparse(ju)
                                    jh = (jp.hostname or "").lower()
                                    jpq = f"{jp.path or ''}?{jp.query or ''}".lower()
                                    if not jh or any(ad in jh for ad in ad_hosts):
                                        continue
                                    if any(jt in jpq for jt in preview_junk_tokens):
                                        continue
                                    if not is_ssrf_safe_url(ju):
                                        continue
                                    ju_low = ju.lower()
                                    j_prio = 1 if ".m3u8" in ju_low else (3 if ".mpd" in ju_low else 5)
                                    found_streams.append({
                                        "url": ju,
                                        "prio": j_prio,
                                        "status": 200,
                                        "content_length": 0,
                                        "is_small_third_party": False,
                                        "headers": {},
                                        "referer": f_ref or page_url or ""
                                    })
                    except Exception:
                        pass
            except Exception:
                pass

        def on_request(req):
            try:
                f_ref = ""
                try:
                    f_ref = req.headers.get("referer") or (req.frame.url if req.frame else "")
                except Exception:
                    pass
                check_stream(req.url, None, req.headers, frame_referer=f_ref)
            except Exception:
                pass

        context.on("response", on_response)
        context.on("request", on_request)

        page = context.new_page()

        # Auto-close ad/popunder tabs spawned on click so they never steal focus
        def _close_popup(new_p):
            try:
                if new_p != page:
                    new_p.close()
            except Exception:
                pass

        context.on("page", _close_popup)
        start_time = time.monotonic()

        def _is_verified_net(s: Dict[str, Any]) -> bool:
            return s.get("status") in (200, 206)

        def _is_fresh(u_val: str) -> bool:
            return not exclude_url or u_val != exclude_url

        def _has_verified_media() -> bool:
            return any(
                _is_verified_net(s)
                and s["prio"] <= 5
                and not s.get("is_small_third_party")
                and _is_fresh(s["url"])
                for s in found_streams
            )

        play_btn_selectors = (
            ".fp-play",
            ".fp-ui",
            ".kt-play",
            ".vjs-big-play-button",
            ".jw-display-icon-container",
            ".jw-icon-display",
            ".plyr__control--overlaid",
            ".fluid_initial_play",
            ".play-button",
            ".btn-play",
            'button[aria-label*="Play" i]',
            '[role="button"][aria-label*="Play" i]',
            "video",
        )
        age_gate_selectors = (
            "#ep-age-gate-enter",
            ".age-gate button",
            'button:has-text("I am 18")',
            'button:has-text("18+")',
            'button:has-text("Enter")',
            '[data-action="agree"]',
        )
        player_box_selectors = (
            "video",
            "#kt_player",
            ".video-js",
            ".jwplayer",
            ".flowplayer",
            ".plyr",
            ".player-wrap",
            ".player-holder",
        )

        for cand_url in valid_urls[:2]:
            if time.monotonic() - start_time >= 45.0:
                break
            cand_deadline = min(start_time + 45.0, time.monotonic() + 22.0)
            goto_timeout_ms = min(12000, max(3000, int((cand_deadline - time.monotonic()) * 1000)))
            goto_referer = (
                referer
                if (referer and extract_root_host(referer) == extract_root_host(cand_url))
                else cand_url
            )
            try:
                page.goto(cand_url, wait_until="domcontentloaded", timeout=goto_timeout_ms, referer=goto_referer)
            except Exception:
                pass

            wait_until_t = min(cand_deadline, time.monotonic() + 2.5)
            while time.monotonic() < wait_until_t:
                if _has_verified_media():
                    break
                time.sleep(0.3)

            if not _has_verified_media() and time.monotonic() < cand_deadline - 2.0:
                # Stage 1: Dismiss age-gate / consent overlay (do NOT break out of play clicking)
                for ag_sel in age_gate_selectors:
                    if time.monotonic() >= cand_deadline - 2.0:
                        break
                    try:
                        ag_loc = page.locator(ag_sel).first
                        if ag_loc.is_visible(timeout=500):
                            ag_loc.click(timeout=1200)
                            time.sleep(0.4)
                            break
                    except Exception:
                        pass

                # Stage 2: Click specific real play button (avoid broad [class*="play"] wrapper divs)
                for sel in play_btn_selectors:
                    if time.monotonic() >= cand_deadline - 1.5:
                        break
                    try:
                        loc = page.locator(sel).first
                        if loc.is_visible(timeout=600):
                            loc.click(timeout=1500)
                            break
                    except Exception:
                        pass
                wait_stage2 = min(cand_deadline, time.monotonic() + 2.5)
                while time.monotonic() < wait_stage2:
                    if _has_verified_media():
                        break
                    time.sleep(0.3)

                # Stage 3: 2nd-pass ad-overlay absorber + trusted center mouse click + JS video.play()
                if not _has_verified_media() and time.monotonic() < cand_deadline - 2.0:
                    best_box = None
                    best_area = 0.0
                    for b_sel in player_box_selectors:
                        if time.monotonic() >= cand_deadline - 2.0:
                            break
                        try:
                            b_loc = page.locator(b_sel).first
                            if b_loc.is_visible(timeout=400):
                                box = b_loc.bounding_box()
                                if box and box.get("width", 0) >= 120 and box.get("height", 0) >= 80:
                                    area = float(box["width"]) * float(box["height"])
                                    if area > best_area:
                                        best_area = area
                                        best_box = box
                        except Exception:
                            pass
                    if best_box:
                        cx = best_box["x"] + best_box["width"] / 2.0
                        cy = best_box["y"] + best_box["height"] / 2.0
                        try:
                            page.mouse.click(cx, cy)
                        except Exception:
                            pass
                        time.sleep(0.8)
                        if not _has_verified_media() and time.monotonic() < cand_deadline - 1.5:
                            try:
                                page.mouse.click(cx, cy)
                            except Exception:
                                pass

                    try:
                        for fr_p in list(page.frames):
                            try:
                                f_url_p = (fr_p.url or "").lower()
                                f_host_p = (urllib.parse.urlparse(f_url_p).hostname or "").lower()
                                if f_host_p and any(ad in f_host_p for ad in ad_hosts):
                                    continue
                                fr_p.evaluate("() => { document.querySelectorAll('video').forEach(v => { try { v.muted = true; v.play().catch(()=>{}); } catch(e){} }); }")
                            except Exception:
                                pass
                    except Exception:
                        pass

                    wait_stage3 = min(cand_deadline, time.monotonic() + 7.0)
                    while time.monotonic() < wait_stage3:
                        if _has_verified_media():
                            break
                        time.sleep(0.3)

            # Inspect ALL non-ad frames in page.frames within cand_deadline
            if not _has_verified_media():
                try:
                    frames_snapshot = list(page.frames)
                except Exception:
                    frames_snapshot = []

                for fr in frames_snapshot:
                    if time.monotonic() >= cand_deadline:
                        break
                    try:
                        f_url = (fr.url or "").strip()
                    except Exception:
                        continue
                    if not f_url.startswith(("http://", "https://")):
                        continue
                    f_host = (urllib.parse.urlparse(f_url).hostname or "").lower()
                    if any(ad in f_host for ad in ad_hosts):
                        continue

                    # 1. Live DOM video source[src], video[src]
                    try:
                        dom_entries = fr.evaluate(
                            """() => {
                                const out = [];
                                document.querySelectorAll('video source[src], video[src]').forEach(el => {
                                    const src = el.getAttribute('src') || el.currentSrc || '';
                                    const hint = [
                                        el.getAttribute('label') || '',
                                        el.getAttribute('size') || '',
                                        el.getAttribute('res') || '',
                                        el.getAttribute('title') || ''
                                    ].join(' ');
                                    if (src) out.push({src, hint});
                                });
                                return out;
                            }"""
                        )
                        for entry in (dom_entries or []):
                            raw_s = (entry.get("src") or "").strip().rstrip("\\\"'")
                            if not raw_s or raw_s.startswith(("data:", "blob:", "javascript:")):
                                continue
                            abs_s = urllib.parse.urljoin(f_url, raw_s).strip().rstrip("\\\"'")
                            if not abs_s.startswith(("http://", "https://")):
                                continue
                            p_s = urllib.parse.urlparse(abs_s)
                            pq_s = f"{p_s.path or ''}?{p_s.query or ''}".lower()
                            if any(jt in pq_s for jt in preview_junk_tokens):
                                continue
                            if not is_ssrf_safe_url(abs_s):
                                continue
                            h_hint, fps_hint = _infer_media_height_and_fps(entry.get("hint") or "")
                            h_url, fps_url = _infer_media_height_and_fps(abs_s)
                            dom_html_streams.append({
                                "url": abs_s,
                                "height": h_hint if h_hint > 0 else h_url,
                                "fps": max(fps_hint, fps_url),
                                "referer": f_url
                            })
                    except Exception:
                        pass

                    # 2. One short play-click inside frame if no verified network stream yet
                    if not _has_verified_media() and time.monotonic() < cand_deadline - 2.0:
                        try:
                            f_loc = fr.locator('.fp-play, .kt-play, .vjs-big-play-button, .jw-icon-display, .plyr__control--overlaid, .fluid_initial_play, .play-button, .btn-play, button[aria-label*="Play" i], video').first
                            if f_loc.is_visible(timeout=800):
                                f_loc.click(timeout=1500)
                                time.sleep(min(1.5, max(0.2, cand_deadline - time.monotonic())))
                        except Exception:
                            pass

                    # 3. Extract unescaped HTML media URLs from frame.content() (capped to 512 KB)
                    if time.monotonic() < cand_deadline:
                        try:
                            frame_html = (fr.content() or "")[:512 * 1024]
                            extracted = extract_media_urls_from_html(frame_html, f_url, target_height=eff_target)
                            for h_val, u_val in extracted:
                                _, fps_val = _infer_media_height_and_fps(u_val)
                                dom_html_streams.append({
                                    "url": u_val,
                                    "height": h_val,
                                    "fps": fps_val,
                                    "referer": f_url
                                })
                        except Exception:
                            pass

            if (
                any(_is_verified_net(s) and not s.get("is_small_third_party") and _is_fresh(s["url"]) for s in found_streams)
                or any(_is_fresh(d["url"]) and not _is_stream_proxy_url(d["url"]) for d in dom_html_streams)
            ):
                break

        def _net_sort_key(x: Dict[str, Any]):
            h_v, fps_v = _infer_media_height_and_fps(x["url"])
            return (
                0 if _is_fresh(x["url"]) else 1,
                1 if x.get("is_small_third_party") else 0,
                x["prio"],
                _rank_media_candidate_key(h_v, x["url"], eff_target, fps_v),
            )

        verified_net_primary = sorted(
            [s for s in found_streams if _is_verified_net(s) and not s.get("is_small_third_party")],
            key=_net_sort_key
        )
        verified_net_small_3p = sorted(
            [s for s in found_streams if _is_verified_net(s) and s.get("is_small_third_party")],
            key=_net_sort_key
        )
        unverified_net = sorted(
            [s for s in found_streams if not _is_verified_net(s)],
            key=_net_sort_key
        )

        dedup_dom: Dict[str, Dict[str, Any]] = {}
        for item in dom_html_streams:
            u_k = item["url"]
            prev = dedup_dom.get(u_k)
            if prev is None or (item["height"], item["fps"]) > (prev["height"], prev["fps"]):
                dedup_dom[u_k] = item
        ranked_dom = sorted(
            dedup_dom.values(),
            key=lambda item: (
                0 if _is_fresh(item["url"]) else 1,
                1 if _is_stream_proxy_url(item["url"]) else 0,
                _rank_media_candidate_key(item["height"], item["url"], eff_target, item["fps"]),
            )
        )

        # Build up to 3 ranked deduplicated {url, referer} entries (deprioritizing small 3P ad clips & exclude_url)
        default_ref = page.url or page_url
        ordered_raw: List[Dict[str, str]] = []
        for s in verified_net_primary:
            if _is_fresh(s["url"]):
                ordered_raw.append({"url": s["url"], "referer": s.get("referer") or default_ref})
        for d in ranked_dom:
            if _is_fresh(d["url"]):
                ordered_raw.append({"url": d["url"], "referer": d.get("referer") or default_ref})
        for s in unverified_net:
            if _is_fresh(s["url"]):
                ordered_raw.append({"url": s["url"], "referer": s.get("referer") or default_ref})
        for s in verified_net_small_3p:
            if _is_fresh(s["url"]):
                ordered_raw.append({"url": s["url"], "referer": s.get("referer") or default_ref})
        # Excluded URLs only as last-resort fallback if nothing else exists
        for s in verified_net_primary + verified_net_small_3p:
            if not _is_fresh(s["url"]):
                ordered_raw.append({"url": s["url"], "referer": s.get("referer") or default_ref})
        for d in ranked_dom:
            if not _is_fresh(d["url"]):
                ordered_raw.append({"url": d["url"], "referer": d.get("referer") or default_ref})
        for s in unverified_net:
            if not _is_fresh(s["url"]):
                ordered_raw.append({"url": s["url"], "referer": s.get("referer") or default_ref})

        top_candidates: List[Dict[str, str]] = []
        seen_cand_urls = set()
        for entry in ordered_raw:
            u_c = entry["url"]
            if u_c and u_c not in seen_cand_urls:
                seen_cand_urls.add(u_c)
                top_candidates.append(entry)
                if len(top_candidates) >= 3:
                    break

        if not top_candidates:
            return None

        stream_url = top_candidates[0]["url"]
        ref = top_candidates[0]["referer"] or default_ref

        captured_cookies = ""
        try:
            c_objs = context.cookies(stream_url)
            captured_cookies = "; ".join(f"{c['name']}={c['value']}" for c in c_objs if 'name' in c and 'value' in c)
        except Exception:
            pass

        if _is_stream_proxy_url(stream_url):
            u_kind, u_out, _ = _unwrap_stream_proxy_url(
                stream_url,
                referer=ref,
                cookies=(captured_cookies or None),
                user_agent=ua,
            )
            if u_kind == "redirect" and u_out:
                stream_url = u_out
                top_candidates[0]["url"] = u_out

        orig = ""
        try:
            p_ref = urllib.parse.urlparse(ref)
            if p_ref.scheme and p_ref.netloc:
                orig = f"{p_ref.scheme}://{p_ref.netloc}"
        except Exception:
            pass

        return {
            "url": stream_url,
            "referer": ref,
            "origin": orig,
            "user_agent": ua,
            "cookies": captured_cookies,
            "candidates": top_candidates,
            "urls": [c["url"] for c in top_candidates]
        }

    except Exception:
        return None
    finally:
        if context:
            try:
                context.close()
            except Exception:
                pass
        if browser:
            try:
                browser.close()
            except Exception:
                pass
        if pw_instance:
            try:
                pw_instance.stop()
            except Exception:
                pass


def execute_linkgrabber_analyze(job: Dict[str, Any]) -> None:
    job_id = job["job_id"]
    log_state(job_id, "analyzing")
    call_api(f"/internal/update/{job_id}", {
        "status": "downloading",
        "phase_detail": "Analyzing links with cloud plugins..."
    })

    payload_str = job.get("batch_payload", "{}")
    payload = json.loads(payload_str) if payload_str else {}
    staged_id = payload.get("staged_id") or job_id
    urls = payload.get("urls") or [job.get("url")]
    page_url = payload.get("page_url") or job.get("page_url")
    cookies = payload.get("cookies")
    user_agent = payload.get("user_agent")
    deep_analyze = payload.get("deep_analyze", False)

    first_url = urls[0] if urls else (page_url or "")
    root_host = extract_root_host(first_url)
    items: List[Dict[str, Any]] = []
    plugin_used = "direct"
    detected_title = f"{root_host} Album"

    for u in urls[:40]:
        if not u or not is_ssrf_safe_url(u):
            continue

        u_low = u.lower()
        # Playlist or Video platform
        if any(v in u_low for v in ("youtube.com", "youtu.be", "vimeo.com", "tiktok.com", "x.com", "twitter.com", "tnaflix.com", "spankbang.com", "pornhub.com")):
            plugin_used = "yt-dlp"
            cmd = [
                sys.executable, "-m", "yt_dlp",
                "--flat-playlist",
                "--dump-single-json",
                "--socket-timeout", "20",
                "--playlist-end", "40",
            ]
            if user_agent:
                cmd.extend(["--user-agent", user_agent])
            if cookies:
                cmd.extend(["--add-header", f"Cookie:{cookies}"])
            cmd.extend(["--", u])

            try:
                res = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
                if res.returncode == 0 and res.stdout:
                    info = json.loads(res.stdout)
                    detected_title = info.get("title") or detected_title
                    entries = info.get("entries") or [info]
                    for idx, e in enumerate(entries):
                        if not e:
                            continue
                        e_url = e.get("url") or e.get("webpage_url") or u
                        if not e_url.startswith("http"):
                            e_url = f"https://www.youtube.com/watch?v={e_url}"
                        items.append({
                            "url": e_url,
                            "title": e.get("title") or f"Video {idx + 1}",
                            "filename": f"{sanitize_filename(e.get('title') or f'Video_{idx + 1}')}.mp4",
                            "size_bytes": e.get("filesize") or e.get("filesize_approx") or 0,
                            "size_text": format_size(e.get("filesize") or e.get("filesize_approx") or 0),
                            "file_type": "video",
                            "availability": "online",
                            "item_kind": "watch_page",
                            "duration_text": str(e.get("duration") or ""),
                        })
                    continue
            except Exception:
                pass

        # Cyberdrop / Gallery / File host
        cyberdrop_bin = shutil.which("cyberdrop-dl") or str(pathlib.Path(sys.executable).parent / "cyberdrop-dl")
        gallery_dl_bin = shutil.which("gallery-dl") or str(pathlib.Path(sys.executable).parent / "gallery-dl")

        if os.path.exists(gallery_dl_bin) and any(g in u_low for g in ("kemono", "coomer", "e-hentai", "danbooru", "imgbox")):
            plugin_used = "gallery-dl"
            g_cmd = [gallery_dl_bin, "--dump-json", "--range", "1-60", u]
            try:
                g_res = subprocess.run(g_cmd, capture_output=True, text=True, timeout=35)
                if g_res.returncode == 0 and g_res.stdout:
                    for line in g_res.stdout.splitlines():
                        if not line.strip():
                            continue
                        try:
                            g_data = json.loads(line)
                            if isinstance(g_data, list) and len(g_data) >= 2:
                                g_url = g_data[1]
                                g_meta = g_data[2] if len(g_data) >= 3 else {}
                                fn = g_meta.get("filename") or g_url.split("/")[-1].split("?")[0]
                                items.append({
                                    "url": g_url,
                                    "title": fn,
                                    "filename": fn,
                                    "size_bytes": 0,
                                    "size_text": "",
                                    "file_type": "image",
                                    "availability": "online",
                                    "item_kind": "direct_file",
                                    "duration_text": "",
                                })
                        except Exception:
                            pass
                    if items:
                        continue
            except Exception:
                pass

        # Direct file fallback
        raw_name = u.split("/")[-1].split("?")[0] or "file"
        ft = "video" if raw_name.lower().endswith((".mp4", ".mkv", ".webm")) else ("archive" if raw_name.lower().endswith((".zip", ".rar", ".7z")) else "other")
        items.append({
            "url": u,
            "title": raw_name,
            "filename": raw_name,
            "size_bytes": 0,
            "size_text": "",
            "file_type": ft,
            "availability": "online",
            "item_kind": "direct_file",
            "duration_text": "",
        })

    # Post structured results to Cloudflare Edge
    call_api(f"/internal/linkgrabber_result/{staged_id}", {
        "title": detected_title,
        "plugin": plugin_used,
        "source_host": root_host,
        "items": items,
    })

    log_state(job_id, "analyzed", f"count={len(items)}")
    call_api(f"/internal/update/{job_id}", {
        "status": "completed",
        "phase_detail": f"Analysis complete ({len(items)} items discovered)"
    })


ALLOWED_SIGN_HOSTS = [
    base64.b64decode(b'Y2RuLmNy').decode(),
    base64.b64decode(b'YnVua3IuY3I=').decode(),
    base64.b64decode(b'YnVua3IuaXM=').decode(),
    base64.b64decode(b'YnVua3Iuc2k=').decode(),
    base64.b64decode(b'YnVua3IudG8=').decode(),
    base64.b64decode(b'YnVua3JyLnN1').decode(),
]

_CYBERDROP_DIR_FLAG: Optional[str] = None


def _strip_media_ext(name: str) -> str:
    known = (
        ".mp4", ".mkv", ".webm", ".mov", ".m4v", ".ts",
        ".avi", ".flv", ".zip", ".rar", ".7z"
    )
    low = name.lower()
    for ext in known:
        if low.endswith(ext):
            return name[:-len(ext)]
    return name


_CYBERDROP_CLI_CONFIG: Optional[Dict[str, Any]] = None


def _probe_cyberdrop_cli(cyberdrop_bin: str) -> Dict[str, Any]:
    global _CYBERDROP_CLI_CONFIG
    if _CYBERDROP_CLI_CONFIG is not None:
        return _CYBERDROP_CLI_CONFIG

    config: Dict[str, Any] = {
        "has_download_subcmd": False,
        "dir_flag": "--download-folder",
        "has_appdata_flag": False,
        "has_ui_flag": False,
    }

    try:
        res = subprocess.run(
            [cyberdrop_bin, "download", "--help"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=10
        )
        help_text = (res.stdout or "") + (res.stderr or "")
        if res.returncode == 0 and any(flag in help_text for flag in ("--download-folder", "-d", "-o")):
            config["has_download_subcmd"] = True
            if "--download-folder" in help_text:
                config["dir_flag"] = "--download-folder"
            elif "-d" in help_text:
                config["dir_flag"] = "-d"
            elif "-o" in help_text:
                config["dir_flag"] = "-o"
            config["has_appdata_flag"] = "--appdata-folder" in help_text
            config["has_ui_flag"] = "--ui" in help_text
            _CYBERDROP_CLI_CONFIG = config
            return config
    except Exception:
        pass

    try:
        res = subprocess.run(
            [cyberdrop_bin, "--help"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=10
        )
        help_text = (res.stdout or "") + (res.stderr or "")
        if "--download-folder" in help_text:
            config["dir_flag"] = "--download-folder"
        elif "-d" in help_text:
            config["dir_flag"] = "-d"
        elif "-o" in help_text:
            config["dir_flag"] = "-o"
        config["has_appdata_flag"] = "--appdata-folder" in help_text
        config["has_ui_flag"] = "--ui" in help_text
    except Exception:
        pass

    _CYBERDROP_CLI_CONFIG = config
    return config


def _build_cyberdrop_cmd(
    cyberdrop_bin: str,
    job_dir: str,
    appdata_dir: str,
    raw_url: str
) -> List[str]:
    cfg = _probe_cyberdrop_cli(cyberdrop_bin)
    cmd: List[str] = [cyberdrop_bin]
    if cfg["has_download_subcmd"]:
        cmd.append("download")

    cmd.extend([cfg["dir_flag"], job_dir])

    if cfg["has_appdata_flag"]:
        os.makedirs(appdata_dir, exist_ok=True)
        cmd.extend(["--appdata-folder", appdata_dir])

    if cfg["has_ui_flag"]:
        cmd.extend(["--ui", "disabled"])

    cmd.append(raw_url)
    return cmd


def _unescape_js_url(raw: str) -> str:
    if not raw:
        return ""
    s = raw.strip()
    try:
        s = json.loads(f'"{s.replace(chr(34), chr(92) + chr(34))}"')
    except Exception:
        s = re.sub(r'\\u([0-9a-fA-F]{4})', lambda m: chr(int(m.group(1), 16)), s)
        s = re.sub(r'\\x([0-9a-fA-F]{2})', lambda m: chr(int(m.group(1), 16)), s)
        s = s.replace(r"\/", "/").replace(r"\'", "'")
    return html.unescape(s).strip()


def resolve_signed_media_item(
    item_url: str,
    cookies: str = "",
    user_agent: str = ""
) -> Optional[Dict[str, Any]]:
    if not is_ssrf_safe_url(item_url):
        return None

    ua = user_agent or "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36"
    headers = {
        "User-Agent": ua,
        "Referer": item_url
    }
    if cookies:
        headers["Cookie"] = cookies

    page_html = ""
    for attempt in range(3):
        try:
            from curl_cffi import requests as cffi_requests
            resp = cffi_requests.get(item_url, headers=headers, impersonate="chrome", timeout=20)
            if resp.status_code == 200:
                page_html = resp.text
                break
            elif resp.status_code in (429, 502, 503, 504) and attempt < 2:
                time.sleep(1.5 if attempt == 0 else 3.0)
                continue
        except Exception:
            if attempt < 2:
                time.sleep(1.5 if attempt == 0 else 3.0)
                continue
            page_html = ""

    if not page_html:
        for attempt in range(2):
            try:
                req = urllib.request.Request(item_url, headers=headers)
                with urllib.request.urlopen(req, timeout=20) as u_resp:
                    if u_resp.status == 200:
                        page_html = u_resp.read().decode("utf-8", errors="replace")
                        break
                    elif u_resp.status in (429, 502, 503, 504) and attempt < 1:
                        time.sleep(1.5)
                        continue
            except urllib.error.HTTPError as he:
                if he.code in (429, 502, 503, 504) and attempt < 1:
                    time.sleep(1.5)
                    continue
                return None
            except Exception:
                if attempt < 1:
                    time.sleep(1.5)
                    continue
                return None

    if not page_html:
        return None

    body_low = page_html[:8000].lower()
    if "unavailable for maintenance" in body_low or "maintenance is in progress" in body_low:
        return {"is_maintenance": True}

    m_cdn = re.search(r'jsCDN\s*=\s*["\']([^"\']+)["\']', page_html)
    m_sign = re.search(r'signUrl\s*=\s*["\']([^"\']+)["\']', page_html)

    if not m_cdn or not m_sign:
        # Check direct media links in HTML (<source> or <video>)
        m_src = re.search(
            r'<(?:source|video)[^>]+src=["\'](https?://[^"\']+\.(?:mp4|mkv|webm|mov|m4v)(?:\?[^"\']*)?)["\']',
            page_html,
            re.IGNORECASE
        )
        if m_src:
            direct_url = _unescape_js_url(m_src.group(1))
            if is_ssrf_safe_url(direct_url):
                extracted_name = ""
                m_h1 = re.search(r'<h1[^>]*>([^<]+)</h1>', page_html, re.IGNORECASE)
                if m_h1:
                    extracted_name = html.unescape(m_h1.group(1)).strip()
                if not extracted_name:
                    m_title = re.search(r'<title[^>]*>([^<]+)</title>', page_html, re.IGNORECASE)
                    if m_title:
                        extracted_name = html.unescape(m_title.group(1)).strip()
                if not extracted_name:
                    extracted_name = urllib.parse.unquote(os.path.basename(urllib.parse.urlparse(direct_url).path))
                return {
                    "url": direct_url,
                    "filename": extracted_name,
                    "referer": item_url
                }
        return None

    js_cdn = _unescape_js_url(m_cdn.group(1))
    sign_url = _unescape_js_url(m_sign.group(1))

    parsed_sign = urllib.parse.urlparse(sign_url)
    if parsed_sign.scheme != "https" or not is_ssrf_safe_url(sign_url):
        return None

    sign_host = (parsed_sign.hostname or "").lower()
    is_valid_sign = (
        sign_host == "cdn.cr"
        or sign_host.endswith(".cdn.cr")
        or bool(re.match(r"^([a-z0-9-]+\.)*bunkrr?\.[a-z]{2,6}$", sign_host))
    )
    if not is_valid_sign:
        return None

    parsed_cdn = urllib.parse.urlparse(js_cdn)
    if not is_ssrf_safe_url(js_cdn):
        return None

    cdn_path = parsed_cdn.path
    sign_req_url = f"{sign_url}?path={urllib.parse.quote(cdn_path)}"
    if not is_ssrf_safe_url(sign_req_url):
        return None

    sign_json: Dict[str, Any] = {}
    for attempt in range(3):
        try:
            from curl_cffi import requests as cffi_requests
            s_resp = cffi_requests.get(sign_req_url, headers=headers, impersonate="chrome", timeout=20)
            if s_resp.status_code == 200:
                sign_json = s_resp.json()
                break
            elif s_resp.status_code in (429, 502, 503, 504) and attempt < 2:
                time.sleep(1.5 if attempt == 0 else 3.0)
                continue
        except Exception:
            if attempt < 2:
                time.sleep(1.5 if attempt == 0 else 3.0)
                continue
            sign_json = {}

    if not sign_json:
        for attempt in range(2):
            try:
                req_sign = urllib.request.Request(sign_req_url, headers=headers)
                with urllib.request.urlopen(req_sign, timeout=20) as s_resp2:
                    if s_resp2.status == 200:
                        sign_json = json.loads(s_resp2.read().decode("utf-8", errors="replace"))
                        break
                    elif s_resp2.status in (429, 502, 503, 504) and attempt < 1:
                        time.sleep(1.5)
                        continue
            except urllib.error.HTTPError as he:
                if he.code in (429, 502, 503, 504) and attempt < 1:
                    time.sleep(1.5)
                    continue
                return None
            except Exception:
                if attempt < 1:
                    time.sleep(1.5)
                    continue
                return None

    token = sign_json.get("token")
    ex = sign_json.get("ex")
    if not token or not ex:
        return None

    q_dict = dict(urllib.parse.parse_qsl(parsed_cdn.query))
    q_dict["token"] = str(token)
    q_dict["ex"] = str(ex)
    final_query = urllib.parse.urlencode(q_dict)
    direct_cdn_url = urllib.parse.urlunparse((
        parsed_cdn.scheme,
        parsed_cdn.netloc,
        parsed_cdn.path,
        parsed_cdn.params,
        final_query,
        parsed_cdn.fragment
    ))

    extracted_name = ""
    m_h1 = re.search(r'<h1[^>]*>([^<]+)</h1>', page_html, re.IGNORECASE)
    if m_h1:
        extracted_name = html.unescape(m_h1.group(1)).strip()
    if not extracted_name:
        m_title = re.search(r'<title[^>]*>([^<]+)</title>', page_html, re.IGNORECASE)
        if m_title:
            extracted_name = html.unescape(m_title.group(1)).strip()
    if not extracted_name:
        extracted_name = urllib.parse.unquote(os.path.basename(parsed_cdn.path))

    return {
        "url": direct_cdn_url,
        "filename": extracted_name,
        "referer": item_url
    }


def download_direct_with_aria2_or_curl(
    url: str,
    job_dir: str,
    preferred_name: str,
    job_id: str,
    referer: Optional[str] = None,
    cookies: Optional[str] = None,
    user_agent: Optional[str] = None,
    re_resolve_fn: Optional[Callable[[], Optional[Dict[str, Any]]]] = None,
    root_host: str = ""
) -> bool:
    valid_exts = (
        ".mp4", ".mkv", ".webm", ".mov", ".m4v", ".ts",
        ".zip", ".rar", ".7z", ".tar", ".gz",
        ".jpg", ".jpeg", ".png", ".webp", ".gif",
        ".mp3", ".m4a", ".flac", ".wav",
        ".pdf", ".txt", ".json", ".csv"
    )
    parsed = urllib.parse.urlparse(url)
    cdn_fn = os.path.basename(parsed.path or "")
    cdn_ext = os.path.splitext(cdn_fn)[1].lower()

    target_fn = ""
    if preferred_name:
        sanitized_pref = sanitize_filename(preferred_name)
        if any(sanitized_pref.lower().endswith(ext) for ext in valid_exts):
            target_fn = sanitized_pref
        elif cdn_ext in valid_exts:
            target_fn = f"{sanitized_pref}{cdn_ext}"
        else:
            target_fn = sanitized_pref

    if not target_fn or not any(target_fn.lower().endswith(ext) for ext in valid_exts):
        if cdn_fn and any(cdn_fn.lower().endswith(ext) for ext in valid_exts):
            target_fn = sanitize_filename(cdn_fn)
        else:
            target_fn = f"media_{job_id[:8]}.mp4"

    ua = user_agent or "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36"
    cur_url = url
    cur_referer = referer
    re_resolved_once = False

    def _try_re_resolve() -> bool:
        nonlocal cur_url, cur_referer, re_resolved_once
        if re_resolved_once or re_resolve_fn is None:
            return False
        re_resolved_once = True
        try:
            call_api(f"/internal/update/{job_id}", {
                "phase_detail": "Refreshing signed CDN link..."
            })
            fresh = re_resolve_fn()
            if fresh and fresh.get("url"):
                cur_url = fresh["url"]
                if fresh.get("referer"):
                    cur_referer = fresh["referer"]
                return True
        except Exception:
            pass
        return False

    def _has_valid_partial_file(p: pathlib.Path) -> bool:
        try:
            if not p.is_file() or p.stat().st_size <= 256 * 1024:
                return False
            with open(p, "rb") as fh:
                hdr = fh.read(256).strip().lower()
            if hdr.startswith((b"<!doc", b"<html", b"<head", b"<?xml", b'{"error')):
                return False
            return True
        except Exception:
            return False

    aria2_bin = shutil.which("aria2c")
    if aria2_bin:
        backoff_count = 0
        for conns in (12, 6, 2):
            existing_target = pathlib.Path(job_dir) / target_fn
            existing_ctrl = pathlib.Path(job_dir) / f"{target_fn}.aria2"
            if existing_target.exists() and not existing_ctrl.exists() and not _has_valid_partial_file(existing_target):
                _clear_job_dir(job_dir)
            max_tries, retry_wait = ("4", "1") if conns >= 6 else ("6", "2")
            cmd_a2 = [
                aria2_bin,
                "--continue=true",
                "-x", str(conns),
                "-s", str(conns),
                "-k", "4M",
                "--optimize-concurrent-downloads=true",
                "--stream-piece-selector=inorder",
                "--disk-cache=64M",
                "--disable-ipv6=true",
                f"--max-tries={max_tries}",
                f"--retry-wait={retry_wait}",
                "--allow-overwrite=true",
                "--auto-file-renaming=false",
                "--file-allocation=none",
                "--connect-timeout=20",
                "--timeout=30",
                "--show-console-readout=true",
                "--summary-interval=1",
                "--dir", job_dir,
                "--out", target_fn,
                f"--user-agent={ua}",
                "--header=Accept-Language: en-US,en;q=0.9"
            ]
            if cur_referer:
                cmd_a2.append(f"--header=Referer: {cur_referer}")
            if cookies:
                cmd_a2.append(f"--header=Cookie: {cookies}")
            cmd_a2.append(cur_url)

            dl_stats: Dict[str, Any] = {}
            ret_a2, stderr_a2 = run_process_with_heartbeat(
                cmd_a2, job_id, f"Downloading directly via aria2c ({conns} conns)...",
                timeout_sec=2250.0, watch_dir=job_dir, stats_out=dl_stats
            )
            if ret_a2 == 0:
                cand_files = [
                    f for f in pathlib.Path(job_dir).rglob("*")
                    if f.is_file() and f.suffix.lower() != ".aria2" and f.stat().st_size > 50 * 1024
                ]
                if cand_files:
                    largest = max(cand_files, key=lambda f: f.stat().st_size)
                    ok_comp, _ = validate_transfer_completeness(
                        largest,
                        expected_size_bytes=0,
                        expected_duration_sec=0,
                        reported_exact_total_bytes=dl_stats.get("max_exact_total_bytes", 0),
                        enforce_expected_size=False
                    )
                    if ok_comp:
                        return True
            else:
                if root_host:
                    maybe_report_host_cooldown(root_host, stderr_a2)
                is_rl = _is_transient_rate_limit(stderr_a2)
                is_expired = bool(re.search(r'(?:status(?:\s+code)?[:=\s]+(?:403|410)|errorcode=22)', stderr_a2 or "", re.I))
                if is_rl:
                    backoff_s = 8 if backoff_count == 0 else 16
                    backoff_count += 1
                    call_api(f"/internal/update/{job_id}", {
                        "phase_detail": f"CDN busy — backing off {backoff_s}s..."
                    })
                    time.sleep(backoff_s)
                if is_rl or is_expired:
                    _try_re_resolve()
            # Preserve valid partial files & .aria2 control state across tier step-downs so aria2c resumes!
            if existing_target.exists() and not existing_ctrl.exists() and not _has_valid_partial_file(existing_target):
                _clear_job_dir(job_dir)

    # Step 3: Resumable streaming fallback (curl_cffi Chrome TLS first, then urllib; 256 KiB chunks)
    target_path = pathlib.Path(job_dir) / target_fn
    ctrl_path = pathlib.Path(job_dir) / f"{target_fn}.aria2"
    if ctrl_path.exists() or not _has_valid_partial_file(target_path):
        _clear_job_dir(job_dir)
        dl_bytes = 0
    else:
        dl_bytes = target_path.stat().st_size
    tot_len = 0

    for u_attempt in range(5):
        if tot_len > 0 and dl_bytes >= tot_len:
            break
        headers = {
            "User-Agent": ua,
            "Accept-Language": "en-US,en;q=0.9",
        }
        if cur_referer:
            headers["Referer"] = cur_referer
        if cookies:
            headers["Cookie"] = cookies
        if dl_bytes > 0:
            headers["Range"] = f"bytes={dl_bytes}-"

        # 3a: Try curl_cffi Chrome-impersonated Range streaming first (faster & bypasses TLS blocks)
        cffi_used = False
        try:
            from curl_cffi import requests as cffi_requests  # type: ignore
            cffi_resp = cffi_requests.get(
                cur_url,
                headers={k: v for k, v in headers.items() if k.lower() != "user-agent"},
                impersonate="chrome",
                timeout=(15, 45),
                allow_redirects=True,
                stream=True,
            )
            cffi_used = True
            try:
                sc = int(getattr(cffi_resp, "status_code", 0) or 0)
                if root_host:
                    if sc == 429:
                        report_host_cooldown(root_host, 60, "Rate limited (429)")
                    elif sc in (503, 509):
                        report_host_cooldown(root_host, 30, f"Origin overloaded ({sc})")
                if sc == 416 and tot_len > 0 and dl_bytes >= tot_len:
                    break
                if sc in (403, 410, 429, 503) and u_attempt < 3:
                    if sc in (429, 503):
                        time.sleep(8)
                    _try_re_resolve()
                    continue
                if sc in (200, 206):
                    cr_hdr = cffi_resp.headers.get("content-range", "")
                    m_cr = re.search(r'/(\d+)\s*$', cr_hdr)
                    if m_cr:
                        tot_len = int(m_cr.group(1))
                    elif sc == 200:
                        cl_val = int(cffi_resp.headers.get("content-length", "0") or "0")
                        if cl_val > 0:
                            tot_len = cl_val
                    if dl_bytes > 0 and sc == 200:
                        dl_bytes = 0
                        open_mode = "wb"
                    else:
                        open_mode = "ab" if dl_bytes > 0 else "wb"
                    last_hb_bytes = dl_bytes
                    last_active = time.monotonic()
                    last_hb = time.monotonic()
                    got_this_pass = 0
                    with open(target_path, open_mode) as out_f:
                        for chunk in cffi_resp.iter_content(chunk_size=256 * 1024):
                            if not chunk:
                                continue
                            out_f.write(chunk)
                            n_b = len(chunk)
                            dl_bytes += n_b
                            got_this_pass += n_b
                            last_active = time.monotonic()
                            now = time.monotonic()
                            if now - last_hb >= 0.6:
                                elapsed = max(0.001, now - last_hb)
                                bytes_diff = dl_bytes - last_hb_bytes
                                speed_bps = bytes_diff / elapsed
                                speed_text = f"{speed_bps / (1024 * 1024):.1f} MB/s" if speed_bps >= 1024 * 1024 else f"{speed_bps / 1024:.0f} KB/s"
                                last_hb = now
                                last_hb_bytes = dl_bytes
                                dl_pct = (dl_bytes / tot_len * 100.0) if tot_len > 0 else 0.0
                                call_api(f"/internal/update/{job_id}", {
                                    "progress": min(99.0, max(0.0, dl_pct)),
                                    "downloaded_bytes": dl_bytes,
                                    "total_bytes": tot_len,
                                    "speed_text": speed_text,
                                    "phase_detail": "Downloading"
                                })
                            if time.monotonic() - last_active > 45:
                                raise TimeoutError("Stall watchdog triggered in streaming download")
                    if tot_len > 0 and dl_bytes >= tot_len:
                        break
                    if tot_len == 0 and got_this_pass > 50 * 1024:
                        break
                    if got_this_pass > 0 and u_attempt < 4:
                        time.sleep(1.5)
                        continue
            finally:
                try:
                    cffi_resp.close()
                except Exception:
                    pass
        except ImportError:
            cffi_used = False
        except Exception:
            if dl_bytes > 0 and u_attempt < 4:
                time.sleep(1.5)
                continue
            cffi_used = False

        if cffi_used:
            continue

        try:
            req = urllib.request.Request(cur_url, headers=headers)
            with urllib.request.urlopen(req, timeout=25) as resp:
                if resp.status in (200, 206):
                    cr_hdr = resp.headers.get("Content-Range", "")
                    m_cr = re.search(r'/(\d+)\s*$', cr_hdr)
                    if m_cr:
                        tot_len = int(m_cr.group(1))
                    elif resp.status == 200:
                        cl_val = int(resp.headers.get("Content-Length", "0") or "0")
                        if cl_val > 0:
                            tot_len = cl_val

                    if dl_bytes == 0:
                        cd_header = resp.headers.get("Content-Disposition", "")
                        if "filename=" in cd_header:
                            m_fn = re.search(r'filename=["\']?([^"\';\r\n]+)', cd_header)
                            if m_fn:
                                cd_fn = sanitize_filename(m_fn.group(1).strip())
                                if any(cd_fn.lower().endswith(ext) for ext in valid_exts):
                                    target_fn = cd_fn
                                    target_path = pathlib.Path(job_dir) / target_fn

                    if dl_bytes > 0 and resp.status == 200:
                        dl_bytes = 0
                        open_mode = "wb"
                    else:
                        open_mode = "ab" if dl_bytes > 0 else "wb"

                    last_hb_bytes = dl_bytes
                    last_active = time.monotonic()
                    last_hb = time.monotonic()
                    got_this_pass = 0
                    with open(target_path, open_mode) as out_f:
                        while True:
                            chunk = resp.read(256 * 1024)
                            if not chunk:
                                break
                            out_f.write(chunk)
                            n_b = len(chunk)
                            dl_bytes += n_b
                            got_this_pass += n_b
                            last_active = time.monotonic()
                            now = time.monotonic()
                            if now - last_hb >= 0.6:
                                elapsed = max(0.001, now - last_hb)
                                bytes_diff = dl_bytes - last_hb_bytes
                                speed_bps = bytes_diff / elapsed
                                speed_text = f"{speed_bps / (1024 * 1024):.1f} MB/s" if speed_bps >= 1024 * 1024 else f"{speed_bps / 1024:.0f} KB/s"
                                last_hb = now
                                last_hb_bytes = dl_bytes

                                dl_pct = (dl_bytes / tot_len * 100.0) if tot_len > 0 else 0.0
                                call_api(f"/internal/update/{job_id}", {
                                    "progress": min(99.0, max(0.0, dl_pct)),
                                    "downloaded_bytes": dl_bytes,
                                    "total_bytes": tot_len,
                                    "speed_text": speed_text,
                                    "phase_detail": "Downloading"
                                })
                            if time.monotonic() - last_active > 45:
                                raise TimeoutError("Stall watchdog triggered in streaming download")

                    if tot_len > 0 and dl_bytes >= tot_len:
                        break
                    if tot_len == 0 and got_this_pass > 50 * 1024:
                        break
                    if got_this_pass > 0 and u_attempt < 4:
                        time.sleep(2.0)
                        continue
                    break
        except urllib.error.HTTPError as he:
            if root_host:
                if he.code == 429:
                    report_host_cooldown(root_host, 60, "Rate limited (429)")
                elif he.code in (503, 509):
                    report_host_cooldown(root_host, 30, f"Origin overloaded ({he.code})")
            if he.code == 416 and tot_len > 0 and dl_bytes >= tot_len:
                break
            if u_attempt < 3 and he.code in (403, 410, 429, 503):
                if he.code in (429, 503):
                    time.sleep(8)
                _try_re_resolve()
                continue
            break
        except Exception:
            if dl_bytes > 0 and u_attempt < 4:
                time.sleep(2.0)
                continue
            break

    if target_path.is_file() and target_path.stat().st_size > 50 * 1024:
        actual_sz = target_path.stat().st_size
        if tot_len >= 5 * 1024 * 1024 and actual_sz < int(tot_len * 0.95):
            _clear_job_dir(job_dir)
            return False
        return True

    _clear_job_dir(job_dir)
    # Universal 0-byte Edge relay fallback for direct media/file hosts blocked on Azure
    if dl_bytes < 50 * 1024 and _is_relayable_direct_url(cur_url):
        ok_rel, _ = download_url_via_edge_relay(
            cur_url, job_dir, target_fn, job_id,
            referer=cur_referer, cookies=cookies, user_agent=ua,
        )
        if ok_rel:
            return True
    return False


def is_valid_upload_candidate(
    file_path: pathlib.Path,
    plugin: str,
    expected_is_direct_doc: bool
) -> Tuple[bool, str]:
    if not file_path.is_file():
        return False, "Not a file"

    suffix_low = file_path.suffix.lower()

    forbidden_suffixes = {
        ".unknown_video", ".html", ".htm", ".xhtml", ".part",
        ".ytdl", ".tmp", ".log", ".db", ".sqlite", ".sqlite3",
        ".ini", ".cfg", ".yaml", ".yml", ".aria2",
        ".php", ".php5", ".phtml", ".ashx", ".cgi", ".aspx", ".asp", ".jsp"
    }
    if suffix_low in forbidden_suffixes:
        return False, f"Forbidden file extension: {suffix_low}"

    if not expected_is_direct_doc:
        doc_suffixes = {".txt", ".json", ".xml", ".csv"}
        if suffix_low in doc_suffixes:
            return False, f"Unexpected metadata/text file in media download: {suffix_low}"

    size = file_path.stat().st_size
    if size == 0:
        return False, "Zero-byte file"

    try:
        with open(file_path, "rb") as f:
            header = f.read(512).strip().lower()
            if (
                header.startswith(b"<!doc")
                or header.startswith(b"<html")
                or header.startswith(b"<head")
                or header.startswith(b"<script")
                or header.startswith(b"<?xml")
                or header.startswith(b'{"error')
            ):
                return False, "File content is HTML/XML/JSON error page instead of media"
    except Exception as e:
        return False, f"Could not inspect file header: {e}"

    video_exts = {".mp4", ".mkv", ".webm", ".mov", ".m4v", ".ts", ".avi", ".flv"}
    if suffix_low in video_exts or not expected_is_direct_doc:
        if size < 50 * 1024:
            return False, f"File size too small ({size} bytes < 50 KB minimum)"

    return True, ""


def _normalize_unusual_video_ext(job_dir: str) -> None:
    """Probes unusual/empty/mangled-extension downloads via ffprobe and renames verified video files."""
    target_suffixes = {
        ".php", ".php5", ".phtml", ".ashx", ".cgi", ".aspx", ".asp", ".jsp",
        ".bin", ".unknown_video", ""
    }
    known_skip_suffixes = {
        ".mp4", ".mkv", ".webm", ".mov", ".m4v", ".ts", ".avi", ".flv",
        ".zip", ".rar", ".7z", ".pdf", ".txt", ".json", ".csv",
        ".doc", ".docx", ".xls", ".xlsx", ".epub",
        ".jpg", ".jpeg", ".png", ".webp", ".gif",
        ".part", ".ytdl", ".aria2", ".tmp",
        ".html", ".htm", ".xhtml", ".log", ".db", ".sqlite", ".sqlite3",
        ".ini", ".cfg", ".yaml", ".yml"
    }
    skip_prefixes = (
        b"<!doc", b"<html", b"<head", b"<script", b"<?php", b"<?xml", b'{"error'
    )
    job_path = pathlib.Path(job_dir)
    if not job_path.exists():
        return

    for p in list(job_path.rglob("*")):
        if not p.is_file():
            continue
        suf = p.suffix.lower()
        if suf in known_skip_suffixes and suf not in target_suffixes:
            continue
        try:
            if p.stat().st_size < 50 * 1024:
                continue
            with open(p, "rb") as f:
                raw_header = f.read(512)
            prefix = raw_header.strip().lower()
            if any(prefix.startswith(sp) for sp in skip_prefixes):
                continue

            ext = ""
            ffprobe_bin = shutil.which("ffprobe")
            if ffprobe_bin:
                try:
                    proc = subprocess.run(
                        [
                            ffprobe_bin, "-v", "error", "-select_streams", "v:0",
                            "-show_entries", "stream=codec_type,codec_name:format=format_name",
                            "-of", "json", str(p)
                        ],
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.DEVNULL,
                        timeout=15,
                    )
                    if proc.returncode == 0:
                        info = json.loads(proc.stdout.decode("utf-8", errors="replace"))
                        streams = info.get("streams") or []
                        if any(s.get("codec_type") == "video" for s in streams):
                            fmt_name = (info.get("format") or {}).get("format_name", "").lower()
                            if "webm" in fmt_name:
                                ext = ".webm"
                            elif "matroska" in fmt_name:
                                ext = ".mkv"
                            else:
                                ext = ".mp4"
                except Exception:
                    ext = ""

            # Magic-byte fallback if ffprobe is unavailable or failed on a quirky header
            if not ext:
                if len(raw_header) >= 12 and raw_header[4:8] == b"ftyp":
                    ext = ".mp4"
                elif len(raw_header) >= 4 and raw_header[:4] == b"\x1a\x45\xdf\xa3":
                    ext = ".webm" if b"webm" in raw_header[:64].lower() else ".mkv"

            if not ext:
                continue

            base_stem = p.stem or "video"
            target = p.with_name(f"{base_stem}{ext}")
            idx = 1
            while target.exists() and target != p:
                target = p.with_name(f"{base_stem}_{idx}{ext}")
                idx += 1
            if target != p:
                p.rename(target)
        except Exception:
            continue


def valid_upload_candidates(
    job_dir: str,
    plugin: str,
    expected_is_direct_doc: bool
) -> List[pathlib.Path]:
    _normalize_unusual_video_ext(job_dir)
    candidates = []
    for f in pathlib.Path(job_dir).rglob("*"):
        if f.is_file():
            ok, _ = is_valid_upload_candidate(f, plugin, expected_is_direct_doc)
            if ok:
                candidates.append(f)
    return candidates


def _bg_upload_task(
    job_id: str,
    file_path: str,
    final_fn: str,
    folder_id: str,
    fsize: int,
    job_dir: str,
    cdl_appdata_dir: str,
    uploader: GoogleDriveUploader
) -> None:
    try:
        def on_upload_prog(pct, uploaded_b, tot_b, speed_text=""):
            payload: Dict[str, Any] = {
                "progress": pct,
                "downloaded_bytes": uploaded_b,
                "total_bytes": tot_b,
                "phase_detail": "Uploading to Drive"
            }
            if speed_text:
                payload["speed_text"] = speed_text
            call_api(f"/internal/update/{job_id}", payload)

        res = uploader.upload_file(file_path, final_fn, folder_id, job_id, on_progress=on_upload_prog)
        if not res or not res.get("id"):
            raise RuntimeError("Google Drive upload failed to return file ID")

        log_state(job_id, "completed")
        call_api(f"/internal/update/{job_id}", {
            "status": "completed",
            "filename": final_fn,
            "progress": 100.0,
            "downloaded_bytes": fsize,
            "total_bytes": fsize,
            "verified_size_bytes": fsize,
            "speed_text": "",
            "phase_detail": "Saved to Drive"
        })
    except ControlAbort as ca:
        log_state(job_id, ca.signal)
        abort_active_resources(job_id=job_id)
    except Exception as e:
        log_state(job_id, "failed")
        clean_err = sanitize_text(str(e))
        try:
            call_api(f"/internal/update/{job_id}", {
                "status": "failed",
                "error": clean_err,
                "speed_text": ""
            })
        except Exception:
            pass
    finally:
        shutil.rmtree(job_dir, ignore_errors=True)
        shutil.rmtree(cdl_appdata_dir, ignore_errors=True)


def execute_single_download(
    job: Dict[str, Any],
    uploader: GoogleDriveUploader,
    upload_pool: Optional[concurrent.futures.ThreadPoolExecutor] = None,
    pending_uploads: Optional[List[concurrent.futures.Future]] = None
) -> None:
    global _CURRENT_SUBPROC
    job_id = job["job_id"]
    raw_url = job.get("url", "")
    folder_id = job.get("folder_id", "root")
    title = job.get("title", "")
    filename = job.get("filename", "")
    user_agent = job.get("user_agent")
    referer = job.get("referer")
    cookies = job.get("cookies")
    page_url = job.get("page_url")
    plugin = job.get("plugin", "direct")
    auto_extract = job.get("auto_extract", 0) == 1
    target_height = job.get("target_height") or 1080
    raw_url_height, _ = _infer_media_height_and_fps(raw_url)
    effective_target_height = max(int(target_height or 1080), raw_url_height)
    cookie_hosts = {extract_root_host(u) for u in (raw_url, page_url, referer) if u}
    expected_size_bytes = int(job.get("expected_size_bytes") or 0)
    expected_duration_sec = int(job.get("expected_duration_sec") or 0)

    raw_embeds = job.get("embed_urls")
    embed_urls: List[str] = []
    if isinstance(raw_embeds, str) and raw_embeds.strip():
        try:
            parsed_embeds = json.loads(raw_embeds)
            if isinstance(parsed_embeds, list):
                embed_urls = [u.strip() for u in parsed_embeds if isinstance(u, str) and not _is_junk_embed_url(u)]
        except Exception:
            pass
    elif isinstance(raw_embeds, list):
        embed_urls = [u.strip() for u in raw_embeds if isinstance(u, str) and not _is_junk_embed_url(u)]

    raw_is_manifest = (urllib.parse.urlparse(raw_url).path or "").lower().endswith((".m3u8", ".m3u", ".mpd"))

    root_host = extract_root_host(raw_url)
    job_dir = f"/tmp/drivegrab/{job_id}"
    cdl_appdata_dir = f"/tmp/drivegrab/cdl_app_{job_id}"
    os.makedirs(job_dir, exist_ok=True)
    transferred_to_bg = False

    try:
        log_state(job_id, "downloading")
        call_api(f"/internal/update/{job_id}", {
            "status": "downloading",
            "phase_detail": "Connecting to CDN..."
        })

        safe_name = sanitize_filename(filename or title)
        safe_stem = _strip_media_ext(safe_name).replace("%", "%%")
        out_tmpl = f"{safe_stem}.%(ext)s" if safe_stem else "%(title)s.%(ext)s"

        success = False
        primary_stderr = ""
        fallback_stderr = ""
        completeness_err = ""

        expected_is_direct_doc = (plugin == "direct") and (
            urllib.parse.urlparse(raw_url).path.lower().endswith(
                (".pdf", ".txt", ".json", ".csv", ".doc", ".docx", ".xls", ".xlsx", ".epub")
            )
        )

        is_crawled_item = plugin in ("webpage_crawl", "tube_grid", "ytdlp_playlist", "browser_batch")
        clean_cookies = strip_ip_bound_waf_cookies(cookies) or None

        # 1. Cyberlocker / multi-file host lane
        if plugin == "cyberdrop-dl" or is_cyberdrop_supported_host(raw_url):
            parsed_raw = urllib.parse.urlparse(raw_url)
            is_item_page = any(parsed_raw.path.startswith(prefix) for prefix in ("/f/", "/v/"))

            # Step 1: Signed-media item page direct resolution
            if is_item_page:
                log_state(job_id, "resolving_signed_media")
                call_api(f"/internal/update/{job_id}", {
                    "phase_detail": "Resolving signed CDN direct media..."
                })
                resolved = resolve_signed_media_item(raw_url, cookies=cookies or "", user_agent=user_agent or "")
                if resolved and resolved.get("is_maintenance"):
                    raise RuntimeError("Host server is currently under maintenance")
                if resolved and resolved.get("url"):
                    direct_url = resolved["url"]
                    safe_stem_check, _ = GoogleDriveUploader._split_filename_stem_ext(safe_name)
                    if re.search(r'\s+\(\d+\)$', safe_stem_check):
                        pref_name = safe_name
                    else:
                        pref_name = resolved.get("filename") or safe_name
                    success = download_direct_with_aria2_or_curl(
                        direct_url, job_dir, pref_name, job_id,
                        referer=resolved.get("referer") or raw_url,
                        cookies=cookies, user_agent=user_agent,
                        re_resolve_fn=lambda: resolve_signed_media_item(raw_url, cookies=clean_cookies or "", user_agent=user_agent or ""),
                        root_host=root_host
                    )

            # Step 2: Cyberdrop-dl invocation
            if not success:
                cyberdrop_bin = shutil.which("cyberdrop-dl") or str(pathlib.Path(sys.executable).parent / "cyberdrop-dl")
                cd_cmd = _build_cyberdrop_cmd(cyberdrop_bin, job_dir, cdl_appdata_dir, raw_url)
                ret, primary_stderr = run_process_with_heartbeat(
                    cd_cmd, job_id, "Downloading via cyberdrop-dl...",
                    timeout_sec=900.0, watch_dir=job_dir
                )
                if _is_http_429(primary_stderr):
                    report_host_cooldown(root_host, 60, "Rate limited (429)")
                if ret == 0 and len(valid_upload_candidates(job_dir, plugin, expected_is_direct_doc)) > 0:
                    success = True

            # Step 3: Playwright fallback for cyberlocker
            if not success:
                log_state(job_id, "resolving_stream")
                call_api(f"/internal/update/{job_id}", {
                    "phase_detail": "Resolving stream via headless browser..."
                })
                pw_stream = resolve_with_playwright(
                    [raw_url], raw_url, clean_cookies or "", user_agent or "",
                    target_height=target_height
                )
                if pw_stream and pw_stream.get("url"):
                    stream_url = pw_stream["url"]
                    pw_ref = pw_stream.get("referer") or raw_url
                    pw_cook = pw_stream.get("cookies") or clean_cookies
                    pw_ua = pw_stream.get("user_agent") or user_agent
                    success = download_direct_with_aria2_or_curl(
                        stream_url, job_dir, safe_name, job_id,
                        referer=pw_ref, cookies=pw_cook, user_agent=pw_ua,
                        root_host=root_host
                    )
                    if not success:
                        _clear_job_dir(job_dir)
                        ok_pw, err_pw, c_err_pw = _run_ytdlp_with_speed_ladder(
                            stream_url, job_dir, out_tmpl, job_id, plugin, expected_is_direct_doc,
                            target_height=target_height, user_agent=pw_ua, referer=pw_ref, cookies=pw_cook,
                            timeout_sec=900.0, initial_phase_detail="Downloading resolved stream...",
                            expected_size_bytes=expected_size_bytes,
                            expected_duration_sec=expected_duration_sec,
                            enforce_expected_size=False,
                            root_host=root_host
                        )
                        if ok_pw:
                            success = True
                        else:
                            if err_pw:
                                fallback_stderr += f"\n{err_pw}"
                            if c_err_pw and not completeness_err:
                                completeness_err = c_err_pw

            # Step 4: Strict Lane Separation - NEVER fall through to generic yt-dlp on cyberlocker item pages!
            if not success:
                cyber_err = "Could not resolve downloadable media from host page"
                if _try_handoff_to_alt_runner(job_id, cyber_err):
                    return
                raise RuntimeError(cyber_err)

        elif plugin == "gallery-dl":
            gallery_dl_bin = shutil.which("gallery-dl") or str(pathlib.Path(sys.executable).parent / "gallery-dl")
            g_cmd = [gallery_dl_bin, "--retries", "5", "-d", job_dir]
            if user_agent:
                g_cmd.extend(["-o", f"extractor.user-agent={user_agent}"])
            g_cmd.append(raw_url)
            ret, primary_stderr = run_process_with_heartbeat(
                g_cmd, job_id, "Downloading via gallery-dl...",
                timeout_sec=900.0, watch_dir=job_dir
            )
            if _is_http_429(primary_stderr):
                report_host_cooldown(root_host, 60, "Rate limited (429)")
            if ret == 0 and len(valid_upload_candidates(job_dir, plugin, expected_is_direct_doc)) > 0:
                success = True

        else:
            # Generic yt-dlp lane (adaptive 16 -> 8 -> 4 -> 1 speed ladder + completeness gate)
            parsed_raw_path = (urllib.parse.urlparse(raw_url).path or "").lower()
            is_eporner_page = (
                "eporner.com" in root_host
                and bool(_extract_eporner_video_id(raw_url))
                and "/dload/" not in parsed_raw_path
            )
            is_eporner_sniffed_av1 = (
                "eporner.com" in raw_url.lower()
                and ("-av1." in raw_url.lower() or "_av1." in raw_url.lower())
                and bool(_extract_eporner_video_id(page_url or ""))
            )

            # Single-video sniffed Eporner AV1 stream -> upgrade to H.264 via watch page first (AV1 remains fallback)
            if is_eporner_sniffed_av1 and page_url:
                log_state(job_id, "eporner_h264_upgrade")
                call_api(f"/internal/update/{job_id}", {
                    "phase_detail": "Preferring H.264 stream over AV1..."
                })
                ep_up = resolve_eporner_streams(
                    page_url,
                    cookies=clean_cookies,
                    user_agent=user_agent,
                    target_height=effective_target_height,
                )
                if ep_up and ep_up.get("urls"):
                    failed_ep_hosts: set = set()
                    for cand_u in ep_up["urls"][:3]:
                        c_host = (urllib.parse.urlparse(cand_u).hostname or "").lower()
                        if c_host and c_host in failed_ep_hosts:
                            continue
                        _clear_job_dir(job_dir)
                        ok_ep, err_ep, c_err_ep = _run_ytdlp_with_speed_ladder(
                            cand_u, job_dir, out_tmpl, job_id, plugin, expected_is_direct_doc,
                            target_height=effective_target_height,
                            user_agent=None,
                            referer=ep_up["referer"],
                            cookies=(ep_up.get("cookies") or None),
                            impersonate="chrome",
                            timeout_sec=900.0,
                            initial_phase_detail="Downloading H.264 stream...",
                            expected_size_bytes=0,
                            expected_duration_sec=expected_duration_sec,
                            enforce_expected_size=False,
                            root_host=root_host
                        )
                        if ok_ep:
                            success = True
                            break
                        if c_host and "timed out" in (err_ep or "").lower():
                            failed_ep_hosts.add(c_host)

            is_kvs_stream_url = ("/get_stream/" in parsed_raw_path or "/get_file/" in parsed_raw_path)
            primary_impersonate = "chrome" if (is_eporner_page or is_kvs_stream_url) else None
            primary_ua = None if primary_impersonate else user_agent
            primary_ref = None if is_eporner_page else referer
            primary_cookies = clean_cookies if is_crawled_item else cookies
            skip_playwright_on_blackhole = False
            skip_primary_ytdlp = False
            tried_http_page_resolve = False
            upstream_dead_error = ""
            last_direct_candidate: Optional[Tuple[str, Optional[str], Optional[str], Optional[str]]] = (
                (raw_url, primary_ref, primary_cookies, primary_ua)
                if _is_relayable_direct_url(raw_url)
                else None
            )

            # Native-first HTTPS Eporner /xhr/video/ resolver (skips yt-dlp EpornerIE hash failures on Azure!)
            ep_direct_timed_out = False
            ep_vid_for_relay = _extract_eporner_video_id(raw_url) or _extract_eporner_video_id(page_url or "")
            if not success and is_eporner_page and ep_vid_for_relay:
                log_state(job_id, "eporner_xhr_primary")
                call_api(f"/internal/update/{job_id}", {
                    "phase_detail": "Resolving Eporner H.264 stream..."
                })
                ep_res = resolve_eporner_streams(
                    raw_url,
                    cookies=clean_cookies,
                    user_agent=user_agent,
                    target_height=effective_target_height,
                )
                if ep_res and ep_res.get("urls"):
                    failed_ep_hosts: set = set()
                    failed_ep_ips: set = set()
                    for cand_u in ep_res["urls"][:3]:
                        c_host = (urllib.parse.urlparse(cand_u).hostname or "").lower()
                        c_ip = _resolve_host_ip_safe(c_host)
                        if (c_host and c_host in failed_ep_hosts) or (c_ip and c_ip in failed_ep_ips):
                            continue
                        _clear_job_dir(job_dir)
                        is_hls_cand = ".m3u8" in cand_u.lower()
                        call_api(f"/internal/update/{job_id}", {
                            "progress": 0.0,
                            "downloaded_bytes": 0,
                            "total_bytes": 0,
                            "speed_text": "",
                            "phase_detail": "Downloading via Eporner HLS mirror..." if is_hls_cand else "Downloading Eporner H.264 stream..."
                        })
                        ok_ep, err_ep, c_err_ep = _run_ytdlp_with_speed_ladder(
                            cand_u, job_dir, out_tmpl, job_id, plugin, expected_is_direct_doc,
                            target_height=effective_target_height,
                            user_agent=None,
                            referer=ep_res["referer"],
                            cookies=(ep_res.get("cookies") or None),
                            impersonate="chrome",
                            timeout_sec=900.0,
                            initial_phase_detail="Downloading via Eporner HLS mirror..." if is_hls_cand else "Downloading Eporner H.264 stream...",
                            expected_size_bytes=0,
                            expected_duration_sec=expected_duration_sec,
                            enforce_expected_size=False,
                            root_host=root_host
                        )
                        if ok_ep:
                            success = True
                            break
                        if err_ep:
                            primary_stderr = err_ep if not primary_stderr else f"{primary_stderr}\n{err_ep}"
                        if c_err_ep and not completeness_err:
                            completeness_err = c_err_ep
                        if _is_zero_byte_connect_timeout(err_ep or "", {}, job_dir):
                            ep_direct_timed_out = True
                            if c_host:
                                failed_ep_hosts.add(c_host)
                            if c_ip:
                                failed_ep_ips.add(c_ip)

                    # If direct Azure -> Eporner CDN timed out at 0 bytes, route via Edge streaming relay!
                    if not success and ep_direct_timed_out:
                        skip_playwright_on_blackhole = True
                        ok_rel, err_rel = download_eporner_via_edge_relay(
                            ep_vid_for_relay,
                            job_dir,
                            safe_name,
                            job_id,
                            target_height=effective_target_height,
                        )
                        if ok_rel:
                            success = True
                        elif err_rel:
                            fallback_stderr += f"\n{err_rel}"

            # Fast-path single sniffed stream-proxy URLs (unwrap 302 or skip IP-bound phone md5= URLs)
            if not success and not is_crawled_item and _is_stream_proxy_url(raw_url):
                if "/get_stream/" in parsed_raw_path and "md5=" in raw_url.lower() and page_url and page_url != raw_url:
                    skip_primary_ytdlp = True
                    log_state(job_id, "proxy_page_fastpath")
                    call_api(f"/internal/update/{job_id}", {
                        "phase_detail": "Resolving direct CDN stream..."
                    })
                    px_cookies = clean_cookies if (clean_cookies and extract_root_host(page_url) in cookie_hosts) else None
                    tried_http_page_resolve = True
                    http_res = resolve_media_from_page_http(
                        page_url,
                        referer=page_url,
                        cookies=px_cookies,
                        user_agent=user_agent,
                        target_height=effective_target_height,
                        exclude_url=raw_url,
                    )
                    if http_res and http_res.get("urls"):
                        for cand_u in http_res["urls"][:2]:
                            _clear_job_dir(job_dir)
                            ok_px, err_px, c_err_px = _run_ytdlp_with_speed_ladder(
                                cand_u, job_dir, out_tmpl, job_id, plugin, expected_is_direct_doc,
                                target_height=effective_target_height,
                                user_agent=None,
                                referer=http_res["referer"],
                                cookies=(http_res.get("cookies") or None),
                                impersonate="chrome",
                                timeout_sec=900.0,
                                initial_phase_detail="Downloading direct CDN stream...",
                                expected_size_bytes=0,
                                expected_duration_sec=expected_duration_sec,
                                enforce_expected_size=False,
                                root_host=root_host
                            )
                            if ok_px:
                                success = True
                                break
                            if err_px:
                                primary_stderr = err_px if not primary_stderr else f"{primary_stderr}\n{err_px}"
                            if c_err_px and not completeness_err:
                                completeness_err = c_err_px
                    elif http_res and http_res.get("upstream_error"):
                        upstream_dead_error = http_res["upstream_error"]
                else:
                    px_kind, px_out_u, px_reason = _unwrap_stream_proxy_url(
                        raw_url,
                        referer=(referer or page_url or ""),
                        cookies=(clean_cookies or cookies),
                        user_agent=user_agent,
                    )
                    if px_kind == "redirect" and px_out_u:
                        raw_url = px_out_u
                    elif px_kind in ("dead", "rejected") and page_url and page_url != raw_url:
                        skip_primary_ytdlp = True
                        log_state(job_id, "proxy_page_fastpath")
                        call_api(f"/internal/update/{job_id}", {
                            "phase_detail": "Resolving direct CDN stream..."
                        })
                        px_cookies = clean_cookies if (clean_cookies and extract_root_host(page_url) in cookie_hosts) else None
                        tried_http_page_resolve = True
                        http_res = resolve_media_from_page_http(
                            page_url,
                            referer=page_url,
                            cookies=px_cookies,
                            user_agent=user_agent,
                            target_height=effective_target_height,
                            exclude_url=raw_url,
                        )
                        if http_res and http_res.get("urls"):
                            for cand_u in http_res["urls"][:2]:
                                _clear_job_dir(job_dir)
                                ok_px, err_px, c_err_px = _run_ytdlp_with_speed_ladder(
                                    cand_u, job_dir, out_tmpl, job_id, plugin, expected_is_direct_doc,
                                    target_height=effective_target_height,
                                    user_agent=None,
                                    referer=http_res["referer"],
                                    cookies=(http_res.get("cookies") or None),
                                    impersonate="chrome",
                                    timeout_sec=900.0,
                                    initial_phase_detail="Downloading direct CDN stream...",
                                    expected_size_bytes=0,
                                    expected_duration_sec=expected_duration_sec,
                                    enforce_expected_size=False,
                                    root_host=root_host
                                )
                                if ok_px:
                                    success = True
                                    break
                                if err_px:
                                    primary_stderr = err_px if not primary_stderr else f"{primary_stderr}\n{err_px}"
                                if c_err_px and not completeness_err:
                                    completeness_err = c_err_px
                        elif http_res and http_res.get("upstream_error"):
                            upstream_dead_error = http_res["upstream_error"]
                    elif px_kind == "dead":
                        skip_primary_ytdlp = True
                        upstream_dead_error = px_reason

            # Fast-path crawled/batch watch pages for real4kporn.com (skip generic yt-dlp & unwrap 302 -> CDN)
            if not success and is_crawled_item and "real4kporn.com" in root_host:
                log_state(job_id, "kvs_http_primary")
                call_api(f"/internal/update/{job_id}", {
                    "phase_detail": "Resolving direct CDN stream..."
                })
                kvs_cookies = clean_cookies if (clean_cookies and extract_root_host(raw_url) in cookie_hosts) else None
                tried_http_page_resolve = True
                http_res = resolve_media_from_page_http(
                    raw_url,
                    referer=referer or raw_url,
                    cookies=kvs_cookies,
                    user_agent=user_agent,
                    target_height=effective_target_height,
                    exclude_url="",
                )
                if http_res and http_res.get("urls"):
                    skip_primary_ytdlp = True
                    for cand_u in http_res["urls"][:2]:
                        _clear_job_dir(job_dir)
                        ok_kv, err_kv, c_err_kv = _run_ytdlp_with_speed_ladder(
                            cand_u, job_dir, out_tmpl, job_id, plugin, expected_is_direct_doc,
                            target_height=effective_target_height,
                            user_agent=None,
                            referer=http_res["referer"],
                            cookies=(http_res.get("cookies") or None),
                            impersonate="chrome",
                            timeout_sec=900.0,
                            initial_phase_detail="Downloading direct CDN stream...",
                            expected_size_bytes=expected_size_bytes,
                            expected_duration_sec=expected_duration_sec,
                            enforce_expected_size=False,
                            root_host=root_host
                        )
                        if ok_kv:
                            success = True
                            break
                        if err_kv:
                            primary_stderr = err_kv if not primary_stderr else f"{primary_stderr}\n{err_kv}"
                        if c_err_kv and not completeness_err:
                            completeness_err = c_err_kv
                elif http_res and http_res.get("upstream_error"):
                    upstream_dead_error = http_res["upstream_error"]
                    skip_primary_ytdlp = True

            if not success and not skip_primary_ytdlp and not (is_eporner_page and ep_direct_timed_out):
                success, yt_err, c_err_primary = _run_ytdlp_with_speed_ladder(
                    raw_url, job_dir, out_tmpl, job_id, plugin, expected_is_direct_doc,
                    target_height=target_height, user_agent=primary_ua, referer=primary_ref, cookies=primary_cookies,
                    impersonate=primary_impersonate,
                    timeout_sec=2100.0, initial_phase_detail="Downloading via yt-dlp...",
                    expected_size_bytes=expected_size_bytes,
                    expected_duration_sec=expected_duration_sec,
                    enforce_expected_size=(not raw_is_manifest),
                    root_host=root_host
                )
                if yt_err:
                    primary_stderr = yt_err if not primary_stderr else f"{primary_stderr}\n{yt_err}"
                if c_err_primary:
                    completeness_err = c_err_primary

            # Fallback HTTPS Eporner /xhr/video/ + Edge relay for non-watch Eporner URLs (e.g. sniffed CDN timeouts)
            if not success and not is_eporner_page and ("eporner.com" in root_host or "eporner.com" in (page_url or "").lower()):
                ep_source_url = raw_url if _extract_eporner_video_id(raw_url) else (page_url or "")
                ep_vid_fb = _extract_eporner_video_id(ep_source_url)
                if ep_source_url and ep_vid_fb:
                    log_state(job_id, "eporner_xhr_fallback")
                    call_api(f"/internal/update/{job_id}", {
                        "progress": 0.0,
                        "downloaded_bytes": 0,
                        "total_bytes": 0,
                        "speed_text": "",
                        "phase_detail": "Resolving Eporner HD / HLS mirrors..."
                    })
                    ep_res = resolve_eporner_streams(
                        ep_source_url,
                        cookies=clean_cookies,
                        user_agent=user_agent,
                        target_height=effective_target_height,
                    )
                    fb_timed_out = _is_zero_byte_connect_timeout(primary_stderr or "", {}, job_dir)
                    if ep_res and ep_res.get("urls"):
                        failed_ep_hosts = set()
                        failed_ep_ips = set()
                        m_dead_h = re.search(r"host='([^']+eporner\.com)'", primary_stderr or "", re.IGNORECASE)
                        if m_dead_h and fb_timed_out:
                            dh = m_dead_h.group(1).lower()
                            failed_ep_hosts.add(dh)
                            dip = _resolve_host_ip_safe(dh)
                            if dip:
                                failed_ep_ips.add(dip)
                        for cand_u in ep_res["urls"][:3]:
                            c_host = (urllib.parse.urlparse(cand_u).hostname or "").lower()
                            c_ip = _resolve_host_ip_safe(c_host)
                            if (c_host and c_host in failed_ep_hosts) or (c_ip and c_ip in failed_ep_ips):
                                continue
                            _clear_job_dir(job_dir)
                            is_hls_cand = ".m3u8" in cand_u.lower()
                            call_api(f"/internal/update/{job_id}", {
                                "progress": 0.0,
                                "downloaded_bytes": 0,
                                "total_bytes": 0,
                                "speed_text": "",
                                "phase_detail": "Downloading via Eporner HLS mirror..." if is_hls_cand else "Downloading Eporner H.264 stream..."
                            })
                            ok_ep, err_ep, c_err_ep = _run_ytdlp_with_speed_ladder(
                                cand_u, job_dir, out_tmpl, job_id, plugin, expected_is_direct_doc,
                                target_height=effective_target_height,
                                user_agent=None,
                                referer=ep_res["referer"],
                                cookies=(ep_res.get("cookies") or None),
                                impersonate="chrome",
                                timeout_sec=900.0,
                                initial_phase_detail="Downloading via Eporner HLS mirror..." if is_hls_cand else "Downloading Eporner H.264 stream...",
                                expected_size_bytes=0,
                                expected_duration_sec=expected_duration_sec,
                                enforce_expected_size=False,
                                root_host=root_host
                            )
                            if ok_ep:
                                success = True
                                break
                            if err_ep:
                                fallback_stderr += f"\n{err_ep}"
                            if c_err_ep and not completeness_err:
                                completeness_err = c_err_ep
                            if _is_zero_byte_connect_timeout(err_ep or "", {}, job_dir):
                                fb_timed_out = True
                                if c_host:
                                    failed_ep_hosts.add(c_host)
                                if c_ip:
                                    failed_ep_ips.add(c_ip)

                    if not success and fb_timed_out:
                        skip_playwright_on_blackhole = True
                        ok_rel, err_rel = download_eporner_via_edge_relay(
                            ep_vid_fb,
                            job_dir,
                            safe_name,
                            job_id,
                            target_height=effective_target_height,
                        )
                        if ok_rel:
                            success = True
                        elif err_rel:
                            fallback_stderr += f"\n{err_rel}"

            # Fallback handling for crawled item vs sniffed CDN
            if not success and not skip_playwright_on_blackhole:
                if is_crawled_item:
                    if not primary_impersonate:
                        _clear_job_dir(job_dir)
                        log_state(job_id, "item_impersonate_fallback")
                        call_api(f"/internal/update/{job_id}", {
                            "progress": 0.0,
                            "downloaded_bytes": 0,
                            "total_bytes": 0,
                            "speed_text": "",
                            "phase_detail": "Resolving crawled item with browser impersonation..."
                        })
                        ok_imp, err_imp, c_err_imp = _run_ytdlp_with_speed_ladder(
                            raw_url, job_dir, out_tmpl, job_id, plugin, expected_is_direct_doc,
                            target_height=effective_target_height, user_agent=None, referer=referer, cookies=clean_cookies,
                            impersonate="chrome", timeout_sec=900.0,
                            initial_phase_detail="Downloading item via browser impersonation...",
                            expected_size_bytes=expected_size_bytes,
                            expected_duration_sec=expected_duration_sec,
                            enforce_expected_size=False,
                            root_host=root_host
                        )
                        if ok_imp:
                            success = True
                        else:
                            if err_imp:
                                fallback_stderr += f"\n{err_imp}"
                            if c_err_imp and not completeness_err:
                                completeness_err = c_err_imp

                    if not success and not tried_http_page_resolve:
                        # Fast direct-HTTP escaped/KVS source resolver for crawled watch pages before Playwright
                        target_cookies = clean_cookies if (clean_cookies and extract_root_host(raw_url) in cookie_hosts) else None
                        tried_http_page_resolve = True
                        http_res = resolve_media_from_page_http(
                            raw_url,
                            referer=referer or raw_url,
                            cookies=target_cookies,
                            user_agent=user_agent,
                            target_height=effective_target_height,
                            exclude_url="",
                        )
                        if http_res and http_res.get("urls"):
                            for cand_u in http_res["urls"][:2]:
                                _clear_job_dir(job_dir)
                                if _is_relayable_direct_url(cand_u):
                                    last_direct_candidate = (cand_u, http_res["referer"], (http_res.get("cookies") or None), None)
                                call_api(f"/internal/update/{job_id}", {
                                    "progress": 0.0,
                                    "downloaded_bytes": 0,
                                    "total_bytes": 0,
                                    "speed_text": "",
                                    "phase_detail": "Downloading resolved stream..."
                                })
                                ok_h, err_h, c_err_h = _run_ytdlp_with_speed_ladder(
                                    cand_u, job_dir, out_tmpl, job_id, plugin, expected_is_direct_doc,
                                    target_height=effective_target_height,
                                    user_agent=None,
                                    referer=http_res["referer"],
                                    cookies=(http_res.get("cookies") or None),
                                    impersonate="chrome",
                                    timeout_sec=900.0,
                                    initial_phase_detail="Downloading resolved stream...",
                                    expected_size_bytes=expected_size_bytes,
                                    expected_duration_sec=expected_duration_sec,
                                    enforce_expected_size=False,
                                    root_host=root_host
                                )
                                if ok_h:
                                    success = True
                                    break
                                if err_h:
                                    fallback_stderr += f"\n{err_h}"
                                if c_err_h and not completeness_err:
                                    completeness_err = c_err_h
                        elif http_res and http_res.get("upstream_error"):
                            upstream_dead_error = http_res["upstream_error"]
                else:
                    extractor_targets: List[str] = []
                    if page_url and page_url != raw_url:
                        extractor_targets.append(page_url)
                    for candidate_u in (page_url or "", raw_url or ""):
                        m_ep = re.search(r'eporner\.com/dload/([a-zA-Z0-9]+)/', candidate_u, re.IGNORECASE)
                        if m_ep:
                            ep_watch = f"https://www.eporner.com/video-{m_ep.group(1)}/"
                            if ep_watch != raw_url and ep_watch not in extractor_targets:
                                extractor_targets.append(ep_watch)
                    for eu in embed_urls:
                        if eu and eu != raw_url and eu not in extractor_targets:
                            extractor_targets.append(eu)
                            if len(extractor_targets) >= 3:
                                break
                    extractor_targets = extractor_targets[:3]

                    for ext_target in extractor_targets:
                        _clear_job_dir(job_dir)
                        log_state(job_id, "page_fallback")
                        call_api(f"/internal/update/{job_id}", {
                            "progress": 0.0,
                            "downloaded_bytes": 0,
                            "total_bytes": 0,
                            "speed_text": "",
                            "phase_detail": "CDN stalled — resolving via page extractor..."
                        })
                        ok_fb, err_fb, c_err_fb = _run_ytdlp_with_speed_ladder(
                            ext_target, job_dir, out_tmpl, job_id, plugin, expected_is_direct_doc,
                            target_height=effective_target_height, user_agent=None, referer=ext_target, cookies=clean_cookies,
                            impersonate="chrome", timeout_sec=900.0,
                            initial_phase_detail="Downloading via page extractor...",
                            expected_size_bytes=expected_size_bytes,
                            expected_duration_sec=expected_duration_sec,
                            enforce_expected_size=False,
                            root_host=root_host
                        )
                        if ok_fb:
                            success = True
                            break
                        if err_fb:
                            fallback_stderr += f"\n{err_fb}"
                        if c_err_fb and not completeness_err:
                            completeness_err = c_err_fb

                        # Fast direct-HTTP escaped-source resolver before launching headless Chromium
                        target_cookies = clean_cookies if (clean_cookies and extract_root_host(ext_target) in cookie_hosts) else None
                        http_res = resolve_media_from_page_http(
                            ext_target,
                            referer=ext_target,
                            cookies=target_cookies,
                            user_agent=user_agent,
                            target_height=effective_target_height,
                            exclude_url=raw_url,
                        )
                        if http_res and http_res.get("urls"):
                            for cand_u in http_res["urls"][:2]:
                                _clear_job_dir(job_dir)
                                if _is_relayable_direct_url(cand_u):
                                    last_direct_candidate = (cand_u, http_res["referer"], (http_res.get("cookies") or None), None)
                                call_api(f"/internal/update/{job_id}", {
                                    "progress": 0.0,
                                    "downloaded_bytes": 0,
                                    "total_bytes": 0,
                                    "speed_text": "",
                                    "phase_detail": "Downloading resolved stream..."
                                })
                                ok_h, err_h, c_err_h = _run_ytdlp_with_speed_ladder(
                                    cand_u, job_dir, out_tmpl, job_id, plugin, expected_is_direct_doc,
                                    target_height=effective_target_height,
                                    user_agent=None,
                                    referer=http_res["referer"],
                                    cookies=(http_res.get("cookies") or None),
                                    impersonate="chrome",
                                    timeout_sec=900.0,
                                    initial_phase_detail="Downloading resolved stream...",
                                    expected_size_bytes=expected_size_bytes,
                                    expected_duration_sec=expected_duration_sec,
                                    enforce_expected_size=False,
                                    root_host=root_host
                                )
                                if ok_h:
                                    success = True
                                    break
                                if err_h:
                                    fallback_stderr += f"\n{err_h}"
                                if c_err_h and not completeness_err:
                                    completeness_err = c_err_h
                        elif http_res and http_res.get("upstream_error"):
                            upstream_dead_error = http_res["upstream_error"]
                        if success:
                            break

            # Playwright fallback if still not succeeded
            if not success and not skip_playwright_on_blackhole:
                _clear_job_dir(job_dir)
                log_state(job_id, "resolving_stream")
                call_api(f"/internal/update/{job_id}", {
                    "progress": 0.0,
                    "downloaded_bytes": 0,
                    "total_bytes": 0,
                    "speed_text": "",
                    "phase_detail": "Resolving stream via headless browser..."
                })
                if is_crawled_item:
                    candidates = [raw_url]
                    pw_nav_target = raw_url
                else:
                    raw_pw_cands: List[str] = []
                    if page_url:
                        raw_pw_cands.append(page_url)
                    if embed_urls:
                        raw_pw_cands.extend(embed_urls[:2])
                    if referer:
                        raw_pw_cands.append(referer)
                    if raw_url:
                        raw_pw_cands.append(raw_url)
                    candidates = []
                    for u in raw_pw_cands:
                        if u and u not in candidates:
                            candidates.append(u)
                    candidates = candidates[:4]
                    pw_nav_target = page_url or (embed_urls[0] if embed_urls else raw_url)

                pw_stream = resolve_with_playwright(
                    candidates, pw_nav_target, clean_cookies or "", user_agent or "",
                    target_height=effective_target_height,
                    referer=referer or "",
                    exclude_url=raw_url
                )
                if pw_stream and pw_stream.get("url"):
                    pw_ref = pw_stream.get("referer") or referer
                    pw_cook = pw_stream.get("cookies") or clean_cookies
                    pw_ua = pw_stream.get("user_agent") or user_agent
                    pw_entries = (
                        pw_stream.get("candidates")
                        or [{"url": pw_stream["url"], "referer": pw_ref}]
                    )[:2]
                    for entry in pw_entries:
                        cand_url = entry.get("url")
                        if not cand_url:
                            continue
                        _clear_job_dir(job_dir)
                        cand_ref = entry.get("referer") or pw_ref
                        if _is_relayable_direct_url(cand_url):
                            last_direct_candidate = (cand_url, cand_ref, pw_cook, pw_ua)
                        ok_pw, err_pw, c_err_pw = _run_ytdlp_with_speed_ladder(
                            cand_url, job_dir, out_tmpl, job_id, plugin, expected_is_direct_doc,
                            target_height=effective_target_height,
                            user_agent=pw_ua,
                            referer=cand_ref,
                            cookies=pw_cook,
                            timeout_sec=900.0,
                            initial_phase_detail="Downloading resolved stream...",
                            expected_size_bytes=expected_size_bytes,
                            expected_duration_sec=expected_duration_sec,
                            enforce_expected_size=False,
                            root_host=root_host
                        )
                        if ok_pw:
                            success = True
                            break
                        if err_pw:
                            fallback_stderr += f"\n{err_pw}"
                        if c_err_pw and not completeness_err:
                            completeness_err = c_err_pw

        # Universal 0-byte Edge relay fallback for direct non-manifest URLs blocked on Azure
        if (
            not success
            and not upstream_dead_error
            and not is_eporner_page
            and last_direct_candidate is not None
        ):
            combined_probe = f"{primary_stderr}\n{fallback_stderr}"
            if _is_zero_byte_connect_timeout(combined_probe, {}, job_dir) or "http error 403" in combined_probe.lower():
                d_url, d_ref, d_cook, d_ua = last_direct_candidate
                ok_rel, err_rel = download_url_via_edge_relay(
                    d_url, job_dir, safe_name, job_id,
                    referer=d_ref, cookies=d_cook, user_agent=d_ua,
                )
                if ok_rel:
                    success = True
                elif err_rel:
                    fallback_stderr += f"\n{err_rel}"

        _normalize_unusual_video_ext(job_dir)
        downloaded_files = valid_upload_candidates(job_dir, plugin, expected_is_direct_doc)
        if not success or not downloaded_files:
            all_files = [f for f in pathlib.Path(job_dir).rglob("*") if f.is_file()]
            rejection_reasons = []
            for f in all_files:
                ok, reason = is_valid_upload_candidate(f, plugin, expected_is_direct_doc)
                if not ok:
                    rejection_reasons.append(f"{f.name}: {reason}")
            err_msg = format_concise_error(
                completeness_err, primary_stderr, fallback_stderr, rejection_reasons,
                download_succeeded=success,
            )
            if upstream_dead_error:
                err_msg = upstream_dead_error
            # Universal 1-time handoff to non-Azure bare-metal alt runner (macos-15) on Azure CDN/IP blocks across ALL sites
            if not upstream_dead_error:
                handoff_probe_text = "\n".join(
                    x for x in (err_msg, fallback_stderr[-1500:], primary_stderr[-1500:]) if x
                )
                if _try_handoff_to_alt_runner(job_id, handoff_probe_text):
                    return
            raise RuntimeError(err_msg)

        target_file = max(downloaded_files, key=lambda f: f.stat().st_size)
        file_path = str(target_file)
        final_fn = target_file.name

        # Auto-extract archives if enabled
        is_archive = target_file.suffix.lower() in (".zip", ".rar", ".7z", ".001") or ".part1.rar" in final_fn.lower()
        if auto_extract and is_archive:
            log_state(job_id, "extracting")
            call_api(f"/internal/update/{job_id}", {
                "phase_detail": "Extracting archive in cloud..."
            })
            extracted_dir = os.path.join(job_dir, "extracted")
            extracted_files = extract_archive_zipslip_safe(file_path, extracted_dir, skip_junk=True)

            if extracted_files:
                for ext_f in extracted_files:
                    ef_path = ext_f
                    ef_name = uploader.ensure_unique_drive_filename(os.path.basename(ext_f), folder_id)
                    if ef_path.lower().endswith((".mp4", ".mkv", ".webm", ".mov", ".m4v", ".ts")):
                        ef_path = rebuild_video(ef_path)
                    fsize = os.path.getsize(ef_path)
                    call_api(f"/internal/update/{job_id}", {
                        "status": "uploading_to_gdrive",
                        "filename": ef_name,
                        "total_bytes": fsize,
                        "phase_detail": f"Uploading extracted file ({format_size(fsize)})..."
                    })
                    uploader.upload_file(ef_path, ef_name, folder_id, job_id)

                log_state(job_id, "completed")
                call_api(f"/internal/update/{job_id}", {
                    "status": "completed",
                    "progress": 100.0,
                    "speed_text": "",
                    "phase_detail": f"Extracted and saved {len(extracted_files)} files to Drive"
                })
                return

        # Rebuild & Verify Video
        if target_file.suffix.lower() in (".mp4", ".mkv", ".webm", ".mov", ".m4v", ".ts"):
            pre_size = os.path.getsize(file_path)
            pre_dur = probe_video_duration_sec(file_path)
            log_state(job_id, "rebuilding")
            call_api(f"/internal/update/{job_id}", {
                "phase_detail": "Rebuilding seekable MP4..."
            })
            file_path = rebuild_video(file_path)
            post_size = os.path.getsize(file_path)
            post_dur = probe_video_duration_sec(file_path)
            if pre_dur >= 30.0 and post_dur > 0.0 and post_dur < (pre_dur * 0.85):
                raise RuntimeError(f"Video truncated during remux ({int(post_dur)}s vs {int(pre_dur)}s)")
            if expected_duration_sec >= 60 and post_dur > 0.0 and post_dur < (expected_duration_sec * 0.70):
                raise RuntimeError(f"Video shorter than expected after remux ({int(post_dur)}s vs {expected_duration_sec}s)")
            if pre_size >= 5 * 1024 * 1024 and post_size < int(pre_size * 0.75):
                raise RuntimeError(f"Video truncated during remux ({format_size(post_size)} vs {format_size(pre_size)})")
            log_state(job_id, "verifying")
            if not verify_video_integrity(file_path):
                raise RuntimeError("Video failed 3-point seek integrity verification")

        # Upload (Layer 2 Drive auto-numbering + background pipelining)
        final_fn = uploader.ensure_unique_drive_filename(final_fn, folder_id)
        log_state(job_id, "uploading")
        fsize = os.path.getsize(file_path)
        call_api(f"/internal/update/{job_id}", {
            "status": "uploading_to_gdrive",
            "filename": final_fn,
            "progress": 0.0,
            "downloaded_bytes": 0,
            "total_bytes": fsize,
            "speed_text": "",
            "phase_detail": "Uploading"
        })

        if upload_pool is not None and pending_uploads is not None:
            fut = upload_pool.submit(
                _bg_upload_task,
                job_id, file_path, final_fn, folder_id, fsize, job_dir, cdl_appdata_dir, uploader
            )
            pending_uploads.append(fut)
            transferred_to_bg = True
            return

        def on_upload_prog(pct, uploaded_b, tot_b, speed_text=""):
            payload: Dict[str, Any] = {
                "progress": pct,
                "downloaded_bytes": uploaded_b,
                "total_bytes": tot_b,
                "phase_detail": "Uploading to Drive"
            }
            if speed_text:
                payload["speed_text"] = speed_text
            call_api(f"/internal/update/{job_id}", payload)

        res = uploader.upload_file(file_path, final_fn, folder_id, job_id, on_progress=on_upload_prog)
        if not res or not res.get("id"):
            raise RuntimeError("Google Drive upload failed to return file ID")

        log_state(job_id, "completed")
        call_api(f"/internal/update/{job_id}", {
            "status": "completed",
            "filename": final_fn,
            "progress": 100.0,
            "downloaded_bytes": fsize,
            "total_bytes": fsize,
            "verified_size_bytes": fsize,
            "speed_text": "",
            "phase_detail": "Saved to Drive"
        })

    except ControlAbort:
        abort_active_resources(job_id=job_id)
        raise
    except Exception as e:
        log_state(job_id, "failed")
        clean_err = sanitize_text(str(e))
        call_api(f"/internal/update/{job_id}", {
            "status": "failed",
            "error": clean_err,
            "speed_text": ""
        })
        raise
    finally:
        if not transferred_to_bg:
            shutil.rmtree(job_dir, ignore_errors=True)
            shutil.rmtree(cdl_appdata_dir, ignore_errors=True)


def execute_batch_direct(job: Dict[str, Any], uploader: GoogleDriveUploader) -> None:
    global _CURRENT_SUBPROC
    job_id = job["job_id"]
    batch_id = job.get("batch_id", "")
    folder_id = job.get("folder_id", "root")
    items_json = job.get("batch_payload", "[]")
    items = json.loads(items_json) if items_json else []

    log_state(job_id, "batch_processing")
    completed = 0
    total = len(items)

    try:
        for idx, item in enumerate(items):
            call_api(f"/internal/update/{job_id}", {
                "status": "downloading",
                "phase_detail": f"Processing item {idx+1}/{total}"
            })

            item_url = item.get("url", "")
            item_fn = item.get("filename") or item.get("title") or f"file_{idx+1}.mp4"
            safe_fn = sanitize_filename(item_fn)

            item_job_id = f"{job_id}_{idx}"
            job_dir = f"/tmp/drivegrab/{item_job_id}"
            os.makedirs(job_dir, exist_ok=True)
            try:
                log_state(job_id, f"item_{idx+1}_of_{total}")
                dest_path = os.path.join(job_dir, safe_fn)

                curl_cmd = ["curl", "-sSL", "--connect-timeout", "15", "--max-time", "1200", "-o", dest_path, item_url]
                if item.get("extra_cookie"):
                    curl_cmd.extend(["-H", f"Cookie: {item['extra_cookie']}"])

                ret, _ = run_process_with_heartbeat(curl_cmd, job_id, f"Downloading item {idx+1}/{total}...", timeout_sec=1200)

                if ret == 0 and os.path.exists(dest_path) and os.path.getsize(dest_path) > 1024:
                    if dest_path.lower().endswith((".mp4", ".mkv", ".webm")):
                        dest_path = rebuild_video(dest_path)
                    unique_fn = uploader.ensure_unique_drive_filename(safe_fn, folder_id)
                    uploader.upload_file(dest_path, unique_fn, folder_id, job_id)
                    completed += 1

                prog = round((completed / total) * 100.0, 1)
                call_api(f"/internal/update/{job_id}", {
                    "progress": prog,
                    "phase_detail": f"Processed {completed}/{total} items"
                })
                if batch_id:
                    call_api(f"/internal/batch_update/{batch_id}", {
                        "completed_count": completed,
                        "active_detail": f"Completed {completed}/{total}"
                    })
            except ControlAbort:
                raise
            except Exception:
                pass
            finally:
                _CURRENT_SUBPROC = None
                shutil.rmtree(job_dir, ignore_errors=True)

        log_state(job_id, "completed")
        call_api(f"/internal/update/{job_id}", {
            "status": "completed",
            "progress": 100.0,
            "phase_detail": f"Batch completed ({completed}/{total} uploaded)"
        })
    except ControlAbort:
        abort_active_resources()
        raise


def dispatch_job(
    job: Dict[str, Any],
    uploader: GoogleDriveUploader,
    upload_pool: Optional[concurrent.futures.ThreadPoolExecutor] = None,
    pending_uploads: Optional[List[concurrent.futures.Future]] = None
) -> None:
    mode = job.get("job_mode", "single")
    if mode == "linkgrabber_analyze":
        execute_linkgrabber_analyze(job)
    elif mode == "batch_direct":
        execute_batch_direct(job, uploader)
    else:
        execute_single_download(job, uploader, upload_pool=upload_pool, pending_uploads=pending_uploads)


def _is_ip_block_failure(err_text: str) -> bool:
    if not err_text:
        return False
    low = err_text.lower()
    return any(tok in low for tok in (
        "unable to extract hash",
        "authorization failed",
        "http error 403",
        "could not resolve downloadable media",
    ))


def _should_handoff_to_alt_runner(err_text: str) -> bool:
    if os.environ.get("ALT_RUNNER", "").strip() == "1":
        return False
    if not err_text:
        return False
    low = err_text.lower()
    return any(tok in low for tok in (
        "timed out",
        "timeout",
        "curl: (28)",
        "errorcode=2",
        "errorcode=6",
        "failed to connect",
        "connection reset",
        "eof occurred",
        "handshake",
        "ssl",
        "relay http 502",
        "relay error",
        "failed to resolve",
        "address family",
        "errno -9",
        "name or service not known",
        "temporary failure in name resolution",
        "process stalled",
        "unable to download video data",
        "giving up after",
        "http error 403",
        "http error 429",
        "too many requests",
        "http error 502",
        "http error 503",
        "http error 504",
        "http error 520",
        "http error 522",
        "http error 524",
        "service unavailable",
        "unable to extract hash",
        "authorization failed",
        "could not resolve downloadable media",
    ))


def _try_handoff_to_alt_runner(job_id: str, err_msg: str) -> bool:
    if not _should_handoff_to_alt_runner(err_msg):
        return False
    try:
        h_res = call_api(f"/internal/handoff_alt_runner/{job_id}", {})
        if h_res and h_res.get("ok"):
            log_state(job_id, "handed_off_alt_runner")
            return True
    except ControlAbort:
        raise
    except Exception:
        pass
    return False


def main():
    if not JOB_ID or not WORKER_URL or not API_SECRET:
        sys.stderr.write("Missing mandatory environment variables\n")
        sys.exit(1)

    uploader = GoogleDriveUploader(GDRIVE_CLIENT_ID, GDRIVE_CLIENT_SECRET, GDRIVE_REFRESH_TOKEN)
    upload_pool = concurrent.futures.ThreadPoolExecutor(max_workers=2)
    pending_uploads: List[concurrent.futures.Future] = []
    log_state(JOB_ID, "booting")
    host_ip_block_streak: Dict[str, int] = {}
    poisoned_hosts: set = set()

    def _prune_uploads(wait_if_full: bool = False) -> bool:
        finished_any = False
        still_running: List[concurrent.futures.Future] = []
        for f in pending_uploads:
            if f.done():
                finished_any = True
                try:
                    f.result()
                except Exception:
                    pass
            else:
                still_running.append(f)
        pending_uploads[:] = still_running
        if wait_if_full and len(pending_uploads) >= 2:
            done_set, not_done = concurrent.futures.wait(
                pending_uploads, return_when=concurrent.futures.FIRST_COMPLETED
            )
            finished_any = bool(done_set)
            for f in done_set:
                try:
                    f.result()
                except Exception:
                    pass
            pending_uploads[:] = list(not_done)
        return finished_any

    def _record_job_outcome(job_obj: Dict[str, Any], err_obj: Optional[Exception]) -> None:
        j_host = (job_obj.get("source_host") or extract_root_host(job_obj.get("url", "")) or "").strip().lower()
        if not j_host:
            return
        if err_obj is None:
            host_ip_block_streak[j_host] = 0
            return
        if _is_ip_block_failure(str(err_obj)):
            cnt = host_ip_block_streak.get(j_host, 0) + 1
            host_ip_block_streak[j_host] = cnt
            if cnt >= 2 and j_host not in poisoned_hosts:
                poisoned_hosts.add(j_host)
                log_state(job_obj.get("job_id", JOB_ID), "host_ip_poisoned")

    try:
        try:
            job = call_api(f"/internal/claim/{JOB_ID}")
        except ControlAbort:
            log_state(JOB_ID, "aborted_before_start")
            sys.exit(0)
        except urllib.error.HTTPError as he:
            if he.code in (404, 409, 410):
                log_state(JOB_ID, "already_handled")
                sys.exit(0)
            raise

        if not job or not job.get("job_id"):
            log_state(JOB_ID, "already_handled")
            sys.exit(0)

        if job.get("status") in ("aborted", "completed", "failed", "stopped", "cancelled") or job.get("control") in ("pause", "stop", "deleted"):
            log_state(JOB_ID, "aborted_before_start")
            sys.exit(0)

        log_state(JOB_ID, "claimed")

        try:
            dispatch_job(job, uploader, upload_pool=upload_pool, pending_uploads=pending_uploads)
            _record_job_outcome(job, None)
        except ControlAbort as ca:
            log_state(JOB_ID, ca.signal)
            abort_active_resources()
        except Exception as exc:
            _record_job_outcome(job, exc)
            log_state(JOB_ID, "failed")
            abort_active_resources()

        # Continuous Multi-Queue Chaining + 3-minute Warm Standby (1.0s poll)
        # Alt runner (macos-15) only handles its handed-off job and exits so regular jobs stay on fast ubuntu-24.04
        is_alt_runner = os.environ.get("ALT_RUNNER", "").strip() == "1"
        idle_since = time.monotonic()
        WARM_STANDBY_SECONDS = 180.0
        while not is_alt_runner:
            elapsed = time.monotonic() - RUNNER_START_TIME
            if elapsed >= 2280:  # 38 minutes max runner runtime
                break

            if _prune_uploads(wait_if_full=True):
                idle_since = time.monotonic()

            try:
                claim_payload = {"exclude_hosts": sorted(poisoned_hosts)} if poisoned_hosts else None
                next_job = call_api("/internal/claim_next", claim_payload)
            except ControlAbort:
                break
            except Exception:
                break

            if next_job and next_job.get("job_id"):
                next_id = next_job["job_id"]
                log_state(next_id, "warm_claimed")
                try:
                    dispatch_job(next_job, uploader, upload_pool=upload_pool, pending_uploads=pending_uploads)
                    _record_job_outcome(next_job, None)
                except ControlAbort as ca:
                    log_state(next_id, ca.signal)
                    abort_active_resources()
                except Exception as exc:
                    _record_job_outcome(next_job, exc)
                    log_state(next_id, "failed")
                    abort_active_resources()
                idle_since = time.monotonic()
                continue

            # If this runner's IP is poisoned for a host and no other hosts are queued, yield immediately
            if poisoned_hosts:
                break

            if (time.monotonic() - idle_since) >= WARM_STANDBY_SECONDS and not pending_uploads:
                break
            time.sleep(1.0)

        # Drain any in-flight background uploads before exiting / runner_goodbye
        if pending_uploads:
            log_state(JOB_ID, "draining_uploads", f"count={len(pending_uploads)}")
            done_set, _ = concurrent.futures.wait(pending_uploads, timeout=1800.0)
            for f in done_set:
                try:
                    f.result()
                except Exception:
                    pass
            pending_uploads.clear()

        log_state(JOB_ID, "finished")

    except ControlAbort as ca:
        log_state(JOB_ID, ca.signal)
        abort_active_resources()
        shutil.rmtree(f"/tmp/drivegrab/{JOB_ID}", ignore_errors=True)
        sys.exit(0)
    except Exception:
        abort_active_resources()
        shutil.rmtree(f"/tmp/drivegrab/{JOB_ID}", ignore_errors=True)
        sys.exit(1)
    finally:
        try:
            upload_pool.shutdown(wait=True)
        except Exception:
            pass
        try:
            req = urllib.request.Request(
                f"{WORKER_URL}/internal/runner_goodbye",
                data=b"{}",
                headers={
                    "X-API-Key": API_SECRET,
                    "Content-Type": "application/json",
                    "User-Agent": "Mozilla/5.0"
                },
                method="POST"
            )
            with urllib.request.urlopen(req, timeout=5) as _:
                pass
        except Exception:
            pass


if __name__ == "__main__":
    main()
