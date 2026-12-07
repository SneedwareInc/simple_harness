
import base64
import difflib
import fnmatch
import hashlib
import hmac
import http.client
import json
import locale
import os
import queue
import re
import secrets
import shutil
import signal
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import urllib.parse
import webbrowser
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import jinja2
import jinja2.ext
import jinja2.nodes
import jinja2.sandbox

SESSION_TOKEN = secrets.token_hex(16)
LOCK = threading.RLock()
JOBS_LOCK = threading.Lock()
NEXT_JOB_ID = 0
JOBS = {}
BASE_DIR = Path(__file__).resolve().parent
HTML_PATH = BASE_DIR / "index.html"
SETTINGS_PATH = BASE_DIR / "llama_settings.json"
SESSION_PATH = BASE_DIR / "llama_session.json"

DEFAULT_SYSTEM_PROMPT = (
    "You are a concise, practical coding assistant working inside a local workspace. "
    "Inspect files with read tools before proposing changes. Prefer edit_file for small targeted edits "
    "rather than overwriting entire files with write_file. Never guess file contents."
)

DEFAULT_PROTECTED = [
    ".git", ".git/*", ".git/**", ".hydrogen_backups", ".hydrogen_backups/**",
    ".env", ".env.*", "*.pem", "*.key", "*.pfx", "*secret*", "*.exe", "*.dll", "*.sys",
]

IGNORE_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", "target", ".hydrogen_backups"}

BASE_TOOLS = [
    {
        "name": "list_files",
        "access": "READ",
        "description": "List files and folders inside the workspace with file sizes.",
        "parameters": {
            "type": "object",
            "properties": {"subdir": {"type": "string", "description": "Relative directory, e.g. '.' or 'src'."}},
        },
    },
    {
        "name": "read_file",
        "access": "READ",
        "description": "Read numbered lines from a file in the workspace (up to 200,000 chars by default).",
        "parameters": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Relative file path."},
                "start_line": {"type": "integer", "description": "Optional 1-based start line."},
                "end_line": {"type": "integer", "description": "Optional 1-based end line."},
            },
            "required": ["path"],
        },
    },
    {
        "name": "search_text",
        "access": "READ",
        "description": "Search for text or regex across readable workspace files.",
        "parameters": {
            "type": "object",
            "properties": {
                "pattern": {"type": "string", "description": "Search text or regex."},
                "subdir": {"type": "string", "description": "Relative folder to search (default '.')."},
            },
            "required": ["pattern"],
        },
    },
    {
        "name": "edit_file",
        "access": "WRITE",
        "description": "Safely replace one exact, unique snippet inside an existing file (requires user approval).",
        "parameters": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Relative file path."},
                "old_text": {"type": "string", "description": "Exact existing text to replace (must appear once)."},
                "new_text": {"type": "string", "description": "Replacement text."},
            },
            "required": ["path", "old_text", "new_text"],
        },
    },
    {
        "name": "write_file",
        "access": "WRITE",
        "description": "Create a new file or completely overwrite an existing file (requires user approval).",
        "parameters": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Relative file path."},
                "content": {"type": "string", "description": "Full file content."},
            },
            "required": ["path", "content"],
        },
    },
    {
        "name": "ask_user",
        "access": "USER",
        "description": (
            "Send a message or question directly to the user and wait for their reply. "
            "Use this whenever you are unsure what to do, need clarification, or want user input before proceeding."
        ),
        "parameters": {
            "type": "object",
            "properties": {"message": {"type": "string", "description": "The message or question to display to the user."}},
            "required": ["message"],
        },
    },
]

SHELL_TOOL = {
    "name": "run_command",
    "access": "SHELL",
    "description": "Run a shell command in the workspace root (requires user approval).",
    "parameters": {
        "type": "object",
        "properties": {"command": {"type": "string", "description": "Command to execute."}},
        "required": ["command"],
    },
}

ALL_TOOLS = BASE_TOOLS + [SHELL_TOOL]
ALL_TOOL_NAMES = {t["name"] for t in ALL_TOOLS}
DEFAULT_ENABLED_TOOLS = {t["name"]: (t["name"] != "run_command") for t in ALL_TOOLS}

_KNOWN_FORBIDDEN_IMG_TOKENS = ("<｜deepseek_image｜>",)


def jdump(obj, **kw) -> str:
    return json.dumps(obj, ensure_ascii=False, **kw)


def resolve_key_bytes(key_path_str: str, fallback_dir: Path = BASE_DIR):
    candidates = []
    raw = (key_path_str or "").strip()
    if raw:
        p = Path(raw).expanduser()
        p = (fallback_dir / p).resolve() if not p.is_absolute() else p.resolve()
        candidates.append(p)
    default_p = (fallback_dir / "key.bin").resolve()
    if default_p not in candidates:
        candidates.append(default_p)
    for c in candidates:
        if c.is_file():
            data = c.read_bytes()
            if data:
                return hashlib.sha256(data).digest(), str(c)
    return None, ", ".join(str(x) for x in candidates)


def _derive_subkeys(master_32: bytes):
    return (
        hmac.new(master_32, b"harness-enc-v1", hashlib.sha256).digest(),
        hmac.new(master_32, b"harness-mac-v1", hashlib.sha256).digest(),
    )


def _keystream(enc_k: bytes, nonce: bytes, length: int) -> bytes:
    blocks, counter, total = [], 0, 0
    while total < length:
        blk = hashlib.sha256(enc_k + nonce + counter.to_bytes(4, "big")).digest()
        blocks.append(blk)
        total += len(blk)
        counter += 1
    return b"".join(blocks)[:length]


def _xor_bytes(a: bytes, b: bytes) -> bytes:
    n = len(a)
    return b"" if n == 0 else (int.from_bytes(a, "big") ^ int.from_bytes(b, "big")).to_bytes(n, "big")


def seal_payload(obj: dict, master_32: bytes) -> bytes:
    pt = jdump(obj).encode("utf-8")
    enc_k, mac_k = _derive_subkeys(master_32)
    nonce = secrets.token_bytes(16)
    ct = _xor_bytes(pt, _keystream(enc_k, nonce, len(pt)))
    tag = hmac.new(mac_k, nonce + ct, hashlib.sha256).digest()
    return base64.b64encode(nonce + tag + ct)


def open_payload(raw_b64: bytes, master_32: bytes) -> dict:
    blob = base64.b64decode(raw_b64.strip(), validate=True)
    if len(blob) < 48:
        raise ValueError("Encrypted payload too short.")
    nonce, tag, ct = blob[:16], blob[16:48], blob[48:]
    enc_k, mac_k = _derive_subkeys(master_32)
    if not hmac.compare_digest(tag, hmac.new(mac_k, nonce + ct, hashlib.sha256).digest()):
        raise ValueError("Receiver authentication failed (key mismatch or tampered payload).")
    pt = _xor_bytes(ct, _keystream(enc_k, nonce, len(ct)))
    return json.loads(pt.decode("utf-8"))


def decode_cmd_bytes(raw: bytes) -> str:
    if not raw:
        return ""
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw[3:].decode("utf-8", errors="replace")
    if raw.startswith(b"\xff\xfe") or raw.startswith(b"\xfe\xff"):
        return raw.decode("utf-16", errors="replace")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        pass
    if len(raw) >= 4 and raw[1::2].count(0) > len(raw) // 6:
        try:
            return raw.decode("utf-16-le")
        except UnicodeDecodeError:
            pass
    cands = []
    if os.name == "nt":
        try:
            import ctypes
            cands.append(f"cp{ctypes.windll.kernel32.GetACP()}")
            cands.append(f"cp{ctypes.windll.kernel32.GetOEMCP()}")
        except Exception:
            pass
    try:
        cands.append(locale.getpreferredencoding(False))
    except Exception:
        pass
    cands.extend(["cp1252", "cp850", "latin-1"])
    for enc in dict.fromkeys(c for c in cands if c):
        try:
            return raw.decode(enc)
        except Exception:
            pass
    return raw.decode("utf-8", errors="replace")


def human_size(n: int) -> str:
    if n < 1024:
        return f"{n} B"
    if n < 1024 * 1024:
        return f"{n / 1024:.1f} KB"
    if n < 1024 * 1024 * 1024:
        return f"{n / (1024 * 1024):.1f} MB"
    return f"{n / (1024 * 1024 * 1024):.2f} GB"


def normalize_server_url(raw: str) -> str:
    u = (raw or "").strip().rstrip("/")
    if u.lower().endswith("/v1"):
        u = u[:-3].rstrip("/")
    if u and not re.match(r"^https?://", u, re.IGNORECASE):
        u = "http://" + u
    return u or "http://127.0.0.1:8080"


def normalize_receiver_url(raw: str) -> str:
    u = (raw or "").strip().rstrip("/")
    if not u:
        return "http://127.0.0.1:9090"
    has_scheme = bool(re.match(r"^https?://", u, re.IGNORECASE))
    if not has_scheme:
        u = "http://" + u
    parsed = urllib.parse.urlsplit(u)
    host_part = parsed.netloc.split("]")[-1]
    if not has_scheme and ":" not in host_part:
        u = f"{parsed.scheme}://{parsed.netloc}:9090{parsed.path}"
    return u.rstrip("/")


def normalize_patterns(raw) -> list:
    if isinstance(raw, str):
        items = [raw]
    elif isinstance(raw, list):
        items = [str(x) for x in raw]
    else:
        return list(DEFAULT_PROTECTED)
    out, seen = [], set()
    for item in items:
        for tok in re.split(r"[\s,;]+", item.strip()):
            if tok and tok not in seen:
                seen.add(tok)
                out.append(tok)
    return out


def normalize_enabled_tools(raw, allow_run_fallback=None) -> dict:
    out = dict(DEFAULT_ENABLED_TOOLS)
    if isinstance(raw, dict):
        for nm in ALL_TOOL_NAMES:
            if nm in raw:
                out[nm] = bool(raw[nm])
    elif allow_run_fallback is not None:
        out["run_command"] = bool(allow_run_fallback)
    return out


def normalize_stop_strings(raw) -> list:
    if isinstance(raw, list):
        items = [str(x) for x in raw if str(x)]
    elif isinstance(raw, str):
        txt = raw.strip()
        if not txt:
            items = []
        elif txt.startswith("["):
            parsed = json.loads(txt)
            if not isinstance(parsed, list):
                raise ValueError("Stop strings JSON must be an array [...].")
            items = [str(x) for x in parsed if str(x)]
        else:
            items = []
            for line in txt.splitlines():
                if not line:
                    continue
                val = line.replace("\\n", "\n").replace("\\r", "\r").replace("\\t", "\t")
                if val:
                    items.append(val)
    else:
        items = []
    out, seen = [], set()
    for s in items:
        if s not in seen:
            seen.add(s)
            out.append(s)
    return out


def normalize_images_list(raw) -> list:
    out = []
    for img in (raw or []):
        if isinstance(img, dict):
            durl = img.get("data_url")
            if isinstance(durl, str) and durl.startswith("data:image/"):
                out.append({
                    "name": str(img.get("name") or "image"),
                    "data_url": durl,
                })
    return out


def _extract_raw_b64(data_url: str) -> str:
    s = (data_url or "").strip()
    if s.startswith("data:") and ";base64," in s:
        return s.split(";base64,", 1)[1]
    return s


def parse_json_obj(raw: str, label: str = "Options (JSON)") -> dict:
    txt = (raw or "").strip()
    if not txt:
        return {}
    obj = json.loads(txt)
    if not isinstance(obj, dict):
        raise ValueError(f"{label} must be a JSON object {{...}}.")
    return obj


def _to_timeout(val, default):
    try:
        v = float(val)
        return None if v <= 0 else v
    except Exception:
        return default


def load_settings() -> dict:
    defaults = {
        "workspace": str(Path.cwd().resolve()),
        "exec_mode": "local",
        "receiver_url": "http://127.0.0.1:9090",
        "key_path": str(BASE_DIR / "key.bin"),
        "allow_plain_fallback": False,
        "server_url": "http://127.0.0.1:8080",
        "api_mode": "completion",
        "jinja_path": "",
        "jinja_inline": "",
        "jinja_name": "",
        "bos_token": "",
        "eos_token": "",
        "template_kwargs_json": '{"enable_thinking": true}',
        "stop_strings": [],
        "model": "",
        "reasoning_effort": "default",
        "extra_options_json": "{}",
        "auto_continue": False,
        "system_prompt": DEFAULT_SYSTEM_PROMPT,
        "max_read_chars": 200000,
        "max_cmd_chars": 16000,
        "cmd_timeout_sec": 0,
        "connect_timeout_sec": 6,
        "tls_timeout_sec": 12,
        "connect_watchdog_sec": 12,
        "stream_read_timeout_sec": 0,
        "auto_read": False,
        "allow_run_command": False,
        "enabled_tools": dict(DEFAULT_ENABLED_TOOLS),
        "yolo_mode": False,
        "yolo_max_steps": 0,
        "backup_on_write": True,
        "protected_patterns": list(DEFAULT_PROTECTED),
        "save_api_key": False,
        "api_key": "",
        "context_mode": "all",
        "context_max_msgs": 12,
        "context_max_tokens": 16000,
    }
    saved = {}
    if SETTINGS_PATH.is_file():
        try:
            saved = json.loads(SETTINGS_PATH.read_text(encoding="utf-8"))
            defaults.update({k: v for k, v in saved.items() if k in defaults})
        except Exception:
            saved = {}
    defaults["server_url"] = normalize_server_url(defaults.get("server_url"))
    defaults["receiver_url"] = normalize_receiver_url(defaults.get("receiver_url"))
    defaults["protected_patterns"] = normalize_patterns(defaults.get("protected_patterns"))
    if isinstance(saved.get("enabled_tools"), dict):
        defaults["enabled_tools"] = normalize_enabled_tools(saved["enabled_tools"])
        defaults["allow_run_command"] = bool(defaults["enabled_tools"].get("run_command", False))
    else:
        defaults["enabled_tools"] = normalize_enabled_tools(None, allow_run_fallback=defaults.get("allow_run_command", False))
    try:
        defaults["stop_strings"] = normalize_stop_strings(defaults.get("stop_strings"))
    except Exception:
        defaults["stop_strings"] = []
    if defaults.get("exec_mode") not in ("local", "remote"):
        defaults["exec_mode"] = "local"
    if defaults.get("api_mode") not in ("chat", "completion"):
        defaults["api_mode"] = "completion"
    try:
        parse_json_obj(defaults.get("extra_options_json", "{}"), "Options (JSON)")
    except Exception:
        defaults["extra_options_json"] = "{}"
    try:
        parse_json_obj(defaults.get("template_kwargs_json", "{}"), "Template kwargs (JSON)")
    except Exception:
        defaults["template_kwargs_json"] = "{}"
    return defaults


def persist_settings(cfg: dict) -> None:
    to_save = dict(cfg)
    to_save["server_url"] = normalize_server_url(to_save.get("server_url"))
    to_save["receiver_url"] = normalize_receiver_url(to_save.get("receiver_url"))
    to_save["protected_patterns"] = normalize_patterns(to_save.get("protected_patterns"))
    to_save["enabled_tools"] = normalize_enabled_tools(to_save.get("enabled_tools"), to_save.get("allow_run_command", False))
    to_save["allow_run_command"] = bool(to_save["enabled_tools"].get("run_command", False))
    to_save["stop_strings"] = normalize_stop_strings(to_save.get("stop_strings"))
    if not to_save.get("save_api_key"):
        to_save["api_key"] = ""
    SETTINGS_PATH.write_text(jdump(to_save, indent=2), encoding="utf-8")


def load_session() -> dict:
    defaults = {
        "history": [],
        "requests_used": 0,
        "last_usage": None,
        "rerolls": [],
        "current_feedback": {"rating": "", "comment": ""},
    }
    if SESSION_PATH.is_file():
        try:
            saved = json.loads(SESSION_PATH.read_text(encoding="utf-8"))
            if isinstance(saved.get("history"), list):
                defaults["history"] = saved["history"]
            if isinstance(saved.get("requests_used"), int):
                defaults["requests_used"] = saved["requests_used"]
            if isinstance(saved.get("last_usage"), dict):
                defaults["last_usage"] = saved["last_usage"]
            if isinstance(saved.get("rerolls"), list):
                defaults["rerolls"] = saved["rerolls"]
            if isinstance(saved.get("current_feedback"), dict):
                defaults["current_feedback"] = {
                    "rating": str(saved["current_feedback"].get("rating") or ""),
                    "comment": str(saved["current_feedback"].get("comment") or ""),
                }
        except Exception:
            pass
    return defaults


def persist_session() -> None:
    data = {
        "history": STATE["history"],
        "requests_used": STATE["requests_used"],
        "last_usage": STATE["last_usage"],
        "rerolls": STATE["rerolls"],
        "current_feedback": STATE["current_feedback"],
    }
    SESSION_PATH.write_text(jdump(data, indent=2), encoding="utf-8")


SETTINGS = load_settings()
_SAVED_SESSION = load_session()
STATE = {
    "runtime_api_key": SETTINGS.get("api_key") or os.environ.get("LLAMA_API_KEY", ""),
    "history": _SAVED_SESSION["history"],
    "pending_calls": None,
    "requests_used": _SAVED_SESSION["requests_used"],
    "last_usage": _SAVED_SESSION["last_usage"],
    "rerolls": _SAVED_SESSION["rerolls"],
    "current_feedback": _SAVED_SESSION["current_feedback"],
    "available_models": [],
}


def _clear_rerolls():
    STATE["rerolls"] = []
    STATE["current_feedback"] = {"rating": "", "comment": ""}


def _format_reroll_reply_text(r: dict) -> str:
    txt = r.get("content") or ""
    tcs = r.get("tool_calls") or []
    if tcs:
        tc_lines = []
        for tc in tcs:
            fn = tc.get("function") or {}
            tc_lines.append(f"[tool_call: {fn.get('name', '')}({fn.get('arguments', '{}')})]")
        tc_str = "\n".join(tc_lines)
        txt = f"{txt}\n{tc_str}".strip() if txt else tc_str
    return txt


def _fence_block(text: str) -> str:
    fence = "```"
    while fence in text:
        fence += "`"
    return f"{fence}\n{text}\n{fence}"


def build_reroll_feedback_text(rerolls: list = None) -> str:
    items = STATE["rerolls"] if rerolls is None else rerolls
    enabled = [
        r for r in (items or [])
        if (r.get("rating") or "").strip() or (r.get("comment") or "").strip()
    ]
    if not enabled:
        return ""
    blocks = []
    for idx, r in enumerate(enabled, 1):
        reply_txt = _format_reroll_reply_text(r)
        rating = (r.get("rating") or "").strip()
        comment = (r.get("comment") or "").strip()
        lines = [f"Reply {idx}:", _fence_block(reply_txt)]
        if rating:
            lines.append(f'It was rated as "{rating}"')
        if comment:
            lines.append("Reviewer left the following comments:")
            lines.append(_fence_block(comment))
        blocks.append("\n".join(lines))
    return "Your previous replies were discarded and are not part of the conversation. Write a new reply while keeping in mind the ratings and comments below\n" + "\n\n".join(blocks)


def inject_reroll_feedback(messages: list, rerolls: list = None) -> list:
    fb_text = build_reroll_feedback_text(rerolls)
    if not fb_text:
        return messages
    out = [dict(m) for m in messages]
    if not out:
        return [{"role": "user", "content": fb_text}]
    target_idx = len(out) - 1
    if out[target_idx].get("role") == "assistant":
        target_idx -= 1
    if target_idx >= 0 and out[target_idx].get("role") == "user":
        prev = out[target_idx].get("content") or ""
        out[target_idx]["content"] = f"{prev}\n\n{fb_text}" if prev else fb_text
        return out
    if out[0].get("role") == "system":
        prev_sys = out[0].get("content") or ""
        out[0]["content"] = f"{prev_sys}\n\n{fb_text}" if prev_sys else fb_text
        return out
    return [{"role": "system", "content": fb_text}] + out


class _GenerationExtension(jinja2.ext.Extension):
    tags = {"generation"}

    def parse(self, parser):
        lineno = next(parser.stream).lineno
        body = parser.parse_statements(["name:endgeneration"], drop_needle=True)
        return jinja2.nodes.Scope(body, lineno=lineno)


def _jinja_tojson(x, ensure_ascii=False, indent=None, separators=None, sort_keys=False):
    return json.dumps(x, ensure_ascii=ensure_ascii, indent=indent, separators=separators, sort_keys=sort_keys)


def _jinja_raise_exception(msg):
    raise jinja2.exceptions.TemplateError(msg)


def _jinja_strftime_now(fmt="%Y-%m-%d"):
    return datetime.now().strftime(fmt)


def _make_jinja_env():
    env = jinja2.sandbox.SandboxedEnvironment(
        trim_blocks=True,
        lstrip_blocks=True,
        extensions=[jinja2.ext.loopcontrols, _GenerationExtension],
    )
    env.filters["tojson"] = _jinja_tojson
    env.globals["raise_exception"] = _jinja_raise_exception
    env.globals["strftime_now"] = _jinja_strftime_now
    env.globals["dict"] = dict
    return env


def resolve_jinja_source(cfg: dict = None):
    c = SETTINGS if cfg is None else cfg
    jpath = (c.get("jinja_path") or "").strip()
    if jpath:
        p = Path(jpath).expanduser()
        p = (BASE_DIR / p).resolve() if not p.is_absolute() else p.resolve()
        if not p.is_file():
            raise FileNotFoundError(f"Jinja template file not found: {p}")
        return p.read_text(encoding="utf-8"), f"file: {p.name}", str(p)
    jinline = c.get("jinja_inline") or ""
    if jinline.strip():
        jname = (c.get("jinja_name") or "").strip() or "inline template"
        return jinline, jname, ""
    raise RuntimeError(
        "No Jinja template configured for Text Completion mode. "
        "Select a .jinja file path, browse a .jinja file, or click Fetch /props."
    )


def prepare_messages_for_jinja(messages: list) -> list:
    out = []
    for m in messages:
        nm = dict(m)
        nm.pop("images", None)
        if nm.get("role") == "assistant" and nm.get("tool_calls"):
            new_tcs = []
            for tc in nm["tool_calls"]:
                ntc = dict(tc)
                fn = dict(ntc.get("function") or {})
                raw_args = fn.get("arguments")
                if isinstance(raw_args, str):
                    try:
                        parsed = json.loads(raw_args, strict=False)
                        if isinstance(parsed, dict):
                            fn["arguments"] = parsed
                    except Exception:
                        pass
                ntc["function"] = fn
                new_tcs.append(ntc)
            nm["tool_calls"] = new_tcs
        out.append(nm)
    return out


def _escape_literal_tokens(text: str, tokens) -> str:
    if not text or not tokens:
        return text
    for tok in tokens:
        if tok and tok in text:
            rep = tok.replace("<", "< ", 1) if tok.startswith("<") else (tok[0] + " " + tok[1:])
            text = text.replace(tok, rep)
    return text


def _sanitize_msg_for_tokens(nm: dict, tokens: tuple) -> None:
    if not tokens:
        return
    c = nm.get("content")
    if isinstance(c, str):
        nm["content"] = _escape_literal_tokens(c, tokens)
    elif isinstance(c, list):
        new_c = []
        for b in c:
            if isinstance(b, dict) and isinstance(b.get("text"), str):
                nb = dict(b)
                nb["text"] = _escape_literal_tokens(nb["text"], tokens)
                new_c.append(nb)
            else:
                new_c.append(b)
        nm["content"] = new_c
    if isinstance(nm.get("reasoning_content"), str):
        nm["reasoning_content"] = _escape_literal_tokens(nm["reasoning_content"], tokens)


def _probe_image_block_token(tmpl, bos_token: str, eos_token: str, tpl_kwargs: dict) -> str:
    def _r(msgs):
        ctx = {
            "messages": msgs,
            "tools": None,
            "add_generation_prompt": False,
            "bos_token": bos_token,
            "eos_token": eos_token,
        }
        ctx.update(tpl_kwargs)
        return tmpl.render(**ctx)

    try:
        base = _r([{"role": "user", "content": [{"type": "text", "text": "__PROBE_U__"}]}])
        with_img = _r([{"role": "user", "content": [
            {"type": "image_url", "image_url": {"url": "data:image/png;base64,AA=="}},
            {"type": "text", "text": "__PROBE_U__"},
        ]}])
    except Exception:
        return ""

    if "__PROBE_U__" not in base or "__PROBE_U__" not in with_img:
        return ""
    if "data:image/" in with_img or "image_url" in with_img:
        return ""
    diff = _extract_diff_block(base, with_img).strip()
    if not diff or "__PROBE_U__" in diff:
        return ""
    return diff


def _prepare_messages_with_media_markers(
    messages: list,
    media_marker: str,
    use_image_blocks: bool = False,
    escape_tokens: tuple = (),
):
    marker = media_marker or "<__media__>"
    prepared = []
    multimodal_data = []
    for m in messages:
        nm = dict(m)
        _sanitize_msg_for_tokens(nm, escape_tokens)
        imgs = nm.pop("images", None) or []
        if imgs:
            for img in imgs:
                multimodal_data.append(_extract_raw_b64(img.get("data_url") or ""))
            txt = nm.get("content") or ""
            if use_image_blocks:
                parts = [{"type": "image_url", "image_url": {"url": img["data_url"]}} for img in imgs]
                if txt:
                    parts.append({"type": "text", "text": txt})
                nm["content"] = parts
            else:
                prefix = marker * len(imgs)
                nm["content"] = f"{prefix}{txt}"
        prepared.append(nm)
    return prepared, multimodal_data


def _format_messages_for_openai(messages: list) -> list:
    out = []
    for m in messages:
        nm = dict(m)
        _sanitize_msg_for_tokens(nm, _KNOWN_FORBIDDEN_IMG_TOKENS)
        imgs = nm.pop("images", None) or []
        if imgs:
            parts = [{"type": "image_url", "image_url": {"url": img["data_url"]}} for img in imgs]
            txt = nm.get("content") or ""
            if txt:
                parts.append({"type": "text", "text": txt})
            nm["content"] = parts
        out.append(nm)
    return out


def _lcp(a: str, b: str) -> str:
    n = min(len(a), len(b))
    i = 0
    while i < n and a[i] == b[i]:
        i += 1
    return a[:i]


def _lcs(a: str, b: str) -> str:
    n = min(len(a), len(b))
    i = 0
    while i < n and a[len(a) - 1 - i] == b[len(b) - 1 - i]:
        i += 1
    return a[len(a) - i:] if i else ""


def _lcp_tag_safe(a: str, b: str) -> str:
    res = _lcp(a, b)
    last_lt = res.rfind("<")
    last_gt = res.rfind(">")
    if last_lt > last_gt:
        res = res[:last_lt]
    return res


def _lcs_tag_safe(a: str, b: str) -> str:
    res = _lcs(a, b)
    first_gt = res.find(">")
    first_lt = res.find("<")
    if first_gt != -1 and (first_lt == -1 or first_gt < first_lt):
        res = res[first_gt + 1:]
    return res


def _extract_diff_block(base_str: str, full_str: str) -> str:
    cp = len(_lcp(base_str, full_str))
    if cp > 0:
        last_lt = full_str.rfind("<", 0, cp)
        last_gt = full_str.rfind(">", 0, cp)
        if last_lt > last_gt:
            cp = last_lt
    rem_base, rem_full = base_str[cp:], full_str[cp:]
    cs = len(_lcs(rem_base, rem_full))
    end_pos = len(full_str) - cs
    last_lt2 = full_str.rfind("<", cp, end_pos)
    last_gt2 = full_str.rfind(">", cp, end_pos)
    if last_lt2 > last_gt2:
        ngt = full_str.find(">", end_pos)
        if ngt != -1:
            end_pos = ngt + 1
    return full_str[cp:end_pos]


def _ws_flex(pat: str) -> str:
    parts = re.split(r"\s+", pat.strip())
    return r"\s*".join(re.escape(p) for p in parts if p)


def _find_json_span(s: str, start: int):
    try:
        dec = json.JSONDecoder(strict=False)
        obj, end = dec.raw_decode(s, start)
        return obj, end
    except Exception:
        return None, -1


def _find_probe_key_path(obj, target_val: str):
    if isinstance(obj, dict):
        for k, v in obj.items():
            if v == target_val:
                return [k]
            sub = _find_probe_key_path(v, target_val)
            if sub is not None:
                return [k] + sub
    return None


def _get_at_path(obj, path: list):
    cur = obj
    for k in path:
        if not isinstance(cur, dict) or k not in cur:
            return None
        cur = cur[k]
    return cur


def _extract_balanced_braces(s: str, open_idx: int, str_delim: str = '"') -> int:
    depth, i, n = 0, open_idx, len(s)
    in_delim, in_dq = False, False
    while i < n:
        if str_delim and str_delim != '"' and s.startswith(str_delim, i) and not in_dq:
            in_delim = not in_delim
            i += len(str_delim)
            continue
        ch = s[i]
        if in_delim:
            if str_delim == '"' and ch == "\\" and i + 1 < n:
                i += 2
                continue
            i += 1
            continue
        if in_dq:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_dq = False
            i += 1
            continue
        if ch == '"' and str_delim == '"':
            in_delim = True
        elif ch == '"':
            in_dq = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def _parse_kv_braces(body: str, str_delim: str = '"') -> dict:
    s = body.strip()
    if s.startswith("{") and s.endswith("}"):
        s = s[1:-1].strip()
    out, i, n = {}, 0, len(s)

    def _skip(pos):
        while pos < n and (s[pos].isspace() or s[pos] == ","):
            pos += 1
        return pos

    def _read_val(pos):
        while pos < n and s[pos].isspace():
            pos += 1
        if pos >= n:
            return "", pos
        if str_delim and s.startswith(str_delim, pos):
            if str_delim == '"':
                obj, end = _find_json_span(s, pos)
                if end != -1:
                    return obj, end
            end = s.find(str_delim, pos + len(str_delim))
            return (s[pos + len(str_delim):], n) if end == -1 else (s[pos + len(str_delim):end], end + len(str_delim))
        if s[pos] == '"':
            obj, end = _find_json_span(s, pos)
            if end != -1:
                return obj, end
        if s[pos] == "{":
            end = _extract_balanced_braces(s, pos, str_delim=str_delim)
            if end != -1:
                return _parse_kv_braces(s[pos:end + 1], str_delim=str_delim), end + 1
        if s[pos] == "[":
            arr = []
            pos += 1
            while pos < n:
                pos = _skip(pos)
                if pos < n and s[pos] == "]":
                    return arr, pos + 1
                v, pos = _read_val(pos)
                arr.append(v)
            return arr, pos
        start = pos
        while pos < n and s[pos] not in ",}]":
            pos += 1
        tok = s[start:pos].strip()
        if tok == "true":
            return True, pos
        if tok == "false":
            return False, pos
        if tok == "null":
            return None, pos
        for fn in (int, float):
            try:
                return fn(tok), pos
            except Exception:
                pass
        return tok, pos

    while i < n:
        i = _skip(i)
        if i >= n:
            break
        colon = s.find(":", i)
        if colon == -1:
            break
        key = s[i:colon].strip().strip('"').strip("'")
        val, i = _read_val(colon + 1)
        if key:
            out[key] = val
    return out


def _resolve_tool_name_from_id(raw_id: str) -> str:
    active = {t["name"] for t in get_active_tools()}
    s = raw_id.strip()
    no_idx = re.sub(r":\d+$", "", s)
    if no_idx in active:
        return no_idx
    if "." in no_idx:
        tail = no_idx.split(".")[-1]
        if tail in active:
            return tail
    if no_idx.startswith("functions."):
        return no_idx[len("functions."):]
    return no_idx


def derive_template_spec(tmpl, bos_token: str, eos_token: str, tpl_kwargs: dict) -> dict:
    probe_tools = [{
        "type": "function",
        "function": {
            "name": "__PROBE_FN1__",
            "description": "Probe tool",
            "parameters": {
                "type": "object",
                "properties": {
                    "__PROBE_K1__": {"type": "string", "description": "k1"},
                    "__PROBE_K2__": {"type": "string", "description": "k2"},
                },
                "required": ["__PROBE_K1__", "__PROBE_K2__"],
            },
        },
    }]

    def _r(msgs, add_gen: bool) -> str:
        ctx = {
            "messages": msgs,
            "tools": probe_tools,
            "add_generation_prompt": add_gen,
            "bos_token": bos_token,
            "eos_token": eos_token,
        }
        ctx.update(tpl_kwargs)
        return tmpl.render(**ctx)

    tc0_msg = {"id": "__PROBE_ID1__", "type": "function", "function": {"name": "__PROBE_FN1__", "arguments": {}}}
    tc1_msg = {"id": "__PROBE_ID1__", "type": "function", "function": {"name": "__PROBE_FN1__", "arguments": {"__PROBE_K1__": "__PROBE_V1__", "__PROBE_K2__": "__PROBE_V2__"}}}
    tc2_msg = {"id": "__PROBE_ID2__", "type": "function", "function": {"name": "__PROBE_FN2__", "arguments": {"__PROBE_K3__": "__PROBE_V3__"}}}
    tc_num_msg = {"id": "__PROBE_ID1__", "type": "function", "function": {"name": "__PROBE_FN1__", "arguments": {"__PROBE_K1__": 987654321}}}

    def _safe_r(msgs, add_gen):
        try:
            return _r(msgs, add_gen)
        except Exception:
            return ""

    gen_prefix = _safe_r([{"role": "user", "content": "__PROBE_U__"}], True)
    asst_plain = _safe_r([{"role": "user", "content": "__PROBE_U__"}, {"role": "assistant", "content": "__PROBE_A__"}], False)
    asst_think = _safe_r([{"role": "user", "content": "__PROBE_U__"}, {"role": "assistant", "reasoning_content": "__PROBE_R__", "content": "__PROBE_A__"}], False)
    asst_plain_tc = _safe_r([{"role": "user", "content": "__PROBE_U__"}, {"role": "assistant", "content": "__PROBE_A__", "tool_calls": [tc1_msg]}], False)
    asst_think_tc = _safe_r([{"role": "user", "content": "__PROBE_U__"}, {"role": "assistant", "reasoning_content": "__PROBE_R__", "content": "__PROBE_A__", "tool_calls": [tc1_msg]}], False)

    think_open, think_close = "", ""
    use_think, use_plain = ("", "")
    if "__PROBE_R__" in asst_think and "__PROBE_A__" in asst_think:
        use_think, use_plain = asst_think, asst_plain
    elif "__PROBE_R__" in asst_think_tc and "__PROBE_A__" in asst_think_tc:
        use_think, use_plain = asst_think_tc, asst_plain_tc

    if use_think:
        ir, ia = use_think.find("__PROBE_R__"), use_think.find("__PROBE_A__")
        if ir < ia:
            between = use_think[ir + len("__PROBE_R__"):ia].strip()
            if between:
                think_close = between
            if "__PROBE_A__" in use_plain:
                plain_hdr = use_plain[:use_plain.find("__PROBE_A__")]
                think_hdr = use_think[:ir]
                if think_close and plain_hdr.rstrip().endswith(think_close):
                    m_open = re.search(r"(<[^<>]+>)\s*$", think_hdr)
                    if m_open:
                        think_open = m_open.group(1)
                else:
                    cp = len(_lcp(plain_hdr, think_hdr))
                    if cp > 0 and think_hdr[cp - 1] not in (">", "\n"):
                        last_lt = think_hdr.rfind("<", 0, cp)
                        if last_lt != -1:
                            cp = last_lt
                    cand_open = think_hdr[cp:].strip()
                    if cand_open:
                        think_open = cand_open
    elif gen_prefix and "__PROBE_A__" in asst_plain:
        plain_hdr = asst_plain[:asst_plain.find("__PROBE_A__")]
        cp = len(_lcp(plain_hdr, gen_prefix))
        extra_tail = gen_prefix[cp:].strip()
        if extra_tail and extra_tail.startswith("<") and extra_tail.endswith(">"):
            think_open = extra_tail
            if extra_tail.startswith("<|") and ">" in extra_tail and not extra_tail.endswith("|>"):
                think_close = "<" + extra_tail.split(">", 1)[0][2:] + "|>"
            elif extra_tail.startswith("<") and not extra_tail.startswith("</"):
                think_close = "</" + extra_tail[1:]

    tool_spec = {"kind": "none"}
    empty_asst = _safe_r([{"role": "user", "content": "__PROBE_U__"}, {"role": "assistant", "content": ""}], False)
    tc0_full = _safe_r([{"role": "user", "content": "__PROBE_U__"}, {"role": "assistant", "content": "", "tool_calls": [tc0_msg]}], False)
    tc1_full = _safe_r([{"role": "user", "content": "__PROBE_U__"}, {"role": "assistant", "content": "", "tool_calls": [tc1_msg]}], False)
    tc2_full = _safe_r([{"role": "user", "content": "__PROBE_U__"}, {"role": "assistant", "content": "", "tool_calls": [tc1_msg, tc2_msg]}], False)
    tc_num_full = _safe_r([{"role": "user", "content": "__PROBE_U__"}, {"role": "assistant", "content": "", "tool_calls": [tc_num_msg]}], False)

    tc1_block = _extract_diff_block(empty_asst, tc1_full) if (empty_asst and tc1_full) else ""
    tc2_block = _extract_diff_block(empty_asst, tc2_full) if (empty_asst and tc2_full) else ""
    tc0_block = _extract_diff_block(empty_asst, tc0_full) if (empty_asst and tc0_full) else ""
    tc_num_block = _extract_diff_block(empty_asst, tc_num_full) if (empty_asst and tc_num_full) else ""

    fn1_marker = "__PROBE_FN1__" if "__PROBE_FN1__" in tc1_block else ("__PROBE_ID1__" if "__PROBE_ID1__" in tc1_block else "")
    fn2_marker = "__PROBE_FN2__" if "__PROBE_FN2__" in tc2_block else ("__PROBE_ID2__" if "__PROBE_ID2__" in tc2_block else "")
    id_is_name = (fn1_marker == "__PROBE_ID1__")

    if fn1_marker and "__PROBE_V1__" in tc1_block and "__PROBE_V2__" in tc1_block:
        if think_close and think_close in tc1_block[:tc1_block.find(fn1_marker)]:
            tc1_block = tc1_block[tc1_block.find(think_close) + len(think_close):].lstrip()
        if think_close and fn1_marker in tc2_block and think_close in tc2_block[:tc2_block.find(fn1_marker)]:
            tc2_block = tc2_block[tc2_block.find(think_close) + len(think_close):].lstrip()
        if think_close and fn1_marker in tc0_block and think_close in tc0_block[:tc0_block.find(fn1_marker)]:
            tc0_block = tc0_block[tc0_block.find(think_close) + len(think_close):].lstrip()
        if think_close and fn1_marker in tc_num_block and think_close in tc_num_block[:tc_num_block.find(fn1_marker)]:
            tc_num_block = tc_num_block[tc_num_block.find(think_close) + len(think_close):].lstrip()

        fn1_idx = tc1_block.find(fn1_marker)
        k1_idx = tc1_block.find("__PROBE_K1__", fn1_idx)
        v1_idx = tc1_block.find("__PROBE_V1__", k1_idx)
        k2_idx = tc1_block.find("__PROBE_K2__", v1_idx)
        v2_idx = tc1_block.find("__PROBE_V2__", k2_idx)
        v2_end = v2_idx + len("__PROBE_V2__")

        classified = False
        for j in range(0, fn1_idx):
            if tc1_block[j] in "{[":
                obj, end_j = _find_json_span(tc1_block, j)
                if end_j != -1 and end_j >= v2_end:
                    item = obj[0] if (isinstance(obj, list) and obj) else obj
                    name_path = _find_probe_key_path(item, fn1_marker)
                    args_path = _find_probe_key_path(item, "__PROBE_V1__")
                    if name_path and args_path and args_path[-1] == "__PROBE_K1__":
                        tool_spec = {
                            "kind": "json",
                            "id_is_name": id_is_name,
                            "wrap_open": tc1_block[:j].strip(),
                            "wrap_close": tc1_block[end_j:].strip(),
                            "is_array": isinstance(obj, list),
                            "name_path": name_path,
                            "args_path": args_path[:-1],
                        }
                        classified = True
                        break

        if not classified:
            fn1_after = fn1_idx + len(fn1_marker)
            for j in range(fn1_after, k1_idx):
                if tc1_block[j] == "{":
                    obj, end_j = _find_json_span(tc1_block, j)
                    if isinstance(obj, dict) and obj.get("__PROBE_K1__") == "__PROBE_V1__" and end_j >= v2_end:
                        pre = tc1_block[:fn1_idx]
                        post = tc1_block[end_j:]
                        fn2_in_2 = tc2_block.find(fn2_marker) if fn2_marker else -1
                        v2_end_2 = tc2_block.find("__PROBE_V2__") + len("__PROBE_V2__")
                        if fn2_in_2 != -1 and v2_end_2 != -1:
                            end_j_2 = tc2_block.find("}", v2_end_2) + 1
                            gap12 = tc2_block[end_j_2:fn2_in_2] if end_j_2 > 0 else ""
                        else:
                            gap12 = ""
                        rep_pre = _lcs_tag_safe(pre, gap12) if gap12 else pre
                        outer_open = pre[:len(pre) - len(rep_pre)].strip() if rep_pre else ""
                        rep_post = _lcp_tag_safe(post, gap12) if gap12 else post
                        outer_close = post[len(rep_post):].strip() if rep_post else ""
                        if outer_open and not outer_close:
                            outer_open = ""
                            rep_pre = pre
                        tool_spec = {
                            "kind": "name_json",
                            "id_is_name": id_is_name,
                            "outer_open": outer_open,
                            "outer_close": outer_close,
                            "wrap_open": rep_pre.strip(),
                            "name_args_sep": tc1_block[fn1_after:j],
                            "wrap_close": rep_post.strip(),
                        }
                        classified = True
                        break

        if not classified:
            pre = tc1_block[:fn1_idx]
            s_fn_to_k1 = tc1_block[fn1_idx + len(fn1_marker):k1_idx]
            s_k_to_v = tc1_block[k1_idx + len("__PROBE_K1__"):v1_idx]
            s_v1_to_k2 = tc1_block[v1_idx + len("__PROBE_V1__"):k2_idx]
            s_post = tc1_block[v2_end:]
            val_close = _lcp_tag_safe(s_v1_to_k2, s_post)
            key_open = _lcs_tag_safe(s_fn_to_k1, s_v1_to_k2)
            fn_hdr_end = s_fn_to_k1[:len(s_fn_to_k1) - len(key_open)] if key_open else s_fn_to_k1

            fn2_in_2 = tc2_block.find(fn2_marker) if fn2_marker else -1
            v2_end_2 = tc2_block.find("__PROBE_V2__") + len("__PROBE_V2__")
            gap12 = tc2_block[v2_end_2:fn2_in_2] if (fn2_in_2 != -1 and v2_end_2 != -1) else ""
            rep_call_end = _lcp_tag_safe(s_post, gap12) if gap12 else s_post
            outer_close = s_post[len(rep_call_end):].strip() if rep_call_end else ""
            call_end = rep_call_end[len(val_close):] if (rep_call_end and rep_call_end.startswith(val_close)) else s_post[len(val_close):]
            rep_pre = _lcs_tag_safe(pre, gap12) if gap12 else pre
            outer_open = pre[:len(pre) - len(rep_pre)].strip() if rep_pre else ""
            if outer_open and not outer_close:
                outer_open = ""
                rep_pre = pre

            k_to_v_alts = []
            if tc_num_block and fn1_marker in tc_num_block:
                k1_n = tc_num_block.find("__PROBE_K1__")
                v1_n = tc_num_block.find("987654321", k1_n) if k1_n != -1 else -1
                if k1_n != -1 and v1_n != -1:
                    s_k_to_v_num = tc_num_block[k1_n + len("__PROBE_K1__"):v1_n]
                    if s_k_to_v_num != s_k_to_v:
                        k_to_v_alts.append(s_k_to_v_num)

            if fn_hdr_end.strip() == "{" and call_end.lstrip().startswith("}"):
                tool_spec = {
                    "kind": "brace_kv",
                    "id_is_name": id_is_name,
                    "outer_open": outer_open,
                    "outer_close": outer_close,
                    "call_prefix": rep_pre.strip(),
                    "call_close": call_end.lstrip()[1:].strip(),
                    "str_delim": val_close.strip() or '"',
                }
            else:
                zero_after = tc0_block[tc0_block.find(fn1_marker) + len(fn1_marker):] if fn1_marker in tc0_block else ""
                zero_hdr = fn_hdr_end.strip() or (_lcp_tag_safe(fn_hdr_end, zero_after).strip() if zero_after else "")
                tool_spec = {
                    "kind": "delimited",
                    "id_is_name": id_is_name,
                    "outer_open": outer_open,
                    "outer_close": outer_close,
                    "call_open": rep_pre.strip(),
                    "fn_hdr_end": zero_hdr,
                    "key_open": key_open.strip(),
                    "k_to_v": s_k_to_v,
                    "k_to_v_alts": k_to_v_alts,
                    "val_close": val_close,
                    "call_end": call_end.strip(),
                }

    return {"think_open": think_open, "think_close": think_close, "tool_spec": tool_spec}


def _coerce_param_value(tool_name: str, param_name: str, raw_val: str):
    val = raw_val
    schema_type = None
    for t in ALL_TOOLS:
        if t["name"] == tool_name:
            schema_type = (((t.get("parameters") or {}).get("properties") or {}).get(param_name) or {}).get("type")
            break
    if schema_type == "integer":
        try:
            return int(val.strip())
        except Exception:
            return val
    if schema_type == "number":
        try:
            return float(val.strip())
        except Exception:
            return val
    if schema_type in ("boolean", "object", "array"):
        try:
            return json.loads(val.strip())
        except Exception:
            return val
    return val


def extract_tool_calls_with_spec(text: str, spec: dict):
    tool_spec = (spec or {}).get("tool_spec") or {}
    kind = tool_spec.get("kind", "none")
    id_is_name = bool(tool_spec.get("id_is_name"))
    if not text or kind == "none":
        return text, []

    extracted, spans = [], []

    def _add_call(raw_ident: str, args_str: str):
        if id_is_name:
            extracted.append((raw_ident.strip(), _resolve_tool_name_from_id(raw_ident), args_str))
        else:
            extracted.append((None, raw_ident.strip(), args_str))

    if kind == "json":
        w_open, w_close = tool_spec.get("wrap_open") or "", tool_spec.get("wrap_close") or ""
        name_path = tool_spec.get("name_path") or ["name"]
        args_path = tool_spec.get("args_path") or ["arguments"]

        def _consume(obj):
            added = 0
            for it in (obj if isinstance(obj, list) else [obj]):
                if not isinstance(it, dict):
                    continue
                nm = _get_at_path(it, name_path)
                if not nm:
                    continue
                args = _get_at_path(it, args_path) if args_path else {}
                args = {} if args is None else args
                _add_call(str(nm), args if isinstance(args, str) else jdump(args))
                added += 1
            return added > 0

        if w_open and w_close:
            for m in re.finditer(re.escape(w_open) + r"\s*([\s\S]*?)\s*" + re.escape(w_close), text):
                obj, _ = _find_json_span(m.group(1).strip(), 0)
                if obj is not None and _consume(obj):
                    spans.append((m.start(), m.end()))
        elif w_open:
            pos = 0
            while pos < len(text):
                idx = text.find(w_open, pos)
                if idx == -1:
                    break
                j = idx + len(w_open)
                while j < len(text) and text[j].isspace():
                    j += 1
                obj, end_j = _find_json_span(text, j)
                if obj is not None and _consume(obj):
                    spans.append((idx, end_j))
                    pos = end_j
                else:
                    pos = idx + len(w_open)
        else:
            pos = 0
            while pos < len(text):
                cands = [x for x in (text.find("{", pos), text.find("[", pos)) if x != -1]
                if not cands:
                    break
                j = min(cands)
                obj, end_j = _find_json_span(text, j)
                if obj is not None and _consume(obj):
                    spans.append((j, end_j))
                    pos = end_j
                else:
                    pos = j + 1

    elif kind == "name_json":
        o_open, o_close = tool_spec.get("outer_open") or "", tool_spec.get("outer_close") or ""
        w_open, sep, w_close = tool_spec.get("wrap_open") or "", tool_spec.get("name_args_sep") or "", tool_spec.get("wrap_close") or ""
        region_start, region_end = 0, len(text)
        has_outer = bool(o_open and o_close and o_open in text and o_close in text)
        if has_outer:
            rs, re_ = text.find(o_open), text.rfind(o_close)
            if rs < re_:
                region_start, region_end = rs + len(o_open), re_
        id_pat = (r"([^\r\n" + (r"<" if sep.startswith("<") else "") + r"]+?)" if sep else r"([A-Za-z0-9_.:-]+)")
        pat = (re.escape(w_open) + r"\s*" if w_open else "") + id_pat + r"\s*" + re.escape(sep) + r"\s*"
        pos = region_start
        while pos < region_end:
            m = re.search(pat, text[pos:region_end])
            if not m:
                break
            m_start, j = pos + m.start(), pos + m.end()
            obj, end_j = _find_json_span(text, j)
            if isinstance(obj, dict) and end_j <= region_end:
                span_end = end_j
                if w_close:
                    after = text[end_j:region_end].lstrip()
                    if after.startswith(w_close):
                        span_end = region_end - len(after) + len(w_close)
                _add_call(m.group(1), jdump(obj))
                spans.append((m_start, span_end))
                pos = span_end
            else:
                pos = j
        if extracted and has_outer and region_start > 0:
            spans = [(text.find(o_open), text.rfind(o_close) + len(o_close))]

    elif kind == "brace_kv":
        o_open, o_close = tool_spec.get("outer_open") or "", tool_spec.get("outer_close") or ""
        c_pref, c_close, str_delim = tool_spec.get("call_prefix") or "", tool_spec.get("call_close") or "", tool_spec.get("str_delim") or '"'
        region_start, region_end = 0, len(text)
        has_outer = bool(o_open and o_close and o_open in text and o_close in text)
        if has_outer:
            rs, re_ = text.find(o_open), text.rfind(o_close)
            if rs < re_:
                region_start, region_end = rs + len(o_open), re_
        pat = (re.escape(c_pref) + r"\s*" if c_pref else "") + r"([A-Za-z0-9_.:-]+)\s*\{"
        pos = region_start
        while pos < region_end:
            m = re.search(pat, text[pos:region_end])
            if not m:
                break
            m_start, brace_open = pos + m.start(), pos + m.end() - 1
            brace_close = _extract_balanced_braces(text, brace_open, str_delim=str_delim)
            if brace_close == -1 or brace_close >= region_end:
                break
            span_end = brace_close + 1
            if c_close:
                after = text[span_end:region_end].lstrip()
                if after.startswith(c_close):
                    span_end = region_end - len(after) + len(c_close)
            _add_call(m.group(1), jdump(_parse_kv_braces(text[brace_open:brace_close + 1], str_delim=str_delim)))
            spans.append((m_start, span_end))
            pos = span_end
        if extracted and has_outer and region_start > 0:
            spans = [(text.find(o_open), text.rfind(o_close) + len(o_close))]

    elif kind == "delimited":
        o_open, o_close = tool_spec.get("outer_open") or "", tool_spec.get("outer_close") or ""
        c_open, hdr_end = tool_spec.get("call_open") or "", tool_spec.get("fn_hdr_end") or ""
        k_open, k_to_v = tool_spec.get("key_open") or "", tool_spec.get("k_to_v") or ""
        v_close, c_end = tool_spec.get("val_close") or "", tool_spec.get("call_end") or ""

        outer_spans = []
        search_regions = [(0, len(text))]
        if o_open and o_close:
            oo_pat = _ws_flex(o_open) if o_open.strip() else re.escape(o_open)
            oc_pat = _ws_flex(o_close) if o_close.strip() else re.escape(o_close)
            oo_matches = list(re.finditer(oo_pat, text))
            oc_matches = list(re.finditer(oc_pat, text))
            if oo_matches and oc_matches:
                if len(oo_matches) == len(oc_matches) and all(a.end() <= b.start() for a, b in zip(oo_matches, oc_matches)):
                    search_regions = [(a.end(), b.start()) for a, b in zip(oo_matches, oc_matches)]
                    outer_spans = [(a.start(), b.end()) for a, b in zip(oo_matches, oc_matches)]
                elif oo_matches[0].end() <= oc_matches[-1].start():
                    search_regions = [(oo_matches[0].end(), oc_matches[-1].start())]
                    outer_spans = [(oo_matches[0].start(), oc_matches[-1].end())]

        call_pat = _ws_flex(c_open) + r"([A-Za-z0-9_.:-]+)" + (_ws_flex(hdr_end) if hdr_end else r"\s*") + r"([\s\S]*?)" + _ws_flex(c_end)

        k_to_v_bases = []
        for cand in [k_to_v] + list(tool_spec.get("k_to_v_alts") or []):
            cb = (cand or "").rstrip("\r\n")
            if cb not in k_to_v_bases:
                k_to_v_bases.append(cb)
        if not k_to_v_bases:
            k_to_v_bases = [""]
        first_chars = "".join(dict.fromkeys(b[0] for b in k_to_v_bases if b))
        k_to_v_pat = "(?:" + "|".join(re.escape(b) for b in k_to_v_bases) + ")" if any(k_to_v_bases) else ""
        nl_after_k = r"\r?\n?" if k_to_v.endswith(("\n", "\r")) else ""
        nl_before_v = r"\r?\n?" if v_close.startswith(("\n", "\r")) else ""

        v_close_base = v_close.lstrip("\r\n")
        if v_close_base.rstrip("\r\n"):
            v_close_base = v_close_base.rstrip("\r\n")
        v_close_pat = _ws_flex(v_close_base) if v_close_base.strip() else re.escape(v_close_base)

        param_pat = (
            _ws_flex(k_open)
            + r"([^\r\n" + re.escape(first_chars) + r"]+)"
            + k_to_v_pat + nl_after_k
            + r"([\s\S]*?)"
            + nl_before_v + v_close_pat
        )

        matched_outer = set()
        for reg_idx, (r_start, r_end) in enumerate(search_regions):
            for m in re.finditer(call_pat, text[r_start:r_end]):
                raw_ident = m.group(1).strip()
                tname = _resolve_tool_name_from_id(raw_ident) if id_is_name else raw_ident
                args = {}
                if k_open and v_close_base:
                    for pm in re.finditer(param_pat, m.group(2)):
                        pname = pm.group(1).strip()
                        args[pname] = _coerce_param_value(tname, pname, pm.group(2))
                _add_call(raw_ident, jdump(args))
                spans.append((r_start + m.start(), r_start + m.end()))
                if outer_spans:
                    matched_outer.add(reg_idx)

        if extracted and outer_spans and matched_outer:
            spans = [outer_spans[i] for i in sorted(matched_outer)]

    if not extracted:
        return text, []
    pieces, pos = [], 0
    for a, b in sorted(spans):
        if a >= pos:
            pieces.append(text[pos:a])
            pos = b
    pieces.append(text[pos:])
    return "".join(pieces).strip(), [
        {"id": cid or f"call_{i}", "type": "function", "function": {"name": nm, "arguments": a}}
        for i, (cid, nm, a) in enumerate(extracted)
    ]


def _detect_trailing_open_think(prefix: str, think_open: str) -> bool:
    return bool(think_open) and prefix.rstrip().endswith(think_open)


def render_prompt_for_completion(
    messages: list,
    tools: list,
    continuing_assistant: bool = False,
    last_assistant_raw: dict = None,
    cfg: dict = None,
    media_marker: str = "<__media__>",
):
    c = SETTINGS if cfg is None else cfg
    tpl_src, tpl_label, _ = resolve_jinja_source(c)
    bos_token = c.get("bos_token") or ""
    eos_token = c.get("eos_token") or ""
    tpl_kwargs = parse_json_obj(c.get("template_kwargs_json", "{}"), "Template kwargs (JSON)")

    env = _make_jinja_env()
    tmpl = env.from_string(tpl_src)
    spec = derive_template_spec(tmpl, bos_token, eos_token, tpl_kwargs)
    t_open, t_close = spec["think_open"], spec["think_close"]

    tpl_img_token = _probe_image_block_token(tmpl, bos_token, eos_token, tpl_kwargs)
    escape_tokens = tuple(dict.fromkeys(
        t for t in (tpl_img_token, *_KNOWN_FORBIDDEN_IMG_TOKENS)
        if t and (t == tpl_img_token or t in tpl_src)
    ))
    prepared_msgs, multimodal_data = _prepare_messages_with_media_markers(
        messages,
        media_marker,
        use_image_blocks=bool(tpl_img_token),
        escape_tokens=escape_tokens,
    )
    server_marker = media_marker or "<__media__>"

    def _finalize_prompt(p: str) -> str:
        if tpl_img_token and multimodal_data and tpl_img_token != server_marker:
            return p.replace(tpl_img_token, server_marker)
        return p

    def _render(msgs, add_gen: bool) -> str:
        ctx = {
            "messages": prepare_messages_for_jinja(msgs),
            "tools": tools or None,
            "add_generation_prompt": add_gen,
            "bos_token": bos_token,
            "eos_token": eos_token,
        }
        ctx.update(tpl_kwargs)
        return tmpl.render(**ctx)

    if continuing_assistant and prepared_msgs and prepared_msgs[-1].get("role") == "assistant":
        prior = prepared_msgs[:-1]
        raw_last = last_assistant_raw or prepared_msgs[-1]
        a_thought = _escape_literal_tokens(raw_last.get("reasoning_content") or "", escape_tokens)
        a_text = _escape_literal_tokens(raw_last.get("content") or "", escape_tokens)
        try:
            prefix = _render(prior, True)
        except Exception:
            prefix = _render(prepared_msgs, False)
            if eos_token and prefix.rstrip().endswith(eos_token):
                prefix = prefix[:prefix.rfind(eos_token)]
            return _finalize_prompt(prefix), _detect_trailing_open_think(prefix, t_open), tpl_label, spec, multimodal_data

        prompt_opened = _detect_trailing_open_think(prefix, t_open)
        ot, ct = t_open or "<think>", t_close or "</think>"
        if a_thought and not a_text:
            prompt = prefix + a_thought if prompt_opened else prefix + f"{ot}\n{a_thought}"
            return _finalize_prompt(prompt), True, tpl_label, spec, multimodal_data
        if a_thought and a_text:
            sep = "" if a_thought.endswith("\n") else "\n"
            prompt = prefix + (f"{a_thought}{sep}{ct}\n\n{a_text}" if prompt_opened else f"{ot}\n{a_thought}{sep}{ct}\n\n{a_text}")
            return _finalize_prompt(prompt), False, tpl_label, spec, multimodal_data
        if a_text:
            prompt = prefix + f"{ct}\n\n{a_text}" if prompt_opened else prefix + a_text
            return _finalize_prompt(prompt), False, tpl_label, spec, multimodal_data
        return _finalize_prompt(prefix), prompt_opened, tpl_label, spec, multimodal_data

    prompt = _render(prepared_msgs, True)
    return _finalize_prompt(prompt), _detect_trailing_open_think(prompt, t_open), tpl_label, spec, multimodal_data


class CompletionStreamParser:
    def __init__(self, initial_in_thought: bool = False, think_open: str = "", think_close: str = ""):
        self.in_thought = initial_in_thought
        self.open_tags = (think_open,) if think_open else ()
        self.close_tags = (think_close,) if think_close else ()
        self.buf = ""
        self.just_closed_thought = False
        self.emitted_text_since_close = False

    @staticmethod
    def _find_first_tag(text: str, tags: tuple):
        best_idx, best_tag = -1, None
        for t in tags:
            i = text.find(t)
            if i != -1 and (best_idx == -1 or i < best_idx):
                best_idx, best_tag = i, t
        return best_idx, best_tag

    @staticmethod
    def _max_prefix_hold(text: str, tags: tuple) -> int:
        if not tags:
            return 0
        max_len = max(len(t) for t in tags) - 1
        tail = text[-max_len:] if max_len > 0 else ""
        best = 0
        for k in range(1, len(tail) + 1):
            if any(t.startswith(tail[-k:]) for t in tags):
                best = k
        return best

    def _emit_text(self, s: str, out: list):
        if not s:
            return
        if self.just_closed_thought and not self.emitted_text_since_close:
            s = s.lstrip("\r\n")
            if not s:
                return
            self.emitted_text_since_close = True
        out.append(("text", s))

    def feed(self, delta: str) -> list:
        out = []
        if not delta:
            return out
        self.buf += delta
        while self.buf:
            if self.in_thought:
                if not self.close_tags:
                    out.append(("thought", self.buf))
                    self.buf = ""
                    break
                idx, tag = self._find_first_tag(self.buf, self.close_tags)
                if idx != -1:
                    if idx > 0:
                        out.append(("thought", self.buf[:idx]))
                    self.buf = self.buf[idx + len(tag):]
                    self.in_thought = False
                    self.just_closed_thought = True
                    self.emitted_text_since_close = False
                    continue
                hold = self._max_prefix_hold(self.buf, self.close_tags)
                safe = len(self.buf) - hold
                if safe > 0:
                    out.append(("thought", self.buf[:safe]))
                    self.buf = self.buf[safe:]
                break
            else:
                if not self.open_tags:
                    self._emit_text(self.buf, out)
                    self.buf = ""
                    break
                idx, tag = self._find_first_tag(self.buf, self.open_tags)
                if idx != -1:
                    self._emit_text(self.buf[:idx], out)
                    self.buf = self.buf[idx + len(tag):]
                    self.in_thought = True
                    self.just_closed_thought = False
                    continue
                hold = self._max_prefix_hold(self.buf, self.open_tags)
                safe = len(self.buf) - hold
                if safe > 0:
                    self._emit_text(self.buf[:safe], out)
                    self.buf = self.buf[safe:]
                break
        return out

    def flush(self) -> list:
        out = []
        if self.buf:
            if self.in_thought:
                out.append(("thought", self.buf))
            else:
                self._emit_text(self.buf, out)
            self.buf = ""
        return out


def make_conn(base_url: str, job=None, connect_timeout=None, tls_timeout=None, read_timeout=None):
    parsed = urllib.parse.urlsplit(normalize_server_url(base_url))
    scheme = parsed.scheme.lower()
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if scheme == "https" else 80)
    base_path = parsed.path.rstrip("/")
    c_to = _to_timeout(SETTINGS.get("connect_timeout_sec", 6), 6.0) if connect_timeout is None else connect_timeout
    t_to = _to_timeout(SETTINGS.get("tls_timeout_sec", 12), 12.0) if tls_timeout is None else tls_timeout
    r_to = _to_timeout(SETTINGS.get("stream_read_timeout_sec", 0), None) if read_timeout is None else read_timeout

    class _FastConn(http.client.HTTPSConnection if scheme == "https" else http.client.HTTPConnection):
        def connect(self):
            if job:
                job["stage"] = f"1/4 Resolving {self.host}:{self.port}..."
            infos = socket.getaddrinfo(self.host, self.port, type=socket.SOCK_STREAM)
            infos.sort(key=lambda x: 0 if x[0] == socket.AF_INET else 1)
            last_err = None
            ctx = ssl.create_default_context() if scheme == "https" else None
            for family, socktype, proto, _, sockaddr in infos:
                if job and job["stop"].is_set():
                    raise RuntimeError("Stopped by user")
                raw_sock = None
                try:
                    if job:
                        job["stage"] = f"2/4 Connecting to {sockaddr[0]}:{self.port}..."
                    raw_sock = socket.socket(family, socktype, proto)
                    raw_sock.settimeout(c_to)
                    raw_sock.connect(sockaddr)
                    try:
                        raw_sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
                        if hasattr(socket, "SIO_KEEPALIVE_VALS"):
                            raw_sock.ioctl(socket.SIO_KEEPALIVE_VALS, (1, 15000, 5000))
                    except Exception:
                        pass
                    if ctx is not None:
                        if job:
                            job["stage"] = f"2/4 TLS handshake with {sockaddr[0]}..."
                        raw_sock.settimeout(t_to)
                        s = ctx.wrap_socket(raw_sock, server_hostname=self.host)
                    else:
                        s = raw_sock
                    s.settimeout(r_to)
                    self.sock = s
                    return
                except Exception as e:
                    last_err = e
                    if raw_sock is not None:
                        try:
                            raw_sock.close()
                        except Exception:
                            pass
            raise last_err or OSError(f"Could not connect to {self.host}:{self.port}")

    return _FastConn(host, port, timeout=r_to), base_path


def close_conn(conn) -> None:
    if conn is None:
        return
    try:
        if getattr(conn, "sock", None) is not None:
            conn.sock.shutdown(socket.SHUT_RDWR)
    except Exception:
        pass
    try:
        conn.close()
    except Exception:
        pass


def kill_proc_tree(proc) -> None:
    if proc is None:
        return
    try:
        if os.name == "nt":
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=4)
        else:
            if hasattr(os, "killpg"):
                os.killpg(os.getpgid(proc.pid), getattr(signal, "SIGKILL", 9))
            else:
                proc.kill()
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


def create_job(stage: str) -> dict:
    global NEXT_JOB_ID
    now = time.monotonic()
    with JOBS_LOCK:
        NEXT_JOB_ID += 1
        job = {
            "id": NEXT_JOB_ID, "stage": stage, "started_at": now, "last_io_at": now,
            "connected": False, "bytes": 0, "chunks": 0, "killed": False, "discard": False,
            "cmd_killed": False, "is_remote_cmd": False, "stop": threading.Event(),
            "finished": threading.Event(), "conn": None, "proc": None, "queue": queue.Queue(),
        }
        JOBS[job["id"]] = job
        return job


def remove_job(job_id: int) -> None:
    with JOBS_LOCK:
        JOBS.pop(job_id, None)


def is_remote_mode() -> bool:
    return (SETTINGS.get("exec_mode") or "local").lower() == "remote"


def remote_base_url() -> str:
    return normalize_receiver_url(SETTINGS.get("receiver_url"))


def remote_rpc(action: str, extra: dict = None, job: dict = None, read_timeout=None, connect_timeout=5.0) -> dict:
    req_id = secrets.token_hex(8)
    extra_dict = dict(extra or {})
    cfg_override = extra_dict.pop("cfg", None) or {}
    ws_override = extra_dict.pop("workspace", None)

    with LOCK:
        cfg_snap = {
            "max_read_chars": SETTINGS.get("max_read_chars", 200000),
            "max_cmd_chars": SETTINGS.get("max_cmd_chars", 16000),
            "cmd_timeout_sec": SETTINGS.get("cmd_timeout_sec", 0),
            "allow_run_command": SETTINGS.get("allow_run_command", False),
            "backup_on_write": SETTINGS.get("backup_on_write", True),
            "protected_patterns": list(SETTINGS.get("protected_patterns", DEFAULT_PROTECTED)),
        }
        cfg_snap.update(cfg_override)
        ws_val = SETTINGS.get("workspace", "") if ws_override is None else ws_override
        key_path_str = SETTINGS.get("key_path", "")
        allow_plain = bool(SETTINGS.get("allow_plain_fallback"))
        base_url = remote_base_url()

    payload = {"req_id": req_id, "action": action, "workspace": ws_val, "cfg": cfg_snap, **extra_dict}
    key_bytes, key_info = resolve_key_bytes(key_path_str)
    plain = False
    if key_bytes is None:
        if allow_plain:
            plain = True
        else:
            raise RuntimeError(f"Key file not found ({key_info}). Copy key.bin from vm_receiver.py or update Key path.")

    body = jdump(payload).encode("utf-8") if plain else seal_payload(payload, key_bytes)
    headers = {"Content-Type": "application/json" if plain else "application/octet-stream", **({"X-Plain-Fallback": "1"} if plain else {})}
    r_to = read_timeout
    if r_to is None and action == "exec":
        cmd_to = _to_timeout(cfg_snap.get("cmd_timeout_sec", 0), None)
        r_to = (cmd_to + 10.0) if cmd_to else None
    elif r_to is None:
        r_to = 15.0

    conn, base_path = make_conn(base_url, connect_timeout=connect_timeout, read_timeout=r_to)
    if job is not None:
        with JOBS_LOCK:
            job["conn"] = conn
    try:
        conn.request("POST", f"{base_path}/rpc", body=body, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
        if resp.status >= 400:
            try:
                err_obj = json.loads(raw.decode("utf-8", errors="replace")) if plain else open_payload(raw, key_bytes)
                msg = err_obj.get("error") or raw.decode("utf-8", errors="replace")
            except Exception:
                msg = raw.decode("utf-8", errors="replace")
            raise RuntimeError(f"Receiver HTTP {resp.status}: {msg}")
        res = json.loads(raw.decode("utf-8")) if plain else open_payload(raw, key_bytes)
        if res.get("req_id") != req_id:
            raise RuntimeError("Receiver response req_id mismatch.")
        if "error" in res:
            raise RuntimeError(res["error"])
        return res
    finally:
        if job is not None:
            with JOBS_LOCK:
                if job["conn"] is conn:
                    job["conn"] = None
        close_conn(conn)


def kill_running_commands() -> int:
    with JOBS_LOCK:
        procs, has_remote = [], False
        for j in JOBS.values():
            if j["proc"] is not None:
                j["cmd_killed"] = True
                j["stage"] = "Killing command..."
                procs.append((j, j["proc"]))
            if j.get("is_remote_cmd"):
                j["cmd_killed"] = True
                j["stage"] = "Killing remote command..."
                has_remote = True
    for _, p in procs:
        kill_proc_tree(p)
    remote_n = 0
    if has_remote or is_remote_mode():
        try:
            remote_n = int(remote_rpc("kill", read_timeout=5.0).get("killed", 0))
        except Exception:
            pass
    return len(procs) + remote_n


def kill_all_jobs(discard: bool = False, wait_timeout: float = 0.0) -> int:
    with JOBS_LOCK:
        snap = list(JOBS.values())
        any_remote = any(j.get("is_remote_cmd") for j in snap)
        for j in snap:
            j["killed"] = True
            if discard:
                j["discard"] = True
            j["stage"] = "Killed"
            j["stop"].set()
            j["queue"].put({"type": "_aborted"})
    if snap:
        def _teardown():
            for j in snap:
                if j["proc"] is not None:
                    kill_proc_tree(j["proc"])
                    j["proc"] = None
                close_conn(j["conn"])
                j["conn"] = None
            if any_remote:
                try:
                    remote_rpc("kill", read_timeout=4.0)
                except Exception:
                    pass
        threading.Thread(target=_teardown, daemon=True).start()
        if wait_timeout > 0:
            deadline = time.monotonic() + wait_timeout
            for j in snap:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    break
                j["finished"].wait(timeout=rem)
    return len(snap)


def jobs_summary() -> list:
    now = time.monotonic()
    with JOBS_LOCK:
        return [
            {
                "id": j["id"], "stage": j["stage"], "killed": j["killed"],
                "has_proc": (j["proc"] is not None) or bool(j.get("is_remote_cmd")),
                "elapsed_s": round(now - j["started_at"], 1), "idle_s": round(now - j["last_io_at"], 1),
                "bytes": j["bytes"], "chunks": j["chunks"],
            }
            for j in JOBS.values() if not j["killed"]
        ]


def server_get_json(server_url: str, sub_path: str, api_key: str = "") -> dict:
    c_to = _to_timeout(SETTINGS.get("connect_timeout_sec", 6), 6.0)
    conn, base_path = make_conn(server_url, connect_timeout=c_to, read_timeout=c_to or 10.0)
    headers = {"Authorization": f"Bearer {api_key.strip()}"} if api_key.strip() else {}
    try:
        conn.request("GET", f"{base_path}{sub_path}", headers=headers)
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", errors="replace")
        if resp.status >= 400:
            raise RuntimeError(f"HTTP {resp.status}: {raw}")
        return json.loads(raw) if raw.strip() else {}
    finally:
        close_conn(conn)


def fetch_llama_models(server_url: str, api_key: str = "") -> list:
    data = server_get_json(server_url, "/v1/models", api_key)
    out = []
    for m in (data.get("data") or []):
        mid = m.get("id")
        if not mid:
            continue
        st = (m.get("status") or {}).get("value", "")
        meta = m.get("meta") or {}
        out.append({"id": mid, "status": st, "n_ctx": meta.get("n_ctx_train") or m.get("n_ctx") or 0})
    out.sort(key=lambda x: (0 if x["status"] == "loaded" else 1, x["id"].lower()))
    return out


def fetch_server_props_template(server_url: str, model: str = "", api_key: str = "") -> dict:
    data = None
    if model.strip():
        try:
            data = server_get_json(server_url, f"/props?model={urllib.parse.quote(model.strip())}", api_key)
        except Exception:
            data = None
    if data is None:
        data = server_get_json(server_url, "/props", api_key)
    chat_tpl = data.get("chat_template") or ""
    if not chat_tpl:
        raise RuntimeError("llama-server /props did not return a 'chat_template' field.")
    return {
        "chat_template": chat_tpl,
        "bos_token": data.get("bos_token") or "",
        "eos_token": data.get("eos_token") or "",
        "media_marker": data.get("media_marker") or "",
    }


def fetch_server_media_marker(server_url: str, model: str = "", api_key: str = "") -> str:
    try:
        data = None
        if model.strip():
            try:
                data = server_get_json(server_url, f"/props?model={urllib.parse.quote(model.strip())}", api_key)
            except Exception:
                data = None
        if data is None:
            data = server_get_json(server_url, "/props", api_key)
        marker = (data or {}).get("media_marker") or ""
        if marker:
            return marker
    except Exception:
        pass
    return "<__media__>"


def is_tool_enabled(name: str) -> bool:
    et = SETTINGS.get("enabled_tools") or {}
    if name == "run_command":
        return bool(et.get("run_command", SETTINGS.get("allow_run_command", False)))
    if name in ALL_TOOL_NAMES:
        return bool(et.get(name, True))
    return True


def get_active_tools() -> list:
    return [t for t in ALL_TOOLS if is_tool_enabled(t["name"])]


def openai_tools() -> list:
    return [{"type": "function", "function": {"name": t["name"], "description": t["description"], "parameters": t["parameters"]}} for t in get_active_tools()]


def safe_path(rel_path: str):
    raw_rel = (rel_path or ".").strip()
    if os.name == "nt" and ":" in raw_rel:
        raise ValueError("Drive letters or ':' streams are not allowed in relative paths.")
    root = Path(SETTINGS["workspace"]).resolve()
    target = (root / raw_rel).resolve()
    rel = target.relative_to(root)
    return root, target, rel.as_posix()


def is_protected(rel_posix: str, name: str, patterns=None) -> str:
    parts = [p for p in rel_posix.split("/") if p and p != "."]
    if ".git" in parts or ".hydrogen_backups" in parts:
        return "Protected internal folder (.git / .hydrogen_backups)"
    pats = normalize_patterns(SETTINGS.get("protected_patterns") if patterns is None else patterns)
    rel_l, name_l, parts_l = rel_posix.lower(), name.lower(), [p.lower() for p in parts]
    for pat in pats:
        pat_l = pat.lower()
        if fnmatch.fnmatch(rel_l, pat_l) or fnmatch.fnmatch(name_l, pat_l) or any(fnmatch.fnmatch(seg, pat_l) for seg in parts_l):
            return f"Matches protected pattern '{pat}'"
    return ""


def make_backup(root: Path, target: Path, rel_posix: str) -> str:
    if not SETTINGS.get("backup_on_write") or not target.is_file():
        return ""
    bdir = root / ".hydrogen_backups"
    bdir.mkdir(parents=True, exist_ok=True)
    bpath = bdir / f"{datetime.now().strftime('%Y%m%d_%H%M%S_%f')}__{rel_posix.replace('/', '__').replace(chr(92), '__')}"
    shutil.copy2(target, bpath)
    return bpath.relative_to(root).as_posix()


def preview_tool(name: str, args: dict) -> dict:
    if "_parse_error" in args:
        return {"risky": True, "blocked": f"Invalid tool JSON args: {args['_parse_error']}", "preview": args.get("raw", "")}
    if not is_tool_enabled(name):
        msg = "Shell execution disabled in Settings" if name == "run_command" else f"Tool '{name}' is disabled in Settings"
        return {"risky": True, "blocked": msg, "preview": str(args.get("command", "")) if name == "run_command" else ""}
    if name == "ask_user":
        return {"risky": True, "preview": str(args.get("message") or args.get("question") or args.get("text") or args.get("prompt") or "")}
    if is_remote_mode():
        try:
            return remote_rpc("preview", {"name": name, "args": args}, read_timeout=10.0)["result"]
        except Exception as e:
            if name in ("edit_file", "write_file", "run_command"):
                return {"risky": True, "blocked": f"Remote receiver error: {e}", "preview": str(e)}
            return {"risky": False, "preview": ""}
    if name == "edit_file":
        try:
            _, target, rel = safe_path(args.get("path", ""))
            prot = is_protected(rel, target.name)
            if prot:
                return {"risky": True, "blocked": prot, "preview": f"BLOCKED: {prot}"}
            if not target.is_file():
                return {"risky": True, "blocked": "File does not exist", "preview": f"File not found: {rel}"}
            old = target.read_text(encoding="utf-8", errors="replace")
            old_snip, new_snip = args.get("old_text", ""), args.get("new_text", "")
            cnt = old.count(old_snip) if old_snip else 0
            if cnt != 1:
                return {"risky": True, "preview": f"WARNING: old_text matched {cnt} times (must match once)."}
            diff = "".join(difflib.unified_diff(old.splitlines(keepends=True), old.replace(old_snip, new_snip, 1).splitlines(keepends=True), fromfile=f"a/{rel}", tofile=f"b/{rel}"))
            return {"risky": True, "preview": diff or "(no text change)"}
        except Exception as e:
            return {"risky": True, "blocked": str(e), "preview": f"Path error: {e}"}
    if name == "write_file":
        try:
            _, target, rel = safe_path(args.get("path", ""))
            prot = is_protected(rel, target.name)
            if prot:
                return {"risky": True, "blocked": prot, "preview": f"BLOCKED: {prot}"}
            old_lines = target.read_text(encoding="utf-8", errors="replace").splitlines(keepends=True) if target.is_file() else []
            new_lines = args.get("content", "").splitlines(keepends=True)
            warn = ""
            if target.is_file():
                warn = f"EXISTING FILE OVERWRITE ({len(old_lines)} lines -> {len(new_lines)} lines)."
                if len(old_lines) > 10 and len(new_lines) < len(old_lines) * 0.5:
                    warn = "DANGER: FILE SHRINKS >50%! " + warn
            diff = "".join(difflib.unified_diff(old_lines, new_lines, fromfile=f"a/{rel}", tofile=f"b/{rel}"))
            return {"risky": True, "warning": warn, "preview": diff or "(empty / identical file)"}
        except Exception as e:
            return {"risky": True, "blocked": str(e), "preview": f"Path error: {e}"}
    if name == "run_command":
        return {"risky": True, "preview": args.get("command", "")}
    return {"risky": False, "preview": ""}


def parse_tool_calls_from_msg(msg: dict) -> list:
    out = []
    for i, tc in enumerate(msg.get("tool_calls") or []):
        fn = tc.get("function") or {}
        name, raw_args = fn.get("name", ""), fn.get("arguments") or "{}"
        if isinstance(raw_args, dict):
            args = raw_args
        else:
            try:
                args = json.loads(raw_args, strict=False)
                if not isinstance(args, dict):
                    args = {"value": args}
            except Exception as e:
                args = {"_parse_error": str(e), "raw": raw_args}
        out.append({"id": i, "call_id": tc.get("id") or f"call_{i}", "name": name, "args": args, **preview_tool(name, args)})
    return out


if STATE["history"] and STATE["history"][-1].get("role") == "assistant" and STATE["history"][-1].get("tool_calls"):
    STATE["pending_calls"] = parse_tool_calls_from_msg(STATE["history"][-1])


def _cap_cmd_output(stdout: str, stderr: str) -> dict:
    try:
        max_cmd = int(SETTINGS.get("max_cmd_chars", 16000))
    except Exception:
        max_cmd = 16000
    raw_out_len, raw_err_len = len(stdout), len(stderr)
    if max_cmd <= 0 or (raw_out_len + raw_err_len) <= max_cmd:
        return {"stdout": stdout, "stderr": stderr, "truncated": False, "warning": ""}
    err_budget = min(raw_err_len, max(min(500, max_cmd), max_cmd // 3)) if raw_err_len else 0
    out_budget = max(0, max_cmd - err_budget)
    if raw_err_len > err_budget:
        stderr = "...(stderr truncated)...\n" + (stderr[-err_budget:] if err_budget > 0 else "")
    if raw_out_len > out_budget:
        stdout = "...(stdout truncated)...\n" + (stdout[-out_budget:] if out_budget > 0 else "")
    return {
        "stdout": stdout, "stderr": stderr, "truncated": True,
        "warning": f"WARNING: Command output exceeded {max_cmd:,} char limit (raw stdout: {raw_out_len:,} chars, raw stderr: {raw_err_len:,} chars); showing tail.",
    }


def exec_tool(name: str, args: dict, job: dict = None) -> dict:
    try:
        if "_parse_error" in args:
            return {"error": f"Invalid tool JSON arguments: {args['_parse_error']}"}
        if not is_tool_enabled(name):
            return {"error": f"{name} is disabled in Settings."}
        if name == "ask_user":
            return {"error": "ask_user requires interactive user input via /api/tools_run."}
        if is_remote_mode():
            if job is not None and name == "run_command":
                with JOBS_LOCK:
                    job["is_remote_cmd"] = True
            try:
                res = remote_rpc("exec", {"name": name, "args": args}, job=job)["result"]
                if job and job.get("cmd_killed") and isinstance(res, dict) and not res.get("killed_by_user"):
                    res["killed_by_user"] = True
                    res["error"] = res.get("error") or "Command manually killed by user."
                return res
            finally:
                if job is not None and name == "run_command":
                    with JOBS_LOCK:
                        job["is_remote_cmd"] = False

        if name == "list_files":
            root, base, _ = safe_path(args.get("subdir", "."))
            out = []
            for cur, dirs, files in os.walk(base):
                if job and job["stop"].is_set():
                    return {"error": "Aborted by user"}
                dirs[:] = [d for d in sorted(dirs) if d not in IGNORE_DIRS and not (Path(cur) / d).is_symlink() and not is_protected((Path(cur) / d).relative_to(root).as_posix(), d)]
                for f in sorted(files):
                    fp = Path(cur) / f
                    if fp.is_symlink():
                        continue
                    rel = fp.relative_to(root).as_posix()
                    if not is_protected(rel, f):
                        try:
                            sz = fp.stat().st_size
                        except OSError:
                            sz = 0
                        out.append(f"{rel} ({human_size(sz)})")
                    if len(out) >= 250:
                        out.append("... (truncated at 250 files)")
                        return {"files": out}
            return {"files": out}

        if name == "read_file":
            _, p, rel = safe_path(args["path"])
            prot = is_protected(rel, p.name)
            if prot:
                return {"error": f"Read blocked ({prot}): {rel}"}
            if not p.is_file():
                return {"error": f"File not found: {rel}"}
            fsize = p.stat().st_size
            max_chars = max(1000, int(SETTINGS.get("max_read_chars") or 200000))
            start = max(1, int(args.get("start_line") or 1))
            req_end = int(args["end_line"]) if args.get("end_line") else None
            selected, chars, actual_end, cut_by_chars, cut_by_end_line, total, scanned_all = [], 0, start - 1, False, False, 0, True
            with p.open("r", encoding="utf-8", errors="replace") as fh:
                for i, raw_line in enumerate(fh, 1):
                    total = i
                    if i < start:
                        continue
                    if req_end is not None and i > req_end:
                        cut_by_end_line = True
                        if fsize > 25_000_000:
                            scanned_all = False
                            break
                        continue
                    if cut_by_chars:
                        if fsize > 25_000_000:
                            scanned_all = False
                            break
                        continue
                    entry = f"{i}: {raw_line.rstrip(chr(10) + chr(13))}"
                    if chars > 0 and chars + len(entry) + 1 > max_chars:
                        cut_by_chars = True
                        if fsize > 25_000_000:
                            scanned_all = False
                            break
                        continue
                    if chars == 0 and len(entry) > max_chars:
                        entry = entry[:max_chars]
                        selected.append(entry)
                        chars += len(entry)
                        actual_end = i
                        cut_by_chars = True
                        continue
                    selected.append(entry)
                    chars += len(entry) + 1
                    actual_end = i
            total_str = str(total) if scanned_all else f"{total}+"
            warning = ""
            if cut_by_chars:
                warning = f"WARNING: FILE WAS CUT OFF AT {max_chars:,} CHAR LIMIT (showing lines {start}..{actual_end} of {total_str}, size {human_size(fsize)}). Call read_file with start_line={actual_end + 1} for more."
            elif cut_by_end_line:
                warning = f"Partial slice shown (lines {start}..{actual_end} of {total_str}, size {human_size(fsize)})."
            return {"path": rel, "file_size": human_size(fsize), "total_lines": total_str, "start": start, "end": actual_end, "truncated": cut_by_chars or cut_by_end_line or (start > 1), "warning": warning, "content": "\n".join(selected)}

        if name == "search_text":
            root, base, _ = safe_path(args.get("subdir", "."))
            rx = re.compile(args["pattern"], re.IGNORECASE)
            hits = []
            for cur, dirs, files in os.walk(base):
                if job and job["stop"].is_set():
                    return {"error": "Aborted by user"}
                dirs[:] = [d for d in sorted(dirs) if d not in IGNORE_DIRS and not (Path(cur) / d).is_symlink() and not is_protected((Path(cur) / d).relative_to(root).as_posix(), d)]
                for f in files:
                    fp = Path(cur) / f
                    if fp.is_symlink():
                        continue
                    rel = fp.relative_to(root).as_posix()
                    if is_protected(rel, f) or fp.stat().st_size > 512_000:
                        continue
                    try:
                        for idx, line in enumerate(fp.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
                            if rx.search(line):
                                hits.append(f"{rel}:{idx}: {line[:180]}")
                                if len(hits) >= 60:
                                    return {"matches": hits, "truncated": True}
                    except OSError:
                        pass
            return {"matches": hits}

        if name == "edit_file":
            root, p, rel = safe_path(args["path"])
            prot = is_protected(rel, p.name)
            if prot:
                return {"error": f"Write blocked ({prot}): {rel}"}
            if not p.is_file():
                return {"error": f"File not found: {rel}"}
            old = p.read_text(encoding="utf-8", errors="replace")
            old_snip, new_snip = args.get("old_text", ""), args.get("new_text", "")
            cnt = old.count(old_snip) if old_snip else 0
            if cnt != 1:
                return {"error": f"old_text matched {cnt} times in {rel}; must match exactly once."}
            backup = make_backup(root, p, rel)
            p.write_text(old.replace(old_snip, new_snip, 1), encoding="utf-8")
            return {"status": "edited", "path": rel, "backup_file": backup}

        if name == "write_file":
            root, p, rel = safe_path(args["path"])
            prot = is_protected(rel, p.name)
            if prot:
                return {"error": f"Write blocked ({prot}): {rel}"}
            backup = make_backup(root, p, rel)
            p.parent.mkdir(parents=True, exist_ok=True)
            content = args.get("content", "")
            p.write_text(content, encoding="utf-8")
            return {"status": "written", "path": rel, "bytes": len(content.encode("utf-8")), "backup_file": backup}

        if name == "run_command":
            cmd = args["command"]
            cmd_to = _to_timeout(SETTINGS.get("cmd_timeout_sec", 0), None)
            env = {**os.environ, "PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8"}
            tmp_cmd = None
            try:
                if os.name == "nt":
                    if "\n" in cmd or "\r" in cmd:
                        fd, tmp_cmd = tempfile.mkstemp(suffix=".cmd", prefix="llama_cmd_")
                        os.close(fd)
                        Path(tmp_cmd).write_text("@chcp 65001>nul 2>nul\r\n" + cmd + "\r\n", encoding="utf-8")
                        proc = subprocess.Popen(["cmd.exe", "/d", "/c", tmp_cmd], cwd=SETTINGS["workspace"], env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                    else:
                        proc = subprocess.Popen(f"chcp 65001>nul 2>nul & {cmd}", shell=True, cwd=SETTINGS["workspace"], env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                else:
                    proc = subprocess.Popen(cmd, shell=True, cwd=SETTINGS["workspace"], env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
                with JOBS_LOCK:
                    if job is not None:
                        job["proc"] = proc
                try:
                    raw_out, raw_err = proc.communicate(timeout=cmd_to)
                    capped = _cap_cmd_output(decode_cmd_bytes(raw_out), decode_cmd_bytes(raw_err))
                    out = {"exit_code": proc.returncode, "stdout": capped["stdout"], "stderr": capped["stderr"]}
                    if capped["truncated"]:
                        out["truncated"], out["warning"] = True, capped["warning"]
                    if job and job.get("cmd_killed"):
                        out["killed_by_user"], out["error"] = True, "Command manually killed by user."
                    return out
                except subprocess.TimeoutExpired:
                    kill_proc_tree(proc)
                    try:
                        raw_out, raw_err = proc.communicate(timeout=2)
                    except Exception:
                        raw_out, raw_err = b"", b""
                    capped = _cap_cmd_output(decode_cmd_bytes(raw_out), decode_cmd_bytes(raw_err))
                    out = {"timed_out": True, "stdout": capped["stdout"], "stderr": capped["stderr"], "error": f"Command timed out after {int(cmd_to)}s and was killed."}
                    if capped["truncated"]:
                        out["truncated"], out["warning"] = True, capped["warning"]
                    return out
                finally:
                    with JOBS_LOCK:
                        if job is not None and job["proc"] is proc:
                            job["proc"] = None
            finally:
                if tmp_cmd:
                    try:
                        os.unlink(tmp_cmd)
                    except OSError:
                        pass

        return {"error": f"Unknown tool: {name}"}
    except Exception as e:
        return {"error": str(e)}


def strip_thoughts_for_send(history: list) -> list:
    out = []
    for m in history:
        role = m.get("role", "user")
        if role == "tool":
            out.append({"role": "tool", "tool_call_id": m.get("tool_call_id", "call_0"), "name": m.get("name", ""), "content": m.get("content", "")})
        elif role == "assistant":
            msg = {"role": "assistant", "content": m.get("content") or ""}
            if m.get("tool_calls"):
                msg["tool_calls"] = m["tool_calls"]
            out.append(msg)
        else:
            msg = {"role": "user", "content": m.get("content", "")}
            if m.get("images"):
                msg["images"] = m["images"]
            out.append(msg)
    return out


def _estimate_msgs_chars(msgs: list) -> int:
    stripped = []
    img_count = 0
    for m in msgs:
        nm = dict(m)
        imgs = nm.pop("images", None) or []
        img_count += len(imgs)
        stripped.append(nm)
    return len(jdump(stripped)) + img_count * 4000


def compute_context_window(history: list):
    if not history:
        return 0, []
    mode = SETTINGS.get("context_mode", "all")
    valid_starts = [i for i, m in enumerate(history) if m.get("role") == "user"]
    if not valid_starts:
        return 0, strip_thoughts_for_send(history)
    start_idx = 0
    if mode == "messages":
        max_m = max(1, int(SETTINGS.get("context_max_msgs") or 1))
        chosen = valid_starts[-1]
        for s in valid_starts:
            if len(history) - s <= max_m:
                chosen = s
                break
        start_idx = chosen
    elif mode == "tokens":
        max_t = max(1, int(SETTINGS.get("context_max_tokens") or 1))
        base_chars = len(SETTINGS["system_prompt"]) + len(jdump(openai_tools()))
        chosen = valid_starts[-1]
        for s in valid_starts:
            if (base_chars + _estimate_msgs_chars(strip_thoughts_for_send(history[s:]))) // 4 <= max_t:
                chosen = s
                break
        start_idx = chosen
    return start_idx, strip_thoughts_for_send(history[start_idx:])


def compute_completion_messages(history: list) -> list:
    start_idx, _ = compute_context_window(history)
    sliced = history[start_idx:]
    last_plain_asst = -1
    for i in range(len(sliced) - 1, -1, -1):
        if sliced[i].get("role") == "assistant" and not sliced[i].get("tool_calls"):
            last_plain_asst = i
            break
    out = []
    for i, m in enumerate(sliced):
        role = m.get("role", "user")
        if role == "tool":
            out.append({"role": "tool", "tool_call_id": m.get("tool_call_id", "call_0"), "name": m.get("name", ""), "content": m.get("content", "")})
        elif role == "assistant":
            msg = {"role": "assistant", "content": m.get("content") or ""}
            if i > last_plain_asst and m.get("reasoning_content"):
                msg["reasoning_content"] = m["reasoning_content"]
            if m.get("tool_calls"):
                msg["tool_calls"] = m["tool_calls"]
            out.append(msg)
        else:
            msg = {"role": "user", "content": m.get("content", "")}
            if m.get("images"):
                msg["images"] = m["images"]
            out.append(msg)
    return out


def history_view(start_idx: int) -> list:
    out = []
    for idx, m in enumerate(STATE["history"]):
        role = m.get("role", "user")
        imgs = [{"name": im.get("name", "image"), "data_url": im.get("data_url", "")} for im in (m.get("images") or [])]
        if role == "tool":
            raw_c = m.get("content") or ""
            try:
                parsed_res = json.loads(raw_c or "{}")
            except Exception:
                parsed_res = raw_c
            out.append({
                "idx": idx,
                "in_context": idx >= start_idx,
                "role": "tool",
                "kind": "tool_result",
                "text": "",
                "thought": "",
                "images": [],
                "calls": [],
                "results": [{
                    "name": m.get("name", "tool"),
                    "tool_call_id": m.get("tool_call_id", "call_0"),
                    "raw": raw_c,
                    "result": parsed_res,
                }],
            })
        elif role == "assistant" and m.get("tool_calls"):
            calls = []
            for tc in m["tool_calls"]:
                fn = tc.get("function") or {}
                raw_a = fn.get("arguments")
                if isinstance(raw_a, dict):
                    a = raw_a
                    raw_str = jdump(raw_a, indent=2)
                else:
                    raw_str = "" if raw_a is None else str(raw_a)
                    try:
                        a = json.loads(raw_a or "{}", strict=False)
                        if isinstance(a, dict):
                            raw_str = jdump(a, indent=2)
                    except Exception:
                        a = {"raw": raw_a}
                calls.append({
                    "id": tc.get("id") or "",
                    "name": fn.get("name", ""),
                    "args": a,
                    "raw_args": raw_str,
                })
            out.append({"idx": idx, "in_context": idx >= start_idx, "role": "assistant", "kind": "tool_call", "text": m.get("content") or "", "thought": m.get("reasoning_content") or "", "images": [], "calls": calls, "results": []})
        else:
            out.append({"idx": idx, "in_context": idx >= start_idx, "role": role, "kind": "text", "text": m.get("content") or "", "thought": m.get("reasoning_content") or "", "images": imgs, "calls": [], "results": []})
    return out


def rerolls_view() -> list:
    out = []
    for i, r in enumerate(STATE["rerolls"]):
        rating = r.get("rating") or ""
        comment = r.get("comment") or ""
        out.append({
            "idx": i,
            "text": _format_reroll_reply_text(r),
            "raw_content": r.get("content") or "",
            "thought": r.get("reasoning_content") or "",
            "has_tool_calls": bool(r.get("tool_calls")),
            "rating": rating,
            "comment": comment,
            "enabled": bool(rating.strip() or comment.strip()),
        })
    return out


def context_stats(start_idx: int, outbound: list) -> dict:
    overhead = jdump({"system": SETTINGS["system_prompt"], "tools": openai_tools()})
    reroll_extra = len(build_reroll_feedback_text())
    sent_raw = len(overhead) + _estimate_msgs_chars(outbound) + reroll_extra
    full_raw = len(overhead) + _estimate_msgs_chars(strip_thoughts_for_send(STATE["history"])) + reroll_extra
    return {
        "context_start_idx": start_idx,
        "total_messages": len(STATE["history"]),
        "sent_messages": len(outbound),
        "chars": sent_raw,
        "approx_tokens": max(1, sent_raw // 4),
        "total_approx_tokens": max(1, full_raw // 4),
    }


def current_jinja_info() -> dict:
    try:
        src, label, resolved = resolve_jinja_source()
        return {"source": label, "resolved_path": resolved, "chars": len(src), "error": ""}
    except Exception as e:
        return {"source": "none", "resolved_path": "", "chars": 0, "error": str(e)}


def state_snapshot() -> dict:
    safe_cfg = dict(SETTINGS)
    safe_cfg["api_key"] = ""
    start_idx, outbound = compute_context_window(STATE["history"])
    key_bytes, key_resolved = resolve_key_bytes(SETTINGS.get("key_path", ""))
    return {
        "settings": safe_cfg,
        "has_key": bool(STATE["runtime_api_key"].strip()),
        "jinja_info": current_jinja_info(),
        "receiver_key_found": key_bytes is not None,
        "receiver_key_resolved": key_resolved,
        "available_models": STATE["available_models"],
        "history": history_view(start_idx),
        "pending": STATE["pending_calls"] or [],
        "rerolls": rerolls_view(),
        "current_feedback": dict(STATE["current_feedback"]),
        "reroll_feedback_preview": build_reroll_feedback_text(),
        "requests_used": STATE["requests_used"],
        "last_usage": STATE["last_usage"],
        "all_tools": [{"name": t["name"], "access": t["access"], "description": t["description"]} for t in ALL_TOOLS],
        "active_tools": [{"name": t["name"], "access": t["access"], "description": t["description"]} for t in get_active_tools()],
        "context_stats": context_stats(start_idx, outbound),
        "jobs": jobs_summary(),
    }


def _merge_assistant_turn(full_text: str, full_thought: str, tool_calls_list: list, continuing_assistant: bool, direct_thought_concat: bool = False):
    if continuing_assistant and STATE["history"] and STATE["history"][-1].get("role") == "assistant":
        target = STATE["history"][-1]
        target["content"] = (target.get("content") or "") + full_text
        if full_thought:
            prev_t = target.get("reasoning_content") or ""
            target["reasoning_content"] = (prev_t + full_thought) if direct_thought_concat else ((prev_t + "\n" + full_thought).strip() if prev_t else full_thought)
        if tool_calls_list:
            target["tool_calls"] = tool_calls_list
        return target
    msg = {"role": "assistant", "content": full_text}
    if full_thought:
        msg["reasoning_content"] = full_thought
    if tool_calls_list:
        msg["tool_calls"] = tool_calls_list
    if full_text or full_thought or tool_calls_list:
        STATE["history"].append(msg)
    return msg


def _build_completion_stop_list(extra_payload: dict, cfg: dict) -> list:
    stops, seen = [], set()
    def _add(s):
        if s and s not in seen:
            seen.add(s)
            stops.append(s)
    for s in (extra_payload.get("stop") or []):
        if isinstance(s, str):
            _add(s)
    for s in (cfg.get("stop_strings") or []):
        _add(s)
    if not extra_payload.get("ignore_eos"):
        _add(cfg.get("eos_token") or "")
    return stops


def stream_llama(emit, job: dict, continuing_assistant: bool = False):
    with LOCK:
        api_mode = (SETTINGS.get("api_mode") or "completion").lower()
        server_url = normalize_server_url(SETTINGS.get("server_url"))
        api_key = STATE["runtime_api_key"].strip()
        model = (SETTINGS.get("model") or "").strip()
        watchdog_to = _to_timeout(SETTINGS.get("connect_watchdog_sec", 12), None)
        if api_mode == "completion":
            outbound = compute_completion_messages(STATE["history"])
        else:
            _, outbound = compute_context_window(STATE["history"])
        messages = ([{"role": "system", "content": SETTINGS["system_prompt"]}] if SETTINGS["system_prompt"].strip() else []) + outbound
        messages = inject_reroll_feedback(messages)
        extra = parse_json_obj(SETTINGS.get("extra_options_json", "{}"), "Options (JSON)")
        tools_list = openai_tools()
        has_images = any(bool(m.get("images")) for m in messages)

    if api_mode == "completion":
        media_marker = fetch_server_media_marker(server_url, model, api_key) if has_images else "<__media__>"
        with LOCK:
            last_raw = STATE["history"][-1] if (continuing_assistant and STATE["history"]) else None
            rendered_prompt, initial_in_thought, tpl_label, derived_spec, multimodal_data = render_prompt_for_completion(
                messages, tools_list, continuing_assistant=continuing_assistant, last_assistant_raw=last_raw, cfg=SETTINGS, media_marker=media_marker,
            )
            payload = {k: v for k, v in extra.items() if k not in ("prompt", "stream", "messages", "tools")}
            if "max_tokens" in payload and "n_predict" not in payload:
                payload["n_predict"] = payload.pop("max_tokens")
            if multimodal_data:
                payload["prompt"] = {
                    "prompt_string": rendered_prompt,
                    "multimodal_data": multimodal_data,
                }
            else:
                payload["prompt"] = rendered_prompt
            payload["stream"] = True
            payload.setdefault("cache_prompt", True)
            stops = _build_completion_stop_list(payload, SETTINGS)
            if stops:
                payload["stop"] = stops
            if model and "model" not in payload:
                payload["model"] = model
            endpoint_path = "/completion"
            img_note = f", {len(multimodal_data)} img(s)" if multimodal_data else ""
            stage_desc = f"3/4 Sending completion prompt ({len(rendered_prompt)} chars{img_note}, {tpl_label}) to {server_url}..."
    else:
        with LOCK:
            derived_spec = None
            initial_in_thought = False
            formatted_msgs = _format_messages_for_openai(messages)
            payload = {k: v for k, v in extra.items() if k not in ("messages", "tools", "stream")}
            payload["messages"] = formatted_msgs
            if tools_list:
                payload["tools"] = tools_list
            payload["stream"] = True
            payload.setdefault("stream_options", {"include_usage": True})
            if model and "model" not in payload:
                payload["model"] = model
            effort = (SETTINGS.get("reasoning_effort") or "default").lower()
            if effort != "default" and "reasoning_effort" not in payload:
                payload["reasoning_effort"] = effort
            endpoint_path = "/v1/chat/completions"
            stage_desc = f"3/4 Sending prompt ({len(formatted_msgs)} msgs) to {server_url}..."

    body_bytes = jdump(payload).encode("utf-8")
    headers = {"Content-Type": "application/json; charset=utf-8", **({"Authorization": f"Bearer {api_key}"} if api_key else {})}
    q, text_chunks, thought_chunks, tc_acc, usage, finish_reason = job["queue"], [], [], {}, [None], [""]
    comp_parser = CompletionStreamParser(initial_in_thought=initial_in_thought, think_open=derived_spec["think_open"], think_close=derived_spec["think_close"]) if api_mode == "completion" else None

    def _save_partial():
        with LOCK:
            if not job.get("discard"):
                if comp_parser is not None:
                    for kind, seg in comp_parser.flush():
                        (thought_chunks if kind == "thought" else text_chunks).append(seg)
                partial, partial_thought = "".join(text_chunks), "".join(thought_chunks)
                if partial or partial_thought:
                    _merge_assistant_turn(partial, partial_thought, [], continuing_assistant, direct_thought_concat=(api_mode == "completion"))
            STATE["pending_calls"] = None
            persist_session()
            return state_snapshot()

    def _worker():
        conn = None
        try:
            conn, base_path = make_conn(server_url, job=job)
            job["conn"] = conn
            conn.connect()
            if job["stop"].is_set():
                return
            job["stage"] = stage_desc
            conn.request("POST", f"{base_path}{endpoint_path}", body=body_bytes, headers=headers)
            job["stage"] = f"4/4 Waiting for llama-server ({model or 'loaded model'})..."
            resp = conn.getresponse()
            if resp.status >= 400:
                raise RuntimeError(f"llama-server HTTP {resp.status}: {resp.read().decode('utf-8', errors='replace')}")
            if job["stop"].is_set():
                return
            job["connected"] = True
            job["last_io_at"] = time.monotonic()
            job["stage"] = "HTTP 200 — waiting for prompt eval / first token..."

            while not job["stop"].is_set():
                raw = resp.readline()
                if not raw:
                    break
                job["bytes"] += len(raw)
                job["last_io_at"] = time.monotonic()
                line = raw.decode("utf-8", errors="replace").strip()
                if not line.startswith("data:"):
                    continue
                body = line[5:].strip()
                if not body or body == "[DONE]":
                    continue
                job["chunks"] += 1
                chunk = json.loads(body)
                if "error" in chunk:
                    err = chunk["error"]
                    raise RuntimeError(f"llama-server error: {err.get('message') if isinstance(err, dict) else err}")

                if api_mode == "completion":
                    c_txt = chunk.get("content") or ""
                    if c_txt:
                        for kind, seg in comp_parser.feed(c_txt):
                            if kind == "thought":
                                job["stage"] = "Streaming reasoning..."
                                thought_chunks.append(seg)
                                q.put({"type": "thought_delta", "delta": seg})
                            else:
                                job["stage"] = "Streaming answer..."
                                text_chunks.append(seg)
                                q.put({"type": "text_delta", "delta": seg})
                    if chunk.get("stop"):
                        finish_reason[0] = "length" if (chunk.get("stop_type") or "") == "limit" else "stop"
                        timings = chunk.get("timings") or {}
                        tok_in = chunk.get("tokens_evaluated") if chunk.get("tokens_evaluated") is not None else timings.get("prompt_n", 0)
                        tok_out = chunk.get("tokens_predicted") if chunk.get("tokens_predicted") is not None else timings.get("predicted_n", 0)
                        if tok_in or tok_out:
                            usage[0] = {"prompt_tokens": tok_in or 0, "completion_tokens": tok_out or 0, "completion_tokens_details": {"reasoning_tokens": 0}}
                else:
                    if chunk.get("usage"):
                        usage[0] = chunk["usage"]
                    for ch in (chunk.get("choices") or []):
                        if ch.get("finish_reason"):
                            finish_reason[0] = ch["finish_reason"]
                        delta = ch.get("delta") or {}
                        r_txt = delta.get("reasoning_content") or delta.get("reasoning") or ""
                        if r_txt:
                            job["stage"] = "Streaming reasoning..."
                            thought_chunks.append(r_txt)
                            q.put({"type": "thought_delta", "delta": r_txt})
                        c_txt = delta.get("content") or ""
                        if c_txt:
                            job["stage"] = "Streaming answer..."
                            text_chunks.append(c_txt)
                            q.put({"type": "text_delta", "delta": c_txt})
                        for pos_i, tc in enumerate(delta.get("tool_calls") or []):
                            entry = tc_acc.setdefault(tc.get("index", pos_i), {"id": "", "name": "", "args": ""})
                            if tc.get("id"):
                                entry["id"] = tc["id"]
                            fn = tc.get("function") or {}
                            if fn.get("name"):
                                entry["name"] += fn["name"]
                                job["stage"] = f"Tool call: {entry['name']}"
                                q.put({"type": "status", "text": job["stage"]})
                            if fn.get("arguments"):
                                entry["args"] += fn["arguments"]

            if api_mode == "completion" and not job["stop"].is_set():
                for kind, seg in comp_parser.flush():
                    (thought_chunks if kind == "thought" else text_chunks).append(seg)
                    q.put({"type": "thought_delta" if kind == "thought" else "text_delta", "delta": seg})
            q.put({"type": "_eof"})
        except Exception as e:
            if not job["stop"].is_set():
                q.put({"type": "_error", "error": f"{type(e).__name__}: {e}"})
        finally:
            close_conn(conn)
            job["conn"] = None

    threading.Thread(target=_worker, daemon=True).start()

    while True:
        try:
            ev = q.get(timeout=0.5)
        except queue.Empty:
            now = time.monotonic()
            elapsed = round(now - job["started_at"], 1)
            if watchdog_to is not None and not job["connected"] and (job["stage"].startswith("1/4") or job["stage"].startswith("2/4")) and elapsed > watchdog_to:
                stage_stuck = job["stage"]
                job["killed"] = True
                job["discard"] = True
                job["stop"].set()
                close_conn(job["conn"])
                raise RuntimeError(f"Could not connect to {server_url} after {elapsed}s ({stage_stuck}). Is llama-server running?")
            try:
                emit({"type": "ping", "job_id": job["id"], "stage": job["stage"], "elapsed_s": elapsed, "idle_s": round(now - job["last_io_at"], 1), "bytes": job["bytes"], "chunks": job["chunks"], "jobs": jobs_summary()})
            except Exception:
                job["stop"].set()
                close_conn(job["conn"])
                _save_partial()
                return
            continue

        et = ev.get("type")
        if et == "_aborted" or job["stop"].is_set():
            snap = _save_partial()
            try:
                emit({"type": "stopped", "state": snap})
            except Exception:
                pass
            return
        if et == "_error":
            if text_chunks or thought_chunks:
                _save_partial()
            raise RuntimeError(ev["error"])
        if et == "_eof":
            break
        try:
            emit(ev)
        except Exception:
            job["stop"].set()
            close_conn(job["conn"])
            _save_partial()
            return

    full_text, full_thought, tool_calls_list = "".join(text_chunks), "".join(thought_chunks), []
    if api_mode == "completion":
        full_text, tool_calls_list = extract_tool_calls_with_spec(full_text, derived_spec)
    else:
        for idx in sorted(tc_acc.keys()):
            item = tc_acc[idx]
            tool_calls_list.append({"id": item["id"] or f"call_{idx}", "type": "function", "function": {"name": item["name"], "arguments": item["args"] or "{}"}})

    with LOCK:
        STATE["requests_used"] += 1
        if usage[0]:
            cdet = usage[0].get("completion_tokens_details") or {}
            STATE["last_usage"] = {"in": usage[0].get("prompt_tokens", 0), "think": cdet.get("reasoning_tokens", 0), "out": usage[0].get("completion_tokens", 0)}
        msg = _merge_assistant_turn(full_text, full_thought, tool_calls_list, continuing_assistant, direct_thought_concat=(api_mode == "completion"))

    pending = parse_tool_calls_from_msg(msg) if tool_calls_list else None
    with LOCK:
        STATE["pending_calls"] = pending
        persist_session()
        emit({"type": "done", "finish_reason": finish_reason[0], "had_output": bool(full_text or full_thought or tool_calls_list), "state": state_snapshot()})


def _normalize_edited_tool_calls(raw_calls) -> list:
    if raw_calls is None:
        return []
    if not isinstance(raw_calls, list):
        raise ValueError("tool_calls must be a list.")
    out = []
    for i, tc in enumerate(raw_calls):
        if not isinstance(tc, dict):
            raise ValueError(f"Tool call #{i + 1} must be an object.")
        if isinstance(tc.get("function"), dict):
            fn = tc["function"]
            name = str(fn.get("name") or "").strip()
            raw_args = fn.get("arguments")
        else:
            name = str(tc.get("name") or "").strip()
            raw_args = tc.get("arguments")
        if not name:
            raise ValueError(f"Tool call #{i + 1} must have a tool name.")
        tc_id = str(tc.get("id") or f"call_{i}").strip() or f"call_{i}"
        if isinstance(raw_args, dict):
            args_str = jdump(raw_args)
        else:
            s = ("" if raw_args is None else str(raw_args)).strip() or "{}"
            try:
                parsed = json.loads(s, strict=False)
            except Exception as e:
                raise ValueError(f"Tool call #{i + 1} ({name}) arguments must be valid JSON: {e}")
            args_str = jdump(parsed)
        out.append({"id": tc_id, "type": "function", "function": {"name": name, "arguments": args_str}})
    return out


def _apply_message_edit(msg: dict, body: dict) -> None:
    role = msg.get("role")
    if role == "tool":
        msg["content"] = body.get("text", "")
        if "name" in body:
            msg["name"] = str(body.get("name") or "").strip()
        if "tool_call_id" in body:
            msg["tool_call_id"] = str(body.get("tool_call_id") or "").strip() or "call_0"
        return
    msg["content"] = body.get("text", "")
    if "images" in body:
        clean_images = normalize_images_list(body.get("images"))
        if clean_images:
            msg["images"] = clean_images
        else:
            msg.pop("images", None)
    if "thought" in body:
        thought_val = body.get("thought") or ""
        if thought_val:
            msg["reasoning_content"] = thought_val
        else:
            msg.pop("reasoning_content", None)
    if role == "assistant" and "tool_calls" in body:
        norm_tcs = _normalize_edited_tool_calls(body.get("tool_calls"))
        if norm_tcs:
            msg["tool_calls"] = norm_tcs
        else:
            msg.pop("tool_calls", None)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _send(self, code: int, body, ctype="application/json"):
        raw = body.encode("utf-8") if isinstance(body, str) else jdump(body).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", f"{ctype}; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)
        self.wfile.flush()

    def _begin_sse(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "close")
        self.end_headers()

    def _emit_sse(self, obj: dict):
        self.wfile.write(f"data: {jdump(obj)}\n\n".encode("utf-8"))
        self.wfile.flush()

    def _ok(self) -> bool:
        return self.headers.get("X-Session-Token") == SESSION_TOKEN

    def do_GET(self):
        if self.path == "/":
            try:
                html = HTML_PATH.read_text(encoding="utf-8")
            except OSError as e:
                return self._send(500, f"Failed to load {HTML_PATH.name}: {e}", "text/plain")
            return self._send(200, html.replace("__SESSION_TOKEN__", SESSION_TOKEN), "text/html")
        if self.path == "/api/state" and self._ok():
            with LOCK:
                return self._send(200, state_snapshot())
        if self.path == "/api/models" and self._ok():
            try:
                with LOCK:
                    srv, key = SETTINGS["server_url"], STATE["runtime_api_key"]
                models = fetch_llama_models(srv, key)
                with LOCK:
                    STATE["available_models"] = models
                    return self._send(200, {"count": len(models), "state": state_snapshot()})
            except Exception as e:
                return self._send(500, {"error": str(e)})
        if self.path == "/api/props_template" and self._ok():
            try:
                with LOCK:
                    srv, mdl, key = SETTINGS["server_url"], SETTINGS.get("model", ""), STATE["runtime_api_key"]
                props = fetch_server_props_template(srv, mdl, key)
                with LOCK:
                    SETTINGS["jinja_inline"] = props["chat_template"]
                    SETTINGS["jinja_name"] = f"/props ({mdl or 'server'})"
                    SETTINGS["jinja_path"] = ""
                    SETTINGS["bos_token"] = props["bos_token"]
                    SETTINGS["eos_token"] = props["eos_token"]
                    persist_settings(SETTINGS)
                    return self._send(200, {"ok": True, "state": state_snapshot()})
            except Exception as e:
                return self._send(500, {"error": str(e)})
        if self.path == "/api/jobs" and self._ok():
            return self._send(200, {"jobs": jobs_summary()})
        if self.path == "/api/receiver_diag" and self._ok():
            try:
                if not is_remote_mode():
                    return self._send(200, {"mode": "local", "message": "Execution mode is Local (Host)."})
                health = server_get_json(remote_base_url(), "/health")
                ping = remote_rpc("ping", read_timeout=6.0)
                _, key_used = resolve_key_bytes(SETTINGS.get("key_path", ""))
                return self._send(200, {"mode": "remote", "health": health, "ping": ping, "key_used": key_used})
            except Exception as e:
                return self._send(500, {"error": str(e)})
        if self.path == "/api/diag" and self._ok():
            t0 = time.monotonic()
            try:
                with LOCK:
                    srv, key = SETTINGS["server_url"], STATE["runtime_api_key"]
                try:
                    health = server_get_json(srv, "/health", key).get("status", "ok")
                except Exception:
                    health = "no /health"
                models = fetch_llama_models(srv, key)
                with LOCK:
                    STATE["available_models"] = models
                    return self._send(200, {"ms": round((time.monotonic() - t0) * 1000, 1), "health": health, "models_count": len(models), "state": state_snapshot()})
            except Exception as e:
                return self._send(500, {"error": str(e)})
        self._send(404, {"error": "Not found"})

    def do_POST(self):
        if not self._ok():
            return self._send(403, {"error": "Invalid session token"})
        length = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(length).decode("utf-8") or "{}")

        if self.path == "/api/kill_cmd":
            return self._send(200, {"ok": True, "killed": kill_running_commands(), "jobs": jobs_summary()})

        if self.path == "/api/stop":
            killed_n = kill_all_jobs(discard=False, wait_timeout=2.0)
            with LOCK:
                return self._send(200, {"ok": True, "killed": killed_n, "jobs": jobs_summary(), "state": state_snapshot()})

        if self.path == "/api/panic":
            kill_all_jobs(discard=True)
            vm_panicked, vm_panic_err = False, ""
            if is_remote_mode():
                try:
                    remote_rpc("panic", connect_timeout=1.5, read_timeout=2.0)
                    vm_panicked = True
                except Exception as e:
                    vm_panic_err = str(e)
            self._send(200, {"panicked": True, "vm_panicked": vm_panicked, "vm_panic_err": vm_panic_err})
            threading.Timer(0.05, lambda: os._exit(1)).start()
            return

        if self.path == "/api/jinja/upload":
            with LOCK:
                SETTINGS["jinja_inline"] = str(body.get("content") or "")
                SETTINGS["jinja_name"] = str(body.get("name") or "uploaded.jinja").strip()
                SETTINGS["jinja_path"] = ""
                persist_settings(SETTINGS)
                return self._send(200, state_snapshot())

        if self.path == "/api/jinja/save":
            with LOCK:
                try:
                    kw_parsed = parse_json_obj(body.get("template_kwargs_json", "{}"), "Template kwargs (JSON)")
                    SETTINGS["template_kwargs_json"] = jdump(kw_parsed, indent=2) if kw_parsed else "{}"
                    SETTINGS["stop_strings"] = normalize_stop_strings(body.get("stop_strings", []))
                    SETTINGS["jinja_path"] = (body.get("jinja_path") or "").strip()
                    if "jinja_inline" in body:
                        SETTINGS["jinja_inline"] = body["jinja_inline"] or ""
                        if SETTINGS["jinja_inline"].strip() and not SETTINGS.get("jinja_name"):
                            SETTINGS["jinja_name"] = "inline template"
                    SETTINGS["bos_token"] = body.get("bos_token") or ""
                    SETTINGS["eos_token"] = body.get("eos_token") or ""
                    persist_settings(SETTINGS)
                    return self._send(200, state_snapshot())
                except Exception as e:
                    return self._send(400, {"error": str(e)})

        if self.path == "/api/jinja/preview":
            with LOCK:
                try:
                    draft_cfg = dict(SETTINGS)
                    if "jinja_path" in body:
                        draft_cfg["jinja_path"] = (body.get("jinja_path") or "").strip()
                    if "jinja_inline" in body:
                        draft_cfg["jinja_inline"] = body.get("jinja_inline") or ""
                        if draft_cfg["jinja_inline"].strip() and not draft_cfg.get("jinja_name"):
                            draft_cfg["jinja_name"] = "inline draft"
                    if "bos_token" in body:
                        draft_cfg["bos_token"] = body.get("bos_token") or ""
                    if "eos_token" in body:
                        draft_cfg["eos_token"] = body.get("eos_token") or ""
                    if "template_kwargs_json" in body:
                        kw_parsed = parse_json_obj(body.get("template_kwargs_json", "{}"), "Template kwargs (JSON)")
                        draft_cfg["template_kwargs_json"] = jdump(kw_parsed) if kw_parsed else "{}"
                    if "stop_strings" in body:
                        draft_cfg["stop_strings"] = normalize_stop_strings(body.get("stop_strings", []))

                    outbound = compute_completion_messages(STATE["history"])
                    messages = ([{"role": "system", "content": SETTINGS["system_prompt"]}] if SETTINGS["system_prompt"].strip() else [])
                    messages.extend(outbound if outbound else [{"role": "user", "content": "(sample user message)"}])
                    messages = inject_reroll_feedback(messages)

                    cont_asst = bool(STATE["history"] and STATE["history"][-1].get("role") == "assistant" and not STATE["history"][-1].get("tool_calls"))
                    last_raw = STATE["history"][-1] if cont_asst else None
                    prompt, init_think, src_label, derived_spec, multimodal_data = render_prompt_for_completion(
                        messages, openai_tools(), continuing_assistant=cont_asst, last_assistant_raw=last_raw, cfg=draft_cfg,
                    )
                    stops = _build_completion_stop_list(parse_json_obj(SETTINGS.get("extra_options_json", "{}"), "Options (JSON)"), draft_cfg)
                    return self._send(200, {"prompt": prompt, "chars": len(prompt), "approx_tokens": max(1, len(prompt) // 4), "initial_in_thought": init_think, "stop": stops, "source": src_label, "derived_spec": derived_spec, "images_count": len(multimodal_data)})
                except Exception as e:
                    return self._send(400, {"error": f"{type(e).__name__}: {e}"})

        if self.path == "/api/test_protected":
            try:
                pats = normalize_patterns(body.get("patterns", []))
                if is_remote_mode():
                    ws_arg = body.get("workspace") if "workspace" in body else SETTINGS["workspace"]
                    return self._send(200, remote_rpc("test_protected", {"workspace": ws_arg, "cfg": {"protected_patterns": pats}})["result"])
                with LOCK:
                    ws = Path(body.get("workspace") or SETTINGS["workspace"]).expanduser().resolve()
                    if not ws.is_dir():
                        return self._send(400, {"error": f"Workspace does not exist: {ws}"})
                    blocked = []
                    for cur, dirs, files in os.walk(ws):
                        dirs[:] = [d for d in dirs if d not in {"node_modules", "__pycache__", ".venv", "venv"}]
                        for f in sorted(files):
                            rel = (Path(cur) / f).relative_to(ws).as_posix()
                            if is_protected(rel, f, pats):
                                blocked.append(rel)
                                if len(blocked) >= 100:
                                    break
                        if len(blocked) >= 100:
                            break
                    return self._send(200, {"patterns": pats, "blocked": blocked})
            except Exception as e:
                return self._send(500, {"error": str(e)})

        if self.path == "/api/restore":
            try:
                if is_remote_mode():
                    return self._send(200, remote_rpc("restore", {"backup_file": body["backup_file"], "target_path": body["target_path"]})["result"])
                with LOCK:
                    _, bpath, _ = safe_path(body["backup_file"])
                    _, tpath, trel = safe_path(body["target_path"])
                    if ".hydrogen_backups" not in bpath.parts or not bpath.is_file():
                        return self._send(400, {"error": "Invalid backup file"})
                    shutil.copy2(bpath, tpath)
                    return self._send(200, {"restored": trel})
            except Exception as e:
                return self._send(500, {"error": str(e)})

        if self.path == "/api/tools_run":
            kill_all_jobs(discard=True, wait_timeout=2.0)
            job = create_job("Running approved tool(s)...")
            try:
                with LOCK:
                    pending = list(STATE["pending_calls"] or [])
                if not pending:
                    return self._send(400, {"error": "No pending tool calls on server."})
                decisions = {d["id"]: d for d in body.get("decisions", [])}
                tool_msgs = []
                for c in pending:
                    if job["stop"].is_set():
                        return self._send(499, {"error": "Stopped by user"})
                    dec = decisions.get(c["id"], {})
                    if c["name"] == "ask_user":
                        if not is_tool_enabled("ask_user"):
                            res = {"error": "ask_user is disabled in Settings."}
                        else:
                            reply = (dec.get("reply") or dec.get("reason") or "").strip()
                            res = {"user_reply": reply or "(User sent an empty reply)"} if dec.get("approved", False) else {"error": f"User declined to answer. Note: {reply}" if reply else "User declined to answer."}
                    elif dec.get("approved", False):
                        job["stage"] = f"Running tool ({'remote' if is_remote_mode() else 'local'}): {c['name']}"
                        res = exec_tool(c["name"], c["args"], job)
                    else:
                        reason = (dec.get("reason") or "").strip()
                        res = {"error": f"User denied action. Reason: {reason}" if reason else "User denied action."}
                    tool_msgs.append({"role": "tool", "tool_call_id": c.get("call_id") or f"call_{c['id']}", "name": c["name"], "content": jdump(res)})
                with LOCK:
                    if job["stop"].is_set():
                        return self._send(499, {"error": "Stopped by user"})
                    STATE["pending_calls"] = None
                    STATE["history"].extend(tool_msgs)
                    _clear_rerolls()
                    persist_session()
                    return self._send(200, state_snapshot())
            except Exception as e:
                return self._send(500, {"error": str(e)})
            finally:
                remove_job(job["id"])
                job["finished"].set()

        if self.path in ("/api/chat_stream", "/api/continue_stream", "/api/history/edit_stream"):
            self._begin_sse()
            kill_all_jobs(discard=True, wait_timeout=2.0)
            job = create_job("Preparing request...")
            continuing_assistant = False
            try:
                with LOCK:
                    if self.path == "/api/chat_stream":
                        if STATE["history"] and STATE["history"][-1].get("role") == "assistant" and STATE["history"][-1].get("tool_calls"):
                            STATE["history"].pop()
                        prompt_text = body.get("prompt") or ""
                        clean_images = normalize_images_list(body.get("images"))
                        if not prompt_text and not clean_images:
                            raise RuntimeError("Empty prompt and no images provided.")
                        user_msg = {"role": "user", "content": prompt_text}
                        if clean_images:
                            user_msg["images"] = clean_images
                        STATE["history"].append(user_msg)
                        STATE["pending_calls"] = None
                        _clear_rerolls()
                    elif self.path == "/api/continue_stream":
                        if not STATE["history"]:
                            raise RuntimeError("Nothing to generate: chat history is empty.")
                        last_msg = STATE["history"][-1]
                        if last_msg.get("role") == "assistant":
                            if last_msg.get("tool_calls"):
                                raise RuntimeError("Pending tool calls exist—approve or deny them first.")
                            continuing_assistant = True
                        elif last_msg.get("role") not in ("user", "tool"):
                            raise RuntimeError("Nothing to generate from last turn.")
                        STATE["pending_calls"] = None
                    elif self.path == "/api/history/edit_stream":
                        idx = int(body["idx"])
                        h = STATE["history"]
                        if not (0 <= idx < len(h)):
                            raise RuntimeError("Invalid message index")
                        _apply_message_edit(h[idx], body)
                        STATE["history"] = h[:idx + 1]
                        STATE["pending_calls"] = None
                        _clear_rerolls()
                    persist_session()
                stream_llama(self._emit_sse, job, continuing_assistant=continuing_assistant)
            except Exception as e:
                try:
                    self._emit_sse({"type": "error", "error": str(e)})
                except Exception:
                    pass
            finally:
                remove_job(job["id"])
                job["finished"].set()
            return

        with LOCK:
            try:
                if self.path == "/api/settings":
                    target_mode = "remote" if str(body.get("exec_mode", SETTINGS.get("exec_mode", "local"))).lower() == "remote" else "local"
                    if "workspace" in body:
                        if target_mode == "remote":
                            SETTINGS["workspace"] = (body["workspace"] or "").strip()
                        else:
                            ws = Path(body["workspace"] or ".").expanduser().resolve()
                            if not ws.is_dir():
                                return self._send(400, {"error": f"Workspace does not exist: {ws}"})
                            SETTINGS["workspace"] = str(ws)
                    SETTINGS["exec_mode"] = target_mode
                    if "api_mode" in body:
                        SETTINGS["api_mode"] = "chat" if str(body["api_mode"]).lower() == "chat" else "completion"
                    if "extra_options_json" in body:
                        try:
                            parsed = parse_json_obj(body["extra_options_json"], "Options (JSON)")
                            SETTINGS["extra_options_json"] = jdump(parsed, indent=2) if parsed else "{}"
                        except Exception as je:
                            return self._send(400, {"error": f"Invalid Options JSON: {je}"})
                    if "template_kwargs_json" in body:
                        try:
                            parsed_kw = parse_json_obj(body["template_kwargs_json"], "Template kwargs (JSON)")
                            SETTINGS["template_kwargs_json"] = jdump(parsed_kw, indent=2) if parsed_kw else "{}"
                        except Exception as je:
                            return self._send(400, {"error": f"Invalid Template kwargs JSON: {je}"})
                    if "stop_strings" in body:
                        SETTINGS["stop_strings"] = normalize_stop_strings(body["stop_strings"])
                    if "server_url" in body:
                        SETTINGS["server_url"] = normalize_server_url(body["server_url"])
                    if "receiver_url" in body:
                        SETTINGS["receiver_url"] = normalize_receiver_url(body["receiver_url"])
                    for k in (
                        "key_path", "allow_plain_fallback", "jinja_path", "jinja_inline", "jinja_name",
                        "bos_token", "eos_token", "model", "reasoning_effort", "auto_continue", "system_prompt",
                        "max_read_chars", "max_cmd_chars", "cmd_timeout_sec", "connect_timeout_sec",
                        "tls_timeout_sec", "connect_watchdog_sec", "stream_read_timeout_sec", "auto_read",
                        "yolo_mode", "yolo_max_steps", "backup_on_write", "save_api_key",
                        "context_mode", "context_max_msgs", "context_max_tokens",
                    ):
                        if k in body:
                            SETTINGS[k] = body[k]
                    if "enabled_tools" in body:
                        SETTINGS["enabled_tools"] = normalize_enabled_tools(body["enabled_tools"])
                        SETTINGS["allow_run_command"] = bool(SETTINGS["enabled_tools"].get("run_command", False))
                    elif "allow_run_command" in body:
                        SETTINGS["allow_run_command"] = bool(body["allow_run_command"])
                        SETTINGS["enabled_tools"] = normalize_enabled_tools(SETTINGS.get("enabled_tools"))
                        SETTINGS["enabled_tools"]["run_command"] = SETTINGS["allow_run_command"]
                    if "protected_patterns" in body:
                        SETTINGS["protected_patterns"] = normalize_patterns(body["protected_patterns"])
                    if body.get("api_key"):
                        STATE["runtime_api_key"] = body["api_key"].strip()
                    if SETTINGS.get("save_api_key"):
                        SETTINGS["api_key"] = STATE["runtime_api_key"]
                    persist_settings(SETTINGS)
                    return self._send(200, state_snapshot())

                if self.path == "/api/reset":
                    kill_all_jobs(discard=True, wait_timeout=2.0)
                    STATE["history"] = []
                    STATE["pending_calls"] = None
                    _clear_rerolls()
                    persist_session()
                    return self._send(200, state_snapshot())

                if self.path == "/api/history/reroll":
                    h = STATE["history"]
                    if not h or h[-1].get("role") != "assistant":
                        return self._send(400, {"error": "Last message is not an assistant reply."})
                    if "idx" in body and int(body["idx"]) != len(h) - 1:
                        return self._send(400, {"error": "Can only reroll the last assistant reply."})
                    msg = h.pop()
                    rating = str(body["rating"] if "rating" in body else STATE["current_feedback"].get("rating", ""))
                    comment = str(body["comment"] if "comment" in body else STATE["current_feedback"].get("comment", ""))
                    STATE["rerolls"].append({
                        "content": msg.get("content") or "",
                        "reasoning_content": msg.get("reasoning_content") or "",
                        "tool_calls": msg.get("tool_calls") or [],
                        "rating": rating,
                        "comment": comment,
                    })
                    STATE["current_feedback"] = {"rating": "", "comment": ""}
                    STATE["pending_calls"] = None
                    persist_session()
                    return self._send(200, state_snapshot())

                if self.path == "/api/rerolls/update":
                    idx = body.get("idx")
                    rating = str(body.get("rating") or "")
                    comment = str(body.get("comment") or "")
                    if idx is None or idx == "current":
                        STATE["current_feedback"] = {"rating": rating, "comment": comment}
                    else:
                        ri = int(idx)
                        if not (0 <= ri < len(STATE["rerolls"])):
                            return self._send(400, {"error": "Invalid reroll index"})
                        STATE["rerolls"][ri]["rating"] = rating
                        STATE["rerolls"][ri]["comment"] = comment
                    persist_session()
                    return self._send(200, state_snapshot())

                if self.path == "/api/rerolls/select":
                    ri = int(body["idx"])
                    if not (0 <= ri < len(STATE["rerolls"])):
                        return self._send(400, {"error": "Invalid reroll index"})
                    chosen = STATE["rerolls"][ri]
                    new_msg = {"role": "assistant", "content": chosen.get("content") or ""}
                    if chosen.get("reasoning_content"):
                        new_msg["reasoning_content"] = chosen["reasoning_content"]
                    if chosen.get("tool_calls"):
                        new_msg["tool_calls"] = chosen["tool_calls"]
                    h = STATE["history"]
                    if h and h[-1].get("role") == "assistant":
                        cur = h.pop()
                        STATE["rerolls"][ri] = {
                            "content": cur.get("content") or "",
                            "reasoning_content": cur.get("reasoning_content") or "",
                            "tool_calls": cur.get("tool_calls") or [],
                            "rating": STATE["current_feedback"].get("rating", ""),
                            "comment": STATE["current_feedback"].get("comment", ""),
                        }
                    else:
                        STATE["rerolls"].pop(ri)
                    h.append(new_msg)
                    STATE["current_feedback"] = {
                        "rating": chosen.get("rating") or "",
                        "comment": chosen.get("comment") or "",
                    }
                    STATE["pending_calls"] = parse_tool_calls_from_msg(new_msg) if new_msg.get("tool_calls") else None
                    persist_session()
                    return self._send(200, state_snapshot())

                if self.path == "/api/rerolls/delete":
                    if body.get("all"):
                        STATE["rerolls"] = []
                    else:
                        ri = int(body["idx"])
                        if not (0 <= ri < len(STATE["rerolls"])):
                            return self._send(400, {"error": "Invalid reroll index"})
                        STATE["rerolls"].pop(ri)
                    persist_session()
                    return self._send(200, state_snapshot())

                if self.path == "/api/history/delete":
                    idx = int(body["idx"])
                    h = STATE["history"]
                    if 0 <= idx < len(h):
                        role = h[idx].get("role")
                        if role == "assistant" and h[idx].get("tool_calls"):
                            end = idx + 1
                            while end < len(h) and h[end].get("role") == "tool":
                                end += 1
                            del h[idx:end]
                        elif role == "tool":
                            start = idx
                            while start > 0 and h[start - 1].get("role") == "tool":
                                start -= 1
                            if start > 0 and h[start - 1].get("role") == "assistant" and h[start - 1].get("tool_calls"):
                                start -= 1
                            end = idx + 1
                            while end < len(h) and h[end].get("role") == "tool":
                                end += 1
                            del h[start:end]
                        else:
                            del h[idx]
                    STATE["pending_calls"] = None
                    _clear_rerolls()
                    persist_session()
                    return self._send(200, state_snapshot())

                if self.path == "/api/history/edit":
                    idx = int(body["idx"])
                    h = STATE["history"]
                    if not (0 <= idx < len(h)):
                        return self._send(400, {"error": "Invalid message index"})
                    try:
                        _apply_message_edit(h[idx], body)
                    except ValueError as ve:
                        return self._send(400, {"error": str(ve)})
                    last_msg = h[-1] if h else None
                    if last_msg and last_msg.get("role") == "assistant" and last_msg.get("tool_calls"):
                        STATE["pending_calls"] = parse_tool_calls_from_msg(last_msg)
                    else:
                        STATE["pending_calls"] = None
                    if idx != len(h) - 1 or h[idx].get("role") != "assistant":
                        _clear_rerolls()
                    persist_session()
                    return self._send(200, state_snapshot())

                return self._send(404, {"error": "Unknown route"})
            except Exception as e:
                return self._send(500, {"error": str(e)})


if __name__ == "__main__":
    ThreadingHTTPServer.daemon_threads = True
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    url = f"http://127.0.0.1:{server.server_address[1]}/"
    print(f"llama.cpp Harness running at {url} (Ctrl+C to quit)")
    threading.Timer(0.4, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
