#!/usr/bin/env python3
"""
Turnkey remote workspace & command receiver for llama.cpp Harness.
Zero external dependencies (Python 3 stdlib only).
"""

import argparse
import base64
import difflib
import fnmatch
import hashlib
import hmac
import json
import locale
import os
import re
import secrets
import shutil
import signal
import subprocess
import tempfile
import threading
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
PROCS_LOCK = threading.Lock()
ACTIVE_PROCS = set()

IGNORE_DIRS = {
    ".git", "node_modules", "__pycache__", ".venv", "venv",
    "dist", "build", "target", ".hydrogen_backups",
}

DEFAULT_PROTECTED = [
    ".git", ".git/*", ".git/**", ".hydrogen_backups", ".hydrogen_backups/**",
    ".env", ".env.*", "*.pem", "*.key", "*.pfx", "*secret*", "*.exe", "*.dll", "*.sys",
]


# --- Key Management & Stdlib Encrypt-then-MAC ---

def resolve_key_bytes(key_path_str: str, fallback_dir: Path, auto_create: bool = False):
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

    if auto_create:
        target = candidates[0] if candidates else default_p
        target.parent.mkdir(parents=True, exist_ok=True)
        raw_secret = secrets.token_bytes(32)
        target.write_bytes(raw_secret)
        if os.name != "nt":
            try:
                os.chmod(target, 0o600)
            except OSError:
                pass
        return hashlib.sha256(raw_secret).digest(), str(target)

    raise FileNotFoundError(f"Key file not found (checked: {', '.join(str(x) for x in candidates)})")


def _derive_subkeys(master_32: bytes):
    enc_k = hmac.new(master_32, b"harness-enc-v1", hashlib.sha256).digest()
    mac_k = hmac.new(master_32, b"harness-mac-v1", hashlib.sha256).digest()
    return enc_k, mac_k


def _keystream(enc_k: bytes, nonce: bytes, length: int) -> bytes:
    blocks = []
    counter = 0
    total = 0
    while total < length:
        blk = hashlib.sha256(enc_k + nonce + counter.to_bytes(4, "big")).digest()
        blocks.append(blk)
        total += len(blk)
        counter += 1
    return b"".join(blocks)[:length]


def _xor_bytes(a: bytes, b: bytes) -> bytes:
    n = len(a)
    if n == 0:
        return b""
    return (int.from_bytes(a, "big") ^ int.from_bytes(b, "big")).to_bytes(n, "big")


def seal_payload(obj: dict, master_32: bytes) -> bytes:
    pt = json.dumps(obj, ensure_ascii=False).encode("utf-8")
    enc_k, mac_k = _derive_subkeys(master_32)
    nonce = secrets.token_bytes(16)
    ks = _keystream(enc_k, nonce, len(pt))
    ct = _xor_bytes(pt, ks)
    tag = hmac.new(mac_k, nonce + ct, hashlib.sha256).digest()
    return base64.b64encode(nonce + tag + ct)


def open_payload(raw_b64: bytes, master_32: bytes) -> dict:
    blob = base64.b64decode(raw_b64.strip(), validate=True)
    if len(blob) < 48:
        raise ValueError("Encrypted payload too short.")
    nonce, tag, ct = blob[:16], blob[16:48], blob[48:]
    enc_k, mac_k = _derive_subkeys(master_32)
    expected = hmac.new(mac_k, nonce + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected):
        raise ValueError("Authentication failed: key mismatch or tampered payload.")
    ks = _keystream(enc_k, nonce, len(ct))
    pt = _xor_bytes(ct, ks)
    return json.loads(pt.decode("utf-8"))


# --- Workspace & Execution Helpers ---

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
    cands = []
    try:
        cands.append(locale.getpreferredencoding(False))
    except Exception:
        pass
    cands.extend(["cp1252", "latin-1"])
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


def _to_timeout(val, default):
    try:
        v = float(val)
        return None if v <= 0 else v
    except Exception:
        return default


def safe_path(workspace: Path, rel_path: str):
    raw_rel = (rel_path or ".").strip()
    if os.name == "nt" and ":" in raw_rel:
        raise ValueError("Drive letters or ':' streams are not allowed.")
    root = workspace.resolve()
    target = (root / raw_rel).resolve()
    rel = target.relative_to(root)
    return root, target, rel.as_posix()


def is_protected(rel_posix: str, name: str, patterns: list, key_file_path: Path) -> str:
    parts = [p for p in rel_posix.split("/") if p and p != "."]
    if ".git" in parts or ".hydrogen_backups" in parts:
        return "Protected internal folder (.git / .hydrogen_backups)"
    if name in ("vm_receiver.py", "key.bin", key_file_path.name):
        return f"Protected receiver asset ({name})"
    rel_l = rel_posix.lower()
    name_l = name.lower()
    parts_l = [p.lower() for p in parts]
    for pat in patterns:
        pat_l = pat.lower()
        if fnmatch.fnmatch(rel_l, pat_l) or fnmatch.fnmatch(name_l, pat_l):
            return f"Matches protected pattern '{pat}'"
        if any(fnmatch.fnmatch(seg, pat_l) for seg in parts_l):
            return f"Matches protected pattern '{pat}'"
    return ""


def make_backup(root: Path, target: Path, rel_posix: str, backup_on_write: bool) -> str:
    if not backup_on_write or not target.is_file():
        return ""
    bdir = root / ".hydrogen_backups"
    bdir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    safe_name = rel_posix.replace("/", "__").replace("\\", "__")
    bpath = bdir / f"{stamp}__{safe_name}"
    shutil.copy2(target, bpath)
    return bpath.relative_to(root).as_posix()


def kill_proc_tree(proc) -> None:
    if proc is None:
        return
    try:
        if os.name == "nt":
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=4,
            )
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


def kill_active_procs() -> int:
    with PROCS_LOCK:
        procs = list(ACTIVE_PROCS)
    for p in procs:
        kill_proc_tree(p)
    return len(procs)


def _cap_cmd_output(stdout: str, stderr: str, max_cmd: int) -> dict:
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
        "stdout": stdout,
        "stderr": stderr,
        "truncated": True,
        "warning": (
            f"WARNING: Command output exceeded {max_cmd:,} char limit "
            f"(raw stdout: {raw_out_len:,} chars, raw stderr: {raw_err_len:,} chars); showing tail."
        ),
    }


def preview_tool(workspace: Path, cfg: dict, key_file_path: Path, hard_disable_shell: bool, name: str, args: dict) -> dict:
    if "_parse_error" in args:
        return {"risky": True, "blocked": f"Invalid tool JSON args: {args['_parse_error']}", "preview": args.get("raw", "")}
    pats = cfg.get("protected_patterns") or DEFAULT_PROTECTED

    if name == "edit_file":
        try:
            _, target, rel = safe_path(workspace, args.get("path", ""))
            prot = is_protected(rel, target.name, pats, key_file_path)
            if prot:
                return {"risky": True, "blocked": prot, "preview": f"BLOCKED: {prot}"}
            if not target.is_file():
                return {"risky": True, "blocked": "File does not exist", "preview": f"File not found: {rel}"}
            old = target.read_text(encoding="utf-8", errors="replace")
            old_snip, new_snip = args.get("old_text", ""), args.get("new_text", "")
            cnt = old.count(old_snip) if old_snip else 0
            if cnt != 1:
                return {"risky": True, "preview": f"WARNING: old_text matched {cnt} times (must match once)."}
            updated = old.replace(old_snip, new_snip, 1)
            diff = "".join(difflib.unified_diff(
                old.splitlines(keepends=True), updated.splitlines(keepends=True),
                fromfile=f"a/{rel}", tofile=f"b/{rel}",
            ))
            return {"risky": True, "preview": diff or "(no text change)"}
        except Exception as e:
            return {"risky": True, "blocked": str(e), "preview": f"Path error: {e}"}

    if name == "write_file":
        try:
            _, target, rel = safe_path(workspace, args.get("path", ""))
            prot = is_protected(rel, target.name, pats, key_file_path)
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
        if hard_disable_shell or not cfg.get("allow_run_command"):
            return {"risky": True, "blocked": "Shell execution disabled", "preview": args.get("command", "")}
        return {"risky": True, "preview": args.get("command", "")}

    return {"risky": False, "preview": ""}


def exec_tool(workspace: Path, cfg: dict, key_file_path: Path, hard_disable_shell: bool, name: str, args: dict) -> dict:
    try:
        if "_parse_error" in args:
            return {"error": f"Invalid tool JSON arguments: {args['_parse_error']}"}
        pats = cfg.get("protected_patterns") or DEFAULT_PROTECTED

        if name == "list_files":
            root, base, _ = safe_path(workspace, args.get("subdir", "."))
            out = []
            for cur, dirs, files in os.walk(base):
                kept = []
                for d in sorted(dirs):
                    dp = Path(cur) / d
                    if d in IGNORE_DIRS or dp.is_symlink():
                        continue
                    if is_protected(dp.relative_to(root).as_posix(), d, pats, key_file_path):
                        continue
                    kept.append(d)
                dirs[:] = kept
                for f in sorted(files):
                    fp = Path(cur) / f
                    if fp.is_symlink():
                        continue
                    rel = fp.relative_to(root).as_posix()
                    if not is_protected(rel, f, pats, key_file_path):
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
            _, p, rel = safe_path(workspace, args["path"])
            prot = is_protected(rel, p.name, pats, key_file_path)
            if prot:
                return {"error": f"Read blocked ({prot}): {rel}"}
            if not p.is_file():
                return {"error": f"File not found: {rel}"}
            fsize = p.stat().st_size
            max_chars = max(1000, int(cfg.get("max_read_chars") or 200000))
            start = max(1, int(args.get("start_line") or 1))
            req_end = int(args["end_line"]) if args.get("end_line") else None
            selected, chars, actual_end = [], 0, start - 1
            cut_by_chars, cut_by_end_line, total, scanned_all = False, False, 0, True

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
                warning = (
                    f"WARNING: FILE WAS CUT OFF AT {max_chars:,} CHAR LIMIT "
                    f"(showing lines {start}..{actual_end} of {total_str}, size {human_size(fsize)})."
                )
            elif cut_by_end_line:
                warning = f"Partial slice shown (lines {start}..{actual_end} of {total_str}, size {human_size(fsize)})."
            return {
                "path": rel, "file_size": human_size(fsize), "total_lines": total_str,
                "start": start, "end": actual_end,
                "truncated": cut_by_chars or cut_by_end_line or (start > 1),
                "warning": warning, "content": "\n".join(selected),
            }

        if name == "search_text":
            root, base, _ = safe_path(workspace, args.get("subdir", "."))
            rx = re.compile(args["pattern"], re.IGNORECASE)
            hits = []
            for cur, dirs, files in os.walk(base):
                kept = []
                for d in sorted(dirs):
                    dp = Path(cur) / d
                    if d in IGNORE_DIRS or dp.is_symlink():
                        continue
                    if is_protected(dp.relative_to(root).as_posix(), d, pats, key_file_path):
                        continue
                    kept.append(d)
                dirs[:] = kept
                for f in files:
                    fp = Path(cur) / f
                    if fp.is_symlink():
                        continue
                    rel = fp.relative_to(root).as_posix()
                    if is_protected(rel, f, pats, key_file_path) or fp.stat().st_size > 512_000:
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
            root, p, rel = safe_path(workspace, args["path"])
            prot = is_protected(rel, p.name, pats, key_file_path)
            if prot:
                return {"error": f"Write blocked ({prot}): {rel}"}
            if not p.is_file():
                return {"error": f"File not found: {rel}"}
            old = p.read_text(encoding="utf-8", errors="replace")
            old_snip, new_snip = args.get("old_text", ""), args.get("new_text", "")
            cnt = old.count(old_snip) if old_snip else 0
            if cnt != 1:
                return {"error": f"old_text matched {cnt} times in {rel}; must match exactly once."}
            backup = make_backup(root, p, rel, bool(cfg.get("backup_on_write", True)))
            p.write_text(old.replace(old_snip, new_snip, 1), encoding="utf-8")
            return {"status": "edited", "path": rel, "backup_file": backup}

        if name == "write_file":
            root, p, rel = safe_path(workspace, args["path"])
            prot = is_protected(rel, p.name, pats, key_file_path)
            if prot:
                return {"error": f"Write blocked ({prot}): {rel}"}
            backup = make_backup(root, p, rel, bool(cfg.get("backup_on_write", True)))
            p.parent.mkdir(parents=True, exist_ok=True)
            content = args.get("content", "")
            p.write_text(content, encoding="utf-8")
            return {"status": "written", "path": rel, "bytes": len(content.encode("utf-8")), "backup_file": backup}

        if name == "run_command":
            if hard_disable_shell or not cfg.get("allow_run_command"):
                return {"error": "run_command is disabled."}
            cmd = args["command"]
            cmd_to = _to_timeout(cfg.get("cmd_timeout_sec", 0), None)
            max_cmd = int(cfg.get("max_cmd_chars", 16000) or 0)
            env = {**os.environ, "PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8"}
            tmp_cmd = None
            try:
                if os.name == "nt":
                    if "\n" in cmd or "\r" in cmd:
                        fd, tmp_cmd = tempfile.mkstemp(suffix=".cmd", prefix="vm_cmd_")
                        os.close(fd)
                        Path(tmp_cmd).write_text("@chcp 65001>nul 2>nul\r\n" + cmd + "\r\n", encoding="utf-8")
                        proc = subprocess.Popen(
                            ["cmd.exe", "/d", "/c", tmp_cmd], cwd=str(workspace), env=env,
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                        )
                    else:
                        proc = subprocess.Popen(
                            f"chcp 65001>nul 2>nul & {cmd}", shell=True, cwd=str(workspace), env=env,
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                        )
                else:
                    proc = subprocess.Popen(
                        cmd, shell=True, cwd=str(workspace), env=env,
                        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                        start_new_session=True,
                    )

                with PROCS_LOCK:
                    ACTIVE_PROCS.add(proc)
                try:
                    raw_out, raw_err = proc.communicate(timeout=cmd_to)
                    capped = _cap_cmd_output(decode_cmd_bytes(raw_out), decode_cmd_bytes(raw_err), max_cmd)
                    out = {"exit_code": proc.returncode, "stdout": capped["stdout"], "stderr": capped["stderr"]}
                    if capped["truncated"]:
                        out["truncated"] = True
                        out["warning"] = capped["warning"]
                    return out
                except subprocess.TimeoutExpired:
                    kill_proc_tree(proc)
                    try:
                        raw_out, raw_err = proc.communicate(timeout=2)
                    except Exception:
                        raw_out, raw_err = b"", b""
                    capped = _cap_cmd_output(decode_cmd_bytes(raw_out), decode_cmd_bytes(raw_err), max_cmd)
                    out = {
                        "timed_out": True, "stdout": capped["stdout"], "stderr": capped["stderr"],
                        "error": f"Command timed out after {int(cmd_to)}s and was killed.",
                    }
                    if capped["truncated"]:
                        out["truncated"] = True
                        out["warning"] = capped["warning"]
                    return out
                finally:
                    with PROCS_LOCK:
                        ACTIVE_PROCS.discard(proc)
            finally:
                if tmp_cmd:
                    try:
                        os.unlink(tmp_cmd)
                    except OSError:
                        pass

        return {"error": f"Unknown tool: {name}"}
    except Exception as e:
        return {"error": str(e)}


def make_handler(default_workspace: Path, key_bytes: bytes, key_path: Path, allow_plain: bool, hard_disable_shell: bool):
    class ReceiverHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            pass

        def _send_json(self, code: int, obj: dict):
            raw = json.dumps(obj, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            self.wfile.flush()

        def _send_sealed(self, code: int, obj: dict, plain: bool):
            if plain:
                return self._send_json(code, obj)
            raw = seal_payload(obj, key_bytes)
            self.send_response(code)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            self.wfile.flush()

        def do_GET(self):
            if self.path == "/health":
                return self._send_json(200, {
                    "status": "ok",
                    "workspace": str(default_workspace),
                    "user": os.environ.get("USER") or os.environ.get("USERNAME") or "unknown",
                    "uid": os.getuid() if hasattr(os, "getuid") else None,
                    "allow_plain_fallback": allow_plain,
                    "shell_hard_disabled": hard_disable_shell,
                })
            self._send_json(404, {"error": "Not found"})

        def do_POST(self):
            if self.path != "/rpc":
                return self._send_json(404, {"error": "Not found"})
            length = int(self.headers.get("Content-Length") or 0)
            raw_body = self.rfile.read(length)
            is_plain = (self.headers.get("X-Plain-Fallback") == "1")

            if is_plain:
                if not allow_plain:
                    return self._send_json(403, {"error": "Plaintext fallback is disabled on this receiver."})
                try:
                    req = json.loads(raw_body.decode("utf-8"))
                except Exception as e:
                    return self._send_json(400, {"error": f"Invalid JSON: {e}"})
            else:
                try:
                    req = open_payload(raw_body, key_bytes)
                except Exception as e:
                    return self._send_json(403, {"error": f"Decrypt/Auth error: {e}"})

            req_id = req.get("req_id", "")
            action = req.get("action")

            if action == "kill":
                n = kill_active_procs()
                return self._send_sealed(200, {"req_id": req_id, "killed": n}, is_plain)

            if action == "panic":
                n = kill_active_procs()
                print("\n[vm_receiver] PANIC received from client. Shutting down.")
                self._send_sealed(200, {"req_id": req_id, "panicked": True, "killed": n}, is_plain)
                threading.Timer(0.05, lambda: os._exit(1)).start()
                return

            cfg = req.get("cfg") or {}
            ws_str = (req.get("workspace") or "").strip()
            if ws_str in ("", "."):
                ws = default_workspace
            else:
                p = Path(ws_str).expanduser()
                ws = (default_workspace / p).resolve() if not p.is_absolute() else p.resolve()

            if not ws.is_dir():
                return self._send_sealed(400, {"req_id": req_id, "error": f"Remote workspace does not exist: {ws}"}, is_plain)

            if action == "ping":
                with PROCS_LOCK:
                    n_procs = len(ACTIVE_PROCS)
                return self._send_sealed(200, {
                    "req_id": req_id, "ok": True, "workspace": str(ws),
                    "active_procs": n_procs, "encrypted": not is_plain,
                }, is_plain)

            if action == "preview":
                res = preview_tool(ws, cfg, key_path, hard_disable_shell, req.get("name", ""), req.get("args") or {})
                return self._send_sealed(200, {"req_id": req_id, "result": res}, is_plain)

            if action == "exec":
                res = exec_tool(ws, cfg, key_path, hard_disable_shell, req.get("name", ""), req.get("args") or {})
                return self._send_sealed(200, {"req_id": req_id, "result": res}, is_plain)

            if action == "restore":
                try:
                    _, bpath, _ = safe_path(ws, req["backup_file"])
                    _, tpath, trel = safe_path(ws, req["target_path"])
                    if ".hydrogen_backups" not in bpath.parts or not bpath.is_file():
                        return self._send_sealed(400, {"req_id": req_id, "error": "Invalid backup file"}, is_plain)
                    shutil.copy2(bpath, tpath)
                    return self._send_sealed(200, {"req_id": req_id, "result": {"restored": trel}}, is_plain)
                except Exception as e:
                    return self._send_sealed(400, {"req_id": req_id, "error": str(e)}, is_plain)

            if action == "test_protected":
                pats = cfg.get("protected_patterns") or DEFAULT_PROTECTED
                blocked = []
                for cur, dirs, files in os.walk(ws):
                    dirs[:] = [d for d in dirs if d not in {"node_modules", "__pycache__", ".venv", "venv"}]
                    for f in sorted(files):
                        rel = (Path(cur) / f).relative_to(ws).as_posix()
                        if is_protected(rel, f, pats, key_path):
                            blocked.append(rel)
                            if len(blocked) >= 100:
                                break
                    if len(blocked) >= 100:
                        break
                return self._send_sealed(200, {"req_id": req_id, "result": {"patterns": pats, "blocked": blocked}}, is_plain)

            return self._send_sealed(400, {"req_id": req_id, "error": f"Unknown action: {action}"}, is_plain)

    return ReceiverHandler


def main():
    ap = argparse.ArgumentParser(description="VM Receiver for llama.cpp Harness")
    ap.add_argument("--host", default="0.0.0.0", help="Bind IP (default 0.0.0.0)")
    ap.add_argument("--port", type=int, default=9090, help="Bind port (default 9090)")
    ap.add_argument("--workspace", default=str(BASE_DIR), help="Default VM workspace directory")
    ap.add_argument("--key", default="key.bin", help="Key file path (default ./key.bin, auto-created if missing)")
    ap.add_argument("--allow-plain", action="store_true", help="Allow unencrypted fallback requests if client lacks key")
    ap.add_argument("--disable-shell", action="store_true", help="Hard-disable run_command regardless of client settings")
    args = ap.parse_args()

    ws = Path(args.workspace).expanduser().resolve()
    if not ws.is_dir():
        raise SystemExit(f"Workspace does not exist: {ws}")

    key_bytes, resolved_key = resolve_key_bytes(args.key, BASE_DIR, auto_create=True)
    print(f"[vm_receiver] User      : {os.environ.get('USER', 'unknown')} (uid={os.getuid() if hasattr(os, 'getuid') else '?'})")
    print(f"[vm_receiver] Workspace : {ws}")
    print(f"[vm_receiver] Key asset : {resolved_key}")
    print(f"[vm_receiver] Listening : http://{args.host}:{args.port} (Ctrl+C to quit)")

    ThreadingHTTPServer.daemon_threads = True
    srv = ThreadingHTTPServer(
        (args.host, args.port),
        make_handler(ws, key_bytes, Path(resolved_key), args.allow_plain, args.disable_shell),
    )
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n[vm_receiver] Stopped.")


if __name__ == "__main__":
    main()