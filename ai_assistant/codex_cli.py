# -*- coding: utf-8 -*-
"""
Codex CLI backend.

Runs ``codex exec`` as a subprocess so the plugin can use the ChatGPT account the
user is already signed into through Codex CLI (``codex login``). No API key is
needed: authentication lives in Codex's own ``auth.json``/keyring and is never
read or copied by the plugin.

The prompt is passed through stdin (no command-line length limits), Codex is run
read-only in an empty temporary directory with ``--json`` so usage and the final
message can be parsed from JSONL events.
"""
import glob
import json
import os
import queue
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time

from .api import APIError
from .config import log_msg

DEFAULT_MODEL_SENTINEL = "default"   # do not pass -m, use Codex's own default model
IS_WINDOWS = os.name == "nt"

_FLAG_CACHE = {}
_FLAG_LOCK = threading.Lock()

_AUTH_MARKERS = (
    "not logged in", "login required", "please log in", "please login", "codex login",
    "unauthorized", "401", "invalid_api_key", "token expired", "refresh token",
    "sign in",
)
_TRANSIENT_MARKERS = (
    "stream disconnected", "connection reset", "connection closed", "timed out",
    "timeout", "temporarily", "502", "503", "504", "overloaded", "econnreset",
    "error sending request",
)
_USAGE_LIMIT_MARKERS = ("usage limit", "rate limit", "429", "quota", "try again at")


def _no_window_flags():
    return getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000) if IS_WINDOWS else 0


def find_codex(cli_path=""):
    """Locate the codex executable. GUI-launched IDA often has a reduced PATH."""
    cli_path = str(cli_path or "").strip().strip('"')
    if cli_path:
        if os.path.isfile(cli_path):
            return cli_path
        found = shutil.which(cli_path)
        if found:
            return found
        return None

    found = shutil.which("codex")
    if found:
        return found

    home = os.path.expanduser("~")
    candidates = []
    if IS_WINDOWS:
        appdata = os.environ.get("APPDATA", "")
        local = os.environ.get("LOCALAPPDATA", "")
        for base in (os.path.join(appdata, "npm"), os.path.join(local, "Programs", "codex"),
                     os.path.join(home, ".bun", "bin"), os.path.join(home, "scoop", "shims")):
            for name in ("codex.cmd", "codex.exe", "codex.ps1"):
                candidates.append(os.path.join(base, name))
    else:
        candidates += [
            "/opt/homebrew/bin/codex", "/usr/local/bin/codex", "/usr/bin/codex",
            os.path.join(home, ".local", "bin", "codex"),
            os.path.join(home, ".npm-global", "bin", "codex"),
            os.path.join(home, ".bun", "bin", "codex"),
            os.path.join(home, ".volta", "bin", "codex"),
        ]
        candidates += sorted(glob.glob(os.path.join(home, ".nvm", "versions", "node", "*", "bin", "codex")),
                             reverse=True)
    for cand in candidates:
        if cand and os.path.isfile(cand):
            return cand
    return None


def _split_args(text):
    text = str(text or "").strip()
    if not text:
        return []
    try:
        return shlex.split(text, posix=not IS_WINDOWS)
    except ValueError:
        return text.split()


def _build_env(cfg):
    env = dict(os.environ)
    env.setdefault("NO_COLOR", "1")
    if str(cfg.get("network_proxy_mode", "direct")).lower() == "custom":
        proxy = str(cfg.get("network_proxy_url", "") or "").strip()
        if proxy:
            for key in ("HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy"):
                env[key] = proxy
    return env


def _kill_tree(proc):
    try:
        if proc.poll() is not None:
            return
        if IS_WINDOWS:
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                creationflags=_no_window_flags(), timeout=10,
            )
        else:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except (ProcessLookupError, PermissionError, OSError):
                proc.kill()
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


def _supports_flag(exe, flag):
    """Probe `codex exec --help` once per executable (older builds lack some flags)."""
    key = (exe, flag)
    with _FLAG_LOCK:
        if key in _FLAG_CACHE:
            return _FLAG_CACHE[key]
    supported = False
    try:
        res = subprocess.run(
            [exe, "exec", "--help"], capture_output=True, timeout=20,
            creationflags=_no_window_flags(),
        )
        text = (res.stdout or b"").decode("utf-8", "replace") + (res.stderr or b"").decode("utf-8", "replace")
        supported = flag in text
    except Exception:
        supported = False
    with _FLAG_LOCK:
        _FLAG_CACHE[key] = supported
    return supported


def messages_to_prompt(messages, json_mode=False):
    """Flatten chat messages into one prompt for the Codex agent."""
    parts = [
        "You are used as a plain completion backend inside a reverse-engineering plugin "
        "for IDA Pro. Do NOT run shell commands, do NOT read, create or modify any files, "
        "do NOT use any tools or web search. Answer exclusively from the material below "
        "and follow the system instructions in it exactly (including the output format).",
        "",
    ]
    labels = {"system": "SYSTEM", "user": "USER", "assistant": "ASSISTANT"}
    for m in messages:
        role = labels.get(str(m.get("role", "user")).lower(), "USER")
        parts.append(f"=== {role} ===")
        parts.append(str(m.get("content", "")))
        parts.append("")
    if json_mode:
        parts.append(
            "OUTPUT RULE: reply with exactly one valid JSON object and nothing else - "
            "no markdown fences, no commentary before or after it."
        )
    parts.append("Now write the assistant reply to the last USER message.")
    return "\n".join(parts)


def _effective_effort(prof, stage, disable_reasoning, enable_reasoning):
    """Resolve a stage override, falling back to the profile-wide effort."""
    if disable_reasoning:
        return "low"
    stage_key = str(stage or "").lower()
    if stage_key.startswith("deep"):
        configured = prof.get("deep_reasoning_effort", "inherit")
    elif stage_key.startswith("chat"):
        configured = prof.get("chat_reasoning_effort", "inherit")
    elif stage_key.startswith("struct"):
        configured = prof.get("struct_reasoning_effort", "inherit")
    else:
        configured = "inherit"
    configured = str(configured or "inherit").lower()
    if configured in ("minimal", "low", "medium", "high", "xhigh"):
        return configured
    effort = str(prof.get("reasoning_effort", "default") or "default").lower()
    return effort if effort in ("minimal", "low", "medium", "high", "xhigh") else None


def _effective_verbosity(prof):
    value = str(prof.get("model_verbosity", "medium") or "medium").lower()
    return value if value in ("low", "medium", "high") else None


def _extract_item_text(item):
    text = item.get("text")
    if isinstance(text, str):
        return text
    content = item.get("content")
    if isinstance(content, list):
        return "".join(str(p.get("text", "")) for p in content if isinstance(p, dict))
    return ""


def _classify_error(message, returncode=None):
    """Map a Codex failure message to (status_code, retryable, user_message)."""
    low = message.lower()
    if any(m in low for m in _USAGE_LIMIT_MARKERS) and "401" not in low:
        return 429, False, (
            "Достигнут лимит ChatGPT-подписки в Codex CLI. Подожди сброса лимита "
            "или переключи режим/модель.\n" + message
        )
    if any(m in low for m in _AUTH_MARKERS):
        return 401, False, (
            "Codex CLI не авторизован или сессия истекла. Выполни `codex login` "
            "(Настройки -> Codex CLI -> «Войти»).\n" + message
        )
    if any(m in low for m in _TRANSIENT_MARKERS):
        return None, True, message
    return None, False, message


def run_codex_completion(cfg, prof, messages, stage="unknown", chunk_callback=None,
                         json_mode=False, cancel_event=None,
                         disable_reasoning=False, enable_reasoning=False):
    """Run one completion through `codex exec`.

    Returns ``(text, info)`` where info has usage counters and reasoning size.
    Raises APIError on failure/cancellation.
    """
    exe = find_codex(prof.get("cli_path", ""))
    if not exe:
        raise APIError(
            "Codex CLI не найден. Установи его (npm i -g @openai/codex), выполни `codex login` "
            "и при необходимости укажи полный путь в Настройки -> Codex CLI.",
            status_code=404, retryable=False,
        )

    timeout = max(10, int(cfg.get("timeout", 300)))
    model = str(prof.get("model", DEFAULT_MODEL_SENTINEL) or DEFAULT_MODEL_SENTINEL).strip()
    effort = _effective_effort(prof, stage, disable_reasoning, enable_reasoning)
    verbosity = _effective_verbosity(prof)
    prompt = messages_to_prompt(messages, json_mode=json_mode)

    workdir = tempfile.mkdtemp(prefix="ida_codex_")
    out_file = os.path.join(workdir, "last_message.txt")
    args = [exe, "exec", "--json", "--skip-git-repo-check", "-s", "read-only",
            "-C", workdir, "-o", out_file]
    if model and model.lower() != DEFAULT_MODEL_SENTINEL:
        args += ["-m", model]
    if effort:
        args += ["-c", f'model_reasoning_effort="{effort}"']
    if verbosity:
        args += ["-c", f'model_verbosity="{verbosity}"']
    if _supports_flag(exe, "--ephemeral"):
        args.append("--ephemeral")
    args += _split_args(prof.get("extra_args", ""))
    args.append("-")  # read the prompt from stdin

    log_msg("DEBUG", stage,
            f"Codex exec -> exe={exe}, model={model}, effort={effort or 'default'}, "
            f"verbosity={verbosity or 'default'}, prompt_chars={len(prompt)}", cfg)

    popen_kwargs = dict(
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        cwd=workdir, env=_build_env(cfg),
    )
    if IS_WINDOWS:
        popen_kwargs["creationflags"] = _no_window_flags()
    else:
        popen_kwargs["start_new_session"] = True

    t0 = time.time()
    try:
        try:
            proc = subprocess.Popen(args, **popen_kwargs)
        except OSError as exc:
            raise APIError(f"Не удалось запустить Codex CLI ({exe}): {exc}", retryable=False)

        stdout_lines, stderr_chunks = [], []

        def feed():
            try:
                proc.stdin.write(prompt.encode("utf-8"))
                proc.stdin.close()
            except (OSError, ValueError):
                pass

        def read_out():
            for raw in iter(proc.stdout.readline, b""):
                stdout_lines.append(raw.decode("utf-8", "replace"))

        def read_err():
            for raw in iter(proc.stderr.readline, b""):
                stderr_chunks.append(raw.decode("utf-8", "replace"))

        threads = [threading.Thread(target=fn, daemon=True) for fn in (feed, read_out, read_err)]
        for th in threads:
            th.start()

        while True:
            if cancel_event is not None and cancel_event.is_set():
                _kill_tree(proc)
                raise APIError("Запрос отменён пользователем", duration=time.time() - t0)
            if time.time() - t0 > timeout:
                _kill_tree(proc)
                raise APIError(
                    f"Codex CLI не ответил за {timeout} с (таймаут в настройках).",
                    retryable=False, duration=time.time() - t0,
                )
            try:
                proc.wait(timeout=0.25)
                break
            except subprocess.TimeoutExpired:
                continue
        for th in threads[1:]:
            th.join(timeout=5)

        messages_out, reasoning_chars = [], 0
        usage, error_text = {}, ""
        for line in stdout_lines:
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                continue
            etype = str(ev.get("type", ""))
            if etype in ("item.completed", "item.updated"):
                item = ev.get("item") or {}
                itype = str(item.get("type", ""))
                if itype == "agent_message" and etype == "item.completed":
                    txt = _extract_item_text(item)
                    if txt.strip():
                        messages_out.append(txt)
                elif itype == "reasoning" and etype == "item.completed":
                    reasoning_chars += len(_extract_item_text(item))
            elif etype == "turn.completed":
                usage = ev.get("usage") or usage
            elif etype == "turn.failed":
                err = ev.get("error") or {}
                error_text = str(err.get("message") if isinstance(err, dict) else err) or error_text
            elif etype == "error":
                error_text = str(ev.get("message", "")) or error_text

        text = messages_out[-1] if messages_out else ""
        if not text.strip():
            try:
                with open(out_file, "r", encoding="utf-8", errors="replace") as fh:
                    text = fh.read()
            except OSError:
                text = ""

        duration = time.time() - t0
        if not text.strip():
            err_tail = "".join(stderr_chunks).strip()[-800:]
            message = error_text or err_tail or f"Codex CLI завершился с кодом {proc.returncode} без ответа."
            status, retryable, user_msg = _classify_error(message, proc.returncode)
            raise APIError(f"Codex CLI: {user_msg}", status_code=status,
                           retryable=retryable, duration=duration)

        if chunk_callback:
            chunk_callback(text)
        info = {
            "prompt_tokens": usage.get("input_tokens"),
            "cached_tokens": usage.get("cached_input_tokens", 0) or 0,
            "completion_tokens": usage.get("output_tokens"),
            "reasoning_chars": reasoning_chars,
            "duration": duration,
        }
        return text, info
    finally:
        shutil.rmtree(workdir, ignore_errors=True)



def _codex_app_server_command(exe):
    """Build a command that can launch both native executables and Windows npm shims."""
    if IS_WINDOWS and str(exe).lower().endswith((".cmd", ".bat")):
        # .cmd/.bat files must be started through cmd.exe on Windows.
        return f'"{exe}" app-server', True
    return [exe, "app-server"], False


class CodexModelList(list):
    """List-compatible model catalog carrying App Server capability metadata."""
    def __init__(self, models=(), efforts_by_model=None):
        super().__init__(models)
        self.efforts_by_model = efforts_by_model or {}


def list_available_models(prof, cfg=None, timeout=30):
    """Return models exposed by Codex App Server's model/list method.

    The app-server protocol is newline-delimited JSON over stdio. This starts a
    short-lived server, performs the required initialize handshake, requests
    model/list, then terminates the process. Codex credentials remain managed
    by Codex itself; this function never reads auth.json or keychain data.
    """
    cfg = cfg or {}
    exe = find_codex(prof.get("cli_path", ""))
    if not exe:
        raise RuntimeError("Codex CLI не найден. Проверь PATH или укажи путь к codex.")

    command, use_shell = _codex_app_server_command(exe)
    kwargs = {
        "stdin": subprocess.PIPE,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "cwd": os.path.expanduser("~"),
        "env": _build_env(cfg),
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
        "bufsize": 1,
        "shell": use_shell,
    }
    if IS_WINDOWS:
        kwargs["creationflags"] = _no_window_flags()
    else:
        kwargs["start_new_session"] = True

    proc = subprocess.Popen(command, **kwargs)
    lines = queue.Queue()

    def _reader():
        try:
            for line in iter(proc.stdout.readline, ""):
                lines.put(line)
        finally:
            lines.put(None)

    reader = threading.Thread(target=_reader, name="CodexAppServerReader", daemon=True)
    reader.start()

    def _send(payload):
        proc.stdin.write(json.dumps(payload, ensure_ascii=False) + "\n")
        proc.stdin.flush()

    def _wait_response(request_id, deadline):
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("Таймаут ожидания ответа Codex App Server.")
            try:
                line = lines.get(timeout=min(remaining, 0.5))
            except queue.Empty:
                if proc.poll() is not None:
                    raise RuntimeError("Codex App Server завершился раньше времени.")
                continue
            if line is None:
                raise RuntimeError("Codex App Server закрыл stdout.")
            line = line.strip()
            if not line:
                continue
            try:
                message = json.loads(line)
            except json.JSONDecodeError:
                continue
            if message.get("id") == request_id:
                if "error" in message:
                    error = message.get("error") or {}
                    raise RuntimeError(str(error.get("message") or error))
                return message.get("result") or {}

    deadline = time.monotonic() + max(5, int(timeout))
    try:
        _send({
            "id": 0,
            "method": "initialize",
            "params": {
                "clientInfo": {
                    "name": "ida_ai_assistant",
                    "title": "IDA AI Assistant",
                    "version": "1.0.0",
                }
            },
        })
        _wait_response(0, deadline)
        _send({"method": "initialized", "params": {}})
        _send({
            "id": 1,
            "method": "model/list",
            "params": {"limit": 100, "includeHidden": False},
        })
        result = _wait_response(1, deadline)
        data = result.get("data") or []
        models = []
        efforts_by_model = {}
        for item in data:
            if not isinstance(item, dict):
                continue
            model_id = str(item.get("id") or item.get("model") or "").strip()
            if not model_id:
                continue
            if model_id not in models:
                models.append(model_id)
            supported = item.get("supportedReasoningEfforts") or item.get("supported_reasoning_efforts") or []
            values = []
            for entry in supported:
                value = entry.get("reasoningEffort") or entry.get("effort") if isinstance(entry, dict) else entry
                value = str(value or "").strip().lower()
                if value in ("minimal", "low", "medium", "high", "xhigh") and value not in values:
                    values.append(value)
            if values:
                efforts_by_model[model_id] = values
        if not models:
            raise RuntimeError("Codex App Server не вернул доступных моделей.")
        return CodexModelList(models, efforts_by_model)
    finally:
        # Stop the complete app-server process tree (important for Windows npm shims).
        _kill_tree(proc)


def check_login_status(prof, cfg=None):
    """Return (ok, human_readable_text) using `codex login status`."""
    exe = find_codex(prof.get("cli_path", ""))
    if not exe:
        return False, "Codex CLI не найден (проверь PATH или укажи путь)."
    version = ""
    try:
        v = subprocess.run([exe, "--version"], capture_output=True, timeout=20,
                           creationflags=_no_window_flags())
        version = (v.stdout or v.stderr or b"").decode("utf-8", "replace").strip()
    except Exception:
        pass
    try:
        res = subprocess.run(
            [exe, "login", "status"], capture_output=True, timeout=30,
            env=_build_env(cfg or {}), creationflags=_no_window_flags(),
        )
    except Exception as exc:
        return False, f"Не удалось выполнить `codex login status`: {exc}"
    out = ((res.stdout or b"").decode("utf-8", "replace") + (res.stderr or b"").decode("utf-8", "replace")).strip()
    out = re.sub(r"\x1b\[[0-9;]*m", "", out)
    head = f"{version}\n" if version else ""
    return res.returncode == 0, head + (out or ("OK" if res.returncode == 0 else "Не выполнен вход"))


def start_login(prof, cfg=None):
    """Launch the interactive `codex login` (opens the browser) without blocking IDA."""
    exe = find_codex(prof.get("cli_path", ""))
    if not exe:
        raise APIError("Codex CLI не найден (проверь PATH или укажи путь).", status_code=404)
    kwargs = dict(env=_build_env(cfg or {}))
    if IS_WINDOWS:
        # Own console so the user can see the URL if the browser does not open.
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_CONSOLE", 0x10)
    else:
        kwargs.update(stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                      stderr=subprocess.DEVNULL, start_new_session=True)
    return subprocess.Popen([exe, "login"], **kwargs)
