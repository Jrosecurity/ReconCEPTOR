
import os
from core.i18n import t
import signal
import sys
import time
import shutil
import tempfile
import threading
import subprocess

DEFAULT_PARSE_CAP = 128 * 1024 * 1024
_STDERR_TAIL = 256 * 1024
_POLL_INTERVAL = 0.15

class RunResult:
    def __init__(self, stdout="", stderr="", returncode=0, error=None,
                 partial=False, timed_out=False, raw_path=None, skipped=False, killed=False):
        self.stdout     = stdout
        self.stderr     = stderr
        self.returncode = returncode
        self.error      = error
        self.partial    = partial
        self.timed_out  = timed_out
        self.raw_path   = raw_path
        self.skipped    = skipped
        self.killed     = killed            # by the operating system, not by us

    @property
    def ok(self) -> bool:
        return self.error is None and self.returncode == 0

    @property
    def empty(self) -> bool:
        return self.ok and not self.stdout.strip()

def tool_exists(name: str) -> bool:
    if name == "httpx":
        return shutil.which("httpx") is not None or shutil.which("httpx-toolkit") is not None
    return shutil.which(name) is not None

def _read_tail(path, n):
    try:
        size = os.path.getsize(path)
        with open(path, "rb") as f:
            if size > n:
                f.seek(size - n)
            return f.read().decode("utf-8", errors="replace").strip()
    except Exception:
        return ""

def _read_capped(path, cap):
    try:
        with open(path, "rb") as f:
            return f.read(cap).decode("utf-8", errors="replace").strip()
    except Exception:
        return ""

def _signal_group(proc, sig):
    # Started with start_new_session: the group has the number of the process and lives on in its children when the
    # process itself is gone; getpgid() would fail then and leave a browser or a scanner running.
    try:
        os.killpg(proc.pid, sig)
    except Exception:
        try:
            proc.send_signal(sig)
        except Exception:
            pass

def _kill(proc):
    _signal_group(proc, signal.SIGKILL)
    try:
        proc.wait(timeout=5)
    except Exception:
        pass

_RUNNING = {}
_RUNNING_LOCK = threading.Lock()
_SKIP_KEYS = {"\x0b"}
_LISTENER = {"thread": None, "stop": None, "active": False}

_CANCEL = threading.Event()

def request_skip():
    _CANCEL.set()

def skip_requested():
    return _CANCEL.is_set()

def reset_skip():
    _CANCEL.clear()

def _register_proc(proc, name):
    with _RUNNING_LOCK:
        _RUNNING[id(proc)] = (proc, name)

def _unregister_proc(proc):
    with _RUNNING_LOCK:
        _RUNNING.pop(id(proc), None)

def _skip_running():
    with _RUNNING_LOCK:
        items = list(_RUNNING.values())
    names = []
    request_skip()
    for proc, name in items:
        try:
            proc._recon_skipped = True
        except Exception:
            pass
        names.append(name)
        try:
            _signal_group(proc, signal.SIGTERM)
        except Exception:
            pass

    if items:
        def _escalate():
            time.sleep(3)
            for proc, _n in items:
                try:
                    if proc.poll() is None:
                        _signal_group(proc, signal.SIGKILL)
                except Exception:
                    pass
        threading.Thread(target=_escalate, daemon=True).start()
    return names

def start_skip_listener(progress=None):
    if _LISTENER["active"]:
        return
    try:
        if not (sys.stdin and sys.stdin.isatty()):
            return
        import termios, select
        fd = sys.stdin.fileno()
        old = termios.tcgetattr(fd)
    except Exception:
        return
    stop = threading.Event()

    def _loop():
        import termios, select
        try:

            new = termios.tcgetattr(fd)
            new[3] &= ~(termios.ICANON | termios.ECHO)
            new[0] &= ~(termios.IXON | termios.IXOFF)
            new[6][termios.VMIN] = 1
            new[6][termios.VTIME] = 0
            termios.tcsetattr(fd, termios.TCSANOW, new)
            while not stop.is_set():
                try:
                    r, _, _ = select.select([sys.stdin], [], [], 0.3)
                except Exception:
                    break
                if r:
                    try:
                        ch = sys.stdin.read(1)
                    except Exception:
                        ch = ""
                    if ch and ch in _SKIP_KEYS:
                        names = _skip_running()
                        if progress:
                            try:
                                if names:
                                    progress.warn("⏭  " + ", ".join(names) +
                                                  t(" atlanıyor (kısmi bulgular korunuyor)", " skipping (partial findings kept)"))
                                else:
                                    progress.warn(t("⏭  mevcut adım atlanıyor "
                                                  "(kısmi bulgular korunuyor)",
                                                  "⏭  skipping current step "
                                                  "(partial findings kept)"))
                            except Exception:
                                pass
        except Exception:
            pass
        finally:
            try:
                termios.tcsetattr(fd, termios.TCSADRAIN, old)
            except Exception:
                pass

    th = threading.Thread(target=_loop, daemon=True)
    _LISTENER.update(thread=th, stop=stop, active=True)
    th.start()

def stop_skip_listener():
    if not _LISTENER["active"]:
        return
    try:
        _LISTENER["stop"].set()
    except Exception:
        pass
    th = _LISTENER.get("thread")
    if th is not None:
        try:
            th.join(timeout=1.5)
        except Exception:
            pass
    _LISTENER["active"] = False

def run_tool(
    cmd: list,
    timeout: int = 300,
    env: dict = None,
    cwd: str = None,
    input_data: str = None,
    max_output_bytes: int = 0,
    raw_path: str = None,
    parse_cap: int = DEFAULT_PARSE_CAP,
) -> RunResult:
    if not cmd:
        return RunResult(error=t("Komut boş", "empty command"))
    if not tool_exists(cmd[0]):
        return RunResult(error=t("bulunamadı (PATH'de yok)", "not found (not in PATH)"))

    run_env = os.environ.copy()
    if env:
        run_env.update(env)

    out_f = tempfile.NamedTemporaryFile(prefix="recon_out_", delete=False)
    err_f = tempfile.NamedTemporaryFile(prefix="recon_err_", delete=False)
    out_path, err_path = out_f.name, err_f.name

    proc = None
    timed_out = cap_hit = False
    try:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE if input_data is not None else subprocess.DEVNULL,
            stdout=out_f,
            stderr=err_f,
            shell=False,
            env=run_env, cwd=cwd,
            start_new_session=True,
        )
        if input_data is not None:
            try:
                proc.stdin.write(input_data.encode("utf-8"))
                proc.stdin.close()
            except Exception:
                pass

        _register_proc(proc, os.path.basename(cmd[0]))
        start = time.time()
        while True:
            if proc.poll() is not None:
                break
            if timeout is not None and (time.time() - start) > timeout:
                timed_out = True; _kill(proc); break
            if max_output_bytes:
                try:
                    if os.path.getsize(out_path) > max_output_bytes:
                        cap_hit = True; _kill(proc); break
                except OSError:
                    pass
            time.sleep(_POLL_INTERVAL)

        try: out_f.close()
        except Exception: pass
        try: err_f.close()
        except Exception: pass

        returncode = proc.returncode if proc.returncode is not None else -9
        stderr = _read_tail(err_path, _STDERR_TAIL)

        was_skipped = bool(getattr(proc, "_recon_skipped", False))

        read_cap = min(parse_cap, max_output_bytes) if max_output_bytes else parse_cap
        final_out = out_path
        saved_raw = None
        if raw_path:
            try:
                shutil.move(out_path, raw_path)
                final_out = raw_path
                saved_raw = raw_path
            except Exception:
                final_out = out_path
        stdout = _read_capped(final_out, read_cap)

        if was_skipped:
            error = t("atlandı (manuel Ctrl+K)", "skipped (manual Ctrl+K)")
        elif timed_out:
            error = f"timeout ({timeout}s)"
        elif cap_hit:
            error = t(f"çıktı sınırı aşıldı ({max_output_bytes // (1024*1024)}MB) — kısmi korundu", f"output limit exceeded ({max_output_bytes // (1024*1024)}MB) — partial kept")
        elif returncode == -9:              # not stopped by us
            error = t("işletim sistemi kapattı (exit -9), büyük olasılıkla bellek yetmedi", "killed by the operating system (exit -9), most likely out of memory")
        elif returncode != 0 and not stdout:
            error = f"returncode={returncode}"
        else:
            error = None
        killed = returncode == -9 and not (timed_out or cap_hit or was_skipped)
        partial = bool((timed_out or cap_hit or was_skipped or killed) and stdout)

        return RunResult(stdout=stdout, stderr=stderr, returncode=returncode,
                         error=error, partial=partial, timed_out=timed_out,
                         raw_path=saved_raw, skipped=was_skipped, killed=killed)

    except FileNotFoundError:
        return RunResult(error=t("bulunamadı (FileNotFoundError)", "not found (FileNotFoundError)"))
    except PermissionError:
        return RunResult(error=t("izin reddedildi", "permission denied"))
    except Exception as e:
        if proc and proc.poll() is None:
            _kill(proc)
        return RunResult(error=str(e))
    finally:
        if proc is not None:

            try:
                if proc.poll() is None:
                    _signal_group(proc, signal.SIGKILL)
                else:
                    os.killpg(proc.pid, signal.SIGKILL)         # helpers it left behind
            except Exception:
                pass
            _unregister_proc(proc)

        for p in (out_path, err_path):
            try:
                os.remove(p)
            except OSError:
                pass

def run_tool_to_file(cmd: list, output_path: str, timeout: int = 300,
                     env: dict = None) -> RunResult:
    return run_tool(cmd, timeout=timeout, env=env, raw_path=output_path)
