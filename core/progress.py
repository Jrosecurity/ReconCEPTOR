
import threading
import time
import sys
import shutil

_TTY = sys.stdout.isatty()
_BEAT_TTY = 1.0
_BEAT_FILE = 25.0
_SPIN = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"

_SECTION_EN = {
    "Pasif Kaynak Taraması": "Passive Source Scan",
    "API Kaynak Taraması": "API Source Scan",
    "Dış Tool Entegrasyonu": "External Tool Integration",
    "Permutation Engine": "Permutation Engine",
    "Analiz & Skor": "Analysis & Scoring",
    "Subdomain Takeover Kontrolu": "Subdomain Takeover Check",
    "Hassas Dosya Ifsasi": "Sensitive File Exposure",
    "CORS Yanlis Yapilandirmasi": "CORS Misconfiguration",
    "GraphQL Introspection": "GraphQL Introspection",
    "Favicon Hash": "Favicon Hash",
    "Raporlar Kaydediliyor": "Saving Reports",
    "Toplanan Ham Veri Özeti": "Collected Raw Data Summary",
    "OOB / Blind SSRF": "OOB / Blind SSRF",
    "İçerik Keşfi (discovery)": "Content Discovery",
    "Cloud Bucket Taraması": "Cloud Bucket Scan",
    "Origin IP Keşfi (CDN-bypass)": "Origin IP Discovery (CDN-bypass)",
    "DNS İstihbaratı (TXT/SPF/DMARC)": "DNS Intel (TXT/SPF/DMARC)",
    "JS Endpoint Doğrulama": "JS Endpoint Verification",
}

class Progress:
    def __init__(self):
        self._lock = threading.Lock()
        self._running = {}
        self._finished = []
        self._stop = False
        self._start_time = time.time()
        self._started = False
        self._last_event = self._start_time
        self._cur_section = ""
        self._phase_total = 0
        self._phase_done = 0
        self._spin_i = 0
        self._last_file_beat = 0.0
        self._live_shown = False
        self._monitor = threading.Thread(target=self._heartbeat, daemon=True)
        self._monitor.start()

    def section(self, title: str, total: int = 0):
        try:
            from core.i18n import get_lang
            if get_lang() == "en":
                title = _SECTION_EN.get(title, title)
        except Exception:
            pass
        with self._lock:
            self._clear_live()
            self._phase_total = total
            self._phase_done = 0
            self._cur_section = title
            self._last_event = time.time()
            bar = "─" * 60
            sys.stdout.write(f"\n\033[96m{bar}\n  {title}\n{bar}\033[0m\n")
            sys.stdout.flush()

    def set_total(self, total: int):
        with self._lock:
            self._phase_total = total

    def start(self, name: str, label: str = None):

        with self._lock:

            self._started = True
            self._running[name] = time.time()
            self._last_event = time.time()

    def finish(self, name: str, status: str, detail: str = ""):
        icons = {"ok": "\033[92m✓\033[0m", "done": "\033[92m✓\033[0m", "empty": "\033[93m○\033[0m",
                 "error": "\033[91m✗\033[0m", "skipped": "\033[90m–\033[0m",
                 "timeout": "\033[91m⏱\033[0m"}

        _fallback_icon = "\033[90m•\033[0m"
        with self._lock:
            start = self._running.pop(name, None)

            now = time.time()
            base = start if start else self._last_event
            elapsed = f"{max(0.0, now - base):.1f}s"
            self._last_event = now
            icon = icons.get(status, _fallback_icon)
            self._phase_done += 1
            self._clear_live()
            sys.stdout.write(f"[{_ts()}] {icon} {name:<22} {detail:<38} ({elapsed})\n")
            sys.stdout.flush()
            self._finished.append({"name": name, "status": status,
                                   "detail": detail, "elapsed": elapsed})
            self._draw_live()

    def _clear_live(self):
        if _TTY and self._live_shown:
            sys.stdout.write("\r\033[K")
            self._live_shown = False

    def _elapsed_clock(self, now=None) -> str:
        s = int((now if now is not None else time.time()) - self._start_time)
        if s < 0:
            s = 0
        h, r = divmod(s, 3600)
        m, sec = divmod(r, 60)
        return f"{h}:{m:02d}:{sec:02d}" if h else f"{m:02d}:{sec:02d}"

    def _draw_live(self):

        if not _TTY or self._stop:
            return
        if not self._running and not self._started:
            return
        now = time.time()
        timer = f"\033[95m⏱ {self._elapsed_clock(now)}\033[0m"

        if self._running:
            self._spin_i = (self._spin_i + 1) % len(_SPIN)
            spin = f"\033[96m{_SPIN[self._spin_i]}\033[0m "
            bar = ""
            if self._phase_total > 0:
                done = min(self._phase_done, self._phase_total)
                width = 24
                filled = int(width * done / self._phase_total)
                pct = int(100 * done / self._phase_total)
                bar = f"[{'█'*filled}{'░'*(width-filled)}] {done}/{self._phase_total} %{pct}  "
            run = sorted(((n, now - t) for n, t in self._running.items()), key=lambda x: -x[1])
            run_s = " · ".join(f"{n.split(':')[-1]} {int(e)}s" for n, e in run[:4])
            if len(run) > 4:
                run_s += f" +{len(run)-4}"
            line = f"{timer}  {spin}{bar}\033[90m{run_s}\033[0m"
        else:

            if self._cur_section:
                self._spin_i = (self._spin_i + 1) % len(_SPIN)
                spin = f"\033[96m{_SPIN[self._spin_i]}\033[0m "
                line = f"{timer}  {spin}\033[90m{self._cur_section}…\033[0m"
            else:
                line = timer
        cols = shutil.get_terminal_size((100, 20)).columns

        sys.stdout.write("\r\033[K" + line[:cols + 20])
        sys.stdout.flush()
        self._live_shown = True

    def stop(self):
        self._stop = True
        with self._lock:
            self._clear_live()
            sys.stdout.flush()

    def total_elapsed(self) -> float:
        return max(0.0, time.time() - self._start_time)

    def _heartbeat(self):
        while not self._stop:
            time.sleep(_BEAT_TTY if _TTY else 1.0)
            with self._lock:
                if _TTY:
                    self._draw_live()
                else:
                    now = time.time()
                    if now - self._last_file_beat < _BEAT_FILE:
                        continue
                    run = sorted(((n, now - t) for n, t in self._running.items()),
                                 key=lambda x: -x[1])
                    if not run:
                        continue
                    self._last_file_beat = now
                    names = ", ".join(f"{n}({int(e)}s)" for n, e in run[:5])
                    sys.stdout.write(f"[{_ts()}] \033[90m⟳ {names}\033[0m\n")
                    sys.stdout.flush()

    def info(self, msg: str):
        with self._lock:
            self._clear_live()
            sys.stdout.write(f"[{_ts()}] \033[94m[INFO]\033[0m  {msg}\n")
            sys.stdout.flush()
            self._draw_live()

    def warn(self, msg: str):
        with self._lock:
            self._clear_live()
            sys.stdout.write(f"[{_ts()}] \033[93m[WARN]\033[0m  {msg}\n")
            sys.stdout.flush()
            self._draw_live()

    def warn_group(self, header: str, items=None, footer: str = ""):
        with self._lock:
            self._clear_live()
            pad = " " * 19
            sys.stdout.write(f"[{_ts()}] \033[93m[WARN]\033[0m  {header}\n")
            for it in (items or []):
                sys.stdout.write(f"{pad}\033[93m•\033[0m {it}\n")
            if footer:
                sys.stdout.write(f"{pad}\033[90m↳ {footer}\033[0m\n")
            sys.stdout.flush()
            self._draw_live()

    def error(self, msg: str):
        with self._lock:
            self._clear_live()
            sys.stdout.write(f"[{_ts()}] \033[91m[ERR]\033[0m   {msg}\n")
            sys.stdout.flush()
            self._draw_live()

    def get_summary(self) -> list:
        with self._lock:
            return list(self._finished)

def _ts() -> str:
    return time.strftime("%H:%M:%S")
