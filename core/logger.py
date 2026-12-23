
import logging
import logging.handlers
import os
import sys
import threading
import warnings
import platform
from datetime import datetime

_LOGGER_NAME = "reconceptor"
_initialized = False
_log_path = None

def get_log_path():
    return _log_path

def _default_log_dir():

    here = os.path.dirname(os.path.abspath(__file__))
    root = os.path.dirname(here)
    return os.path.join(root, "logs")

def init_logging(log_dir=None, level=logging.DEBUG, verbose_console=False, max_mb=10, backups=5):
    global _initialized, _log_path
    if _initialized:
        return _log_path
    try:
        log_dir = log_dir or _default_log_dir()
        os.makedirs(log_dir, exist_ok=True)
        _log_path = os.path.join(log_dir, "reconceptor_debug.log")

        logger = logging.getLogger(_LOGGER_NAME)
        logger.setLevel(logging.DEBUG)
        logger.propagate = False

        for h in list(logger.handlers):
            logger.removeHandler(h)

        fmt = logging.Formatter(
            "%(asctime)s | %(levelname)-8s | %(name)s | "
            "%(module)s:%(lineno)d %(funcName)s() | th=%(threadName)s | %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S")

        fh = logging.handlers.RotatingFileHandler(
            _log_path, maxBytes=max_mb * 1024 * 1024, backupCount=backups, encoding="utf-8")
        fh.setLevel(level)
        fh.setFormatter(fmt)
        logger.addHandler(fh)
        try:
            os.chmod(_log_path, 0o600)
        except OSError:
            pass

        if verbose_console:
            ch = logging.StreamHandler(sys.stderr)
            ch.setLevel(logging.WARNING)
            ch.setFormatter(fmt)
            logger.addHandler(ch)

        _prev_excepthook = sys.excepthook

        def _excepthook(exc_type, exc_value, exc_tb):
            if not issubclass(exc_type, (KeyboardInterrupt, SystemExit)):
                try:
                    logger.critical("ANA THREAD yakalanmamış exception",
                                    exc_info=(exc_type, exc_value, exc_tb))
                except Exception:
                    pass

            try:
                _prev_excepthook(exc_type, exc_value, exc_tb)
            except Exception:
                sys.__excepthook__(exc_type, exc_value, exc_tb)

        sys.excepthook = _excepthook

        if hasattr(threading, "excepthook"):
            _prev_thook = threading.excepthook

            def _thread_hook(args):
                if not issubclass(args.exc_type, (KeyboardInterrupt, SystemExit)):
                    try:
                        logger.critical(
                            "WORKER THREAD (%s) yakalanmamış exception",
                            getattr(args.thread, "name", "?"),
                            exc_info=(args.exc_type, args.exc_value, args.exc_traceback))
                    except Exception:
                        pass
                try:
                    _prev_thook(args)
                except Exception:
                    pass

            threading.excepthook = _thread_hook

        logging.captureWarnings(True)
        _wlog = logging.getLogger("py.warnings")
        _wlog.setLevel(logging.WARNING)
        for h in list(_wlog.handlers):
            _wlog.removeHandler(h)
        _wlog.addHandler(fh)
        _wlog.propagate = False

        try:
            import faulthandler
            faulthandler.enable(file=fh.stream, all_threads=True)
        except Exception:
            pass

        _patch_progress(logger)

        logger.info("=" * 70)
        logger.info("YENİ OTURUM · %s", datetime.now().isoformat())
        logger.info("Python %s · %s · %s", platform.python_version(),
                    platform.system(), platform.machine())
        logger.info("cwd=%s", os.getcwd())

        def _redact(argv):
            SF = {"-H", "--header", "--cookie", "--authorization", "--auth", "--token", "--api-key", "--apikey"}
            SS = ("cookie:", "authorization:", "bearer ", "token=", "secret=", "password=", "apikey=", "api_key=", "api-key=")
            out, nxt = [], False
            for a in argv:
                al = a.lower()
                if nxt:
                    out.append("***"); nxt = False; continue
                flag = a.split("=", 1)[0]
                if flag in SF or flag.lower().startswith("--api-"):
                    if "=" in a:
                        out.append(flag + "=***")
                    else:
                        out.append(a); nxt = True
                    continue
                if any(s in al for s in SS):
                    out.append((a.split("=", 1)[0] + "=***") if "=" in a else "***"); continue
                out.append(a)
            return " ".join(out)
        logger.info("argv=%s", _redact(sys.argv))
        logger.info("log dosyası=%s", _log_path)
        logger.info("=" * 70)

        _initialized = True
    except Exception:

        pass
    return _log_path

def _patch_progress(logger):
    try:
        from core import progress as _pmod
        P = getattr(_pmod, "Progress", None)
        if P is None or getattr(P, "_rc_logpatched", False):
            return

        _orig_finish = P.finish
        _orig_warn = getattr(P, "warn", None)
        _orig_error = getattr(P, "error", None)

        def finish(self, name, status, detail="", *a, **k):
            try:
                if str(status).lower() in ("error", "fail", "failed", "err"):
                    logger.error("progress.finish HATA · adım=%s · durum=%s · detay=%s",
                                 name, status, detail)
                else:
                    logger.debug("progress.finish · adım=%s · durum=%s · detay=%s",
                                 name, status, detail)
            except Exception:
                pass
            return _orig_finish(self, name, status, detail, *a, **k)
        P.finish = finish

        if _orig_warn:
            def warn(self, msg, *a, **k):
                try:
                    logger.warning("progress.warn · %s", msg)
                except Exception:
                    pass
                return _orig_warn(self, msg, *a, **k)
            P.warn = warn

        if _orig_error:
            def error(self, msg, *a, **k):
                try:
                    logger.error("progress.error · %s", msg)
                except Exception:
                    pass
                return _orig_error(self, msg, *a, **k)
            P.error = error

        P._rc_logpatched = True
    except Exception:
        pass

def log_exception(msg="yakalanmış exception"):
    try:
        logging.getLogger(_LOGGER_NAME).error(msg, exc_info=True)
    except Exception:
        pass

def log_event(msg, level=logging.INFO):
    try:
        logging.getLogger(_LOGGER_NAME).log(level, msg)
    except Exception:
        pass
