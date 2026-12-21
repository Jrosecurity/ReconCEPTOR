
import ssl

INSECURE = False

def make_ssl_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if INSECURE:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx

def set_insecure(value: bool):
    global INSECURE
    INSECURE = value

def is_insecure() -> bool:
    return INSECURE
