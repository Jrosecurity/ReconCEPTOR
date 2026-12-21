
_LANG = "tr"

def set_lang(lang):
    global _LANG
    _LANG = "en" if str(lang).lower().startswith("en") else "tr"
    return _LANG

def get_lang():
    return _LANG

def t(tr, en=None):
    if _LANG == "en" and en is not None:
        return en
    return tr
