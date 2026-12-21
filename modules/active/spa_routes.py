
import re

_ROUTER_CONTEXT = re.compile(
    r"createRouter|createWebHistory|createWebHashHistory|vue-router|"
    r"react-router|createBrowserRouter|createRoutesFromElements|useRoutes|RouterProvider|"
    r"@angular/router|RouterModule|loadChildren|loadComponent|Routes\s*=|:\s*Routes\b|"
    r"createRootRoute|createFileRoute|@tanstack/react-router|"
    r"[\{\[,=]\s*routes?\s*[:=]\s*[\[\{]|\broutes?\s*=\s*\[",
    re.I)

_RK = (r"name|component|components|children|redirect|element|Component|loadComponent|"
       r"loadChildren|lazy|meta|beforeEnter|alias|props|caseSensitive|pathMatch|index|"
       r"exact|strict|sensitive|loader|errorElement|ErrorBoundary|HydrateFallback|beforeLoad|canActivate|canActivateChild|"
       r"canDeactivate|canLoad|canMatch|outlet|providers|runGuardsAndResolvers|render")

# Also used by non-router objects, so the path itself has to look like one.
_RK_WEAK = r"data|resolve|id|title|action|handle|key"

_ROUTE_DEF = re.compile(
    r"""(?<![\w$.])path\s*:\s*['"`]([^'"`]{0,80})['"`]\s*,\s*(?:""" + _RK + r""")\s*:""")

_ROUTE_DEF_WEAK = re.compile(
    r"""(?<![\w$.])path\s*:\s*['"`]([^'"`]{0,80}/[^'"`]{0,80})['"`]\s*,\s*(?:""" + _RK_WEAK + r""")\s*:""")

_ROUTE_JSX = re.compile(
    r"""(?<![\w$.])path\s*=\s*['"`]([^'"`]{0,80})['"`][^>]{0,120}?(?:element|component|Component|lazy)\s*=""")

_ROUTE_DEF_PRE = re.compile(
    r"""(?<![\w$.])(?:""" + _RK + r""")\s*:\s*[^,{}()]{1,60}?,\s*(?<![\w$.])path\s*:\s*['"`]([^'"`]{0,80})['"`]""")

_ROUTE_TANSTACK = re.compile(
    r"""create(?:Lazy)?(?:File|Root)?Route\s*\(\s*['"`]([^'"`]{1,80})['"`]""")

_PARAM_ONLY = re.compile(r"^[/]*(?::[^/]+|\*|\.\.\.|\$\{[^}]*\})(?:[/]*(?::[^/]+|\*))*[/]*$")

_ASSET_EXT = re.compile(r"\.(?:css|m?js|c?js|tsx?|jsx|vue|svelte|png|jpe?g|gif|svg|webp|ico|woff2?|ttf|map|json|xml)$", re.I)

def _clean_route(raw):
    if raw is None:
        return None
    p = raw.strip()
    if not p or p == "/":
        return None

    p = p.split("?", 1)[0].split("#", 1)[0]
    if not p:
        return None
    if "${" in p or "`" in p or "<" in p or "\\" in p:
        return None
    if re.search(r"\s", p):
        return None
    if "://" in p or p.lower().startswith(("mailto:", "tel:", "javascript:", "data:", "blob:")):
        return None
    if re.match(r"^M-?\d+(?:\.\d+)?(?:[,\s]\d|[LHVCQSTAZlhvcqstaz])", p):
        return None
    if "/" not in p and p.count(".") >= 2:
        return None
    if _ASSET_EXT.search(p):
        return None
    if _PARAM_ONLY.match(p):
        return None

    segs = [s for s in p.split("/") if s]
    real = [s for s in segs if not s.startswith(":") and s not in ("*", "...") and re.search(r"[A-Za-z]", s)]
    if not real:
        return None

    if len(p) < 2 or len(p) > 80:
        return None
    return p

def _framework(blob):
    b = blob
    if re.search(r"@tanstack/react-router|createFileRoute|createRootRoute", b, re.I):
        return "tanstack-router"
    if re.search(r"@angular/router|RouterModule|loadChildren", b, re.I):
        return "angular-router"
    if re.search(r"react-router|createBrowserRouter|RouterProvider|createRoutesFromElements", b, re.I):
        return "react-router"
    if re.search(r"vue-router|createWebHistory|createWebHashHistory", b, re.I):
        return "vue-router"
    if re.search(r"createRouter", b, re.I):
        return "vue-router"
    return "router"

def extract_spa_routes(blob, src_js=""):
    if not blob or len(blob) < 40:
        return []
    if not _ROUTER_CONTEXT.search(blob):
        return []
    fw = _framework(blob)
    out, seen = [], set()
    for rx in (_ROUTE_DEF, _ROUTE_DEF_WEAK, _ROUTE_JSX, _ROUTE_DEF_PRE, _ROUTE_TANSTACK):
        for m in rx.finditer(blob):
            c = _clean_route(m.group(1))
            if c and c not in seen:
                seen.add(c)
                out.append((c, fw))
            if len(out) >= 500:
                return out
    return out
