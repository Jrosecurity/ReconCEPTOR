"""pack.py SITES OUT.zip: what mixed.py needs of the built sites (bundles, answers, site.json)."""
import glob
import json
import os
import re
import sys
import zipfile

sites, out = sys.argv[1:3]
with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
    def put(name, data):
        info = zipfile.ZipInfo(name, (2026, 1, 1, 0, 0, 0))         # the same sites give the same file
        info.compress_type = zipfile.ZIP_DEFLATED
        z.writestr(info, data)
    for d in sorted(glob.glob(os.path.join(sites, "*/")), key=lambda x: int(os.path.basename(x[:-1]))):
        seed, n = os.path.basename(d[:-1]), 0
        for f in sorted(glob.glob(d + "dist/**/*.js", recursive=True)):
            put(f"{seed}/dist/{os.path.basename(f)}", open(f, "rb").read())
            n += 1
        if not n or not os.path.exists(d + "answers.json"):
            print("not built, left out:", d)
            continue
        answers = [{k: a[k] for k in ("method", "path", "kind")} for a in json.load(open(d + "answers.json"))]
        put(f"{seed}/answers.json", json.dumps(answers))
        site, start = json.load(open(d + "site.json")), d + "dist/index.html"
        entry = re.search(r'<script[^>]*src="([^"]+)"', open(start).read())[1] if os.path.exists(start) else glob.glob(d + "dist/main*.js")[0]
        site["entry"] = os.path.basename(entry)                     # vite calls it index-....js
        put(f"{seed}/site.json", json.dumps(site))
