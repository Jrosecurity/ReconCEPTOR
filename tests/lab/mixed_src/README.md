# Random sites

`gen.py` writes single page applications the way different teams write them: 18 kinds of clients (fetch wrappers, axios, ky, ofetch,
superagent, jQuery, XHR, classes, redux-saga, SWR, react-query, OpenAPI ...), addresses with or without `/api`, words from other files, text that
only looks like an address. `build.mjs` bundles them with esbuild, webpack (also for old browsers), vite, rolldown or SWC and minifies them;
`run.mjs` then calls every function in a pretended browser and writes down the requests. So the answers do not come from the scanner.

    mkdir /tmp/w && cp *.mjs package.json /tmp/w && (cd /tmp/w && npm install --ignore-scripts)
    python3 gen.py 5001 5101 /tmp/sites                  # one site per number; the same number gives the same site
    node /tmp/w/build.mjs /tmp/sites/*                   # dist/ and answers.json; two or three minutes for 100 sites
    python3 score.py ../../.. /tmp/sites --show 50       # only the JavaScript analysis: complete, without its base, missed
    python3 pack.py /tmp/sites /tmp/my.zip               # then the whole scanner (up to 200 sites at once):
    LAB_MIXED=/tmp/my.zip python3 ../run_lab.py --mixed

After a fix always measure with numbers that were never used before: a scanner that knows the test proves nothing. `mixed.zip` holds 2001-2020, 3006 and 3040.
