Source of the bundles in `../hard.zip`: the same small application built by real tools. Each build uses its own first
path segment instead of `/h`, so that `../hard.py` can score every build alone.

| folder | host | made with |
|---|---|---|
| `wp` | wp.acmelab.com | webpack 5, `mode: production` |
| `ev` | ev.acmelab.com | webpack 5, `mode: development`, `devtool: eval-source-map` (modules inside `eval("...")`) |
| `vi` | vi.acmelab.com | vite (rolldown) |
| `ob` | ob.acmelab.com | javascript-obfuscator 5; `light.js`: base64 string array, rotated and shuffled, `/ob/...`; `default.js`: default options, `/od/...` |

`../forms.zip` (used by `tests/test_js.py`): `obf/` is `ob` again with twelve other settings of javascript-obfuscator 5.12 (`new_*`) and
0.28 (`old_*`), made with `obfuscate.js`; `nt/` and `nw/` are the application chunks of Next.js 16 builds with Turbopack and with webpack.

The bundles contain axios, ky and Redux Toolkit, all of them under the MIT license of their authors.
