// node build.mjs DIR...: bundles every site as its site.json says (dist/), and answers.json from really running it
import fs from "fs"; import path from "path"; import { spawnSync } from "child_process";
import * as esbuild from "esbuild"; import swc from "@swc/core"; import { minify } from "terser"; import { rolldown } from "rolldown"; import { build as vite } from "vite";
import { createRequire } from "module"; const require = createRequire(import.meta.url); const webpack = require("webpack");
const T = import.meta.dirname, NM = path.join(T, "node_modules");
const files = (d) => fs.readdirSync(d, { recursive: true }).filter((x) => x.endsWith(".js")).map((x) => path.join(d, x));
const es = (o) => esbuild.build({ bundle: true, platform: "browser", nodePaths: [NM], logLevel: "error", define: { "process.env.NODE_ENV": '"production"' }, ...o });
for (const dir of process.argv.slice(2)) {
  const site = JSON.parse(fs.readFileSync(dir + "/site.json")), src = path.resolve(dir, "src"), out = path.resolve(dir, "dist");
  fs.rmSync(out, { recursive: true, force: true }); fs.mkdirSync(out, { recursive: true });
  try {
    await es({ entryPoints: [src + "/truth.js"], outfile: dir + "/truth.mjs", format: "esm" });
    const k = site.build, main = src + "/main.js";
    if (k.startsWith("esbuild") || k === "swc") {
      await es({ entryPoints: [main], outdir: out, format: "esm", splitting: true, minify: k === "esbuild", entryNames: "[name]-[hash]", chunkNames: "chunk-[hash]" });
      if (k === "swc") for (const f of files(out)) fs.writeFileSync(f, (await swc.minify(fs.readFileSync(f, "utf8"), { module: true, compress: true, mangle: true })).code);
    } else if (k === "rollup") {
      const b = await rolldown({ input: main, resolve: { modules: [NM], conditionNames: ["browser", "import", "default"], aliasFields: [["browser"]] }, platform: "browser", logLevel: "silent" });
      await b.write({ dir: out, format: "esm", minify: false, entryFileNames: "[name]-[hash].js" });
      for (const f of files(out)) fs.writeFileSync(f, (await minify(fs.readFileSync(f, "utf8"), { module: true, compress: { passes: 2 }, mangle: true })).code);
    } else if (k === "vite") {
      fs.writeFileSync(dir + "/index.html", '<!doctype html><body><div id="app"></div><script type="module" src="./src/main.js"></script></body>');
      await vite({ root: path.resolve(dir), base: "/", logLevel: "error", configFile: false, build: { outDir: out, emptyOutDir: true }, resolve: { alias: ["axios", "ky", "ofetch", "superagent"].map((x) => ({ find: new RegExp("^" + x + "$"), replacement: require.resolve(x === "axios" ? "axios/dist/esm/axios.js".replace("axios/", NM + "/axios/") : x === "ky" ? NM + "/ky/distribution/index.js" : x === "ofetch" ? NM + "/ofetch/dist/index.mjs" : NM + "/superagent/lib/client.js") })) } });
    } else {
      let entry = main; const old = k === "webpack-es5";
      if (old) {
        const d = path.resolve(dir, "src5"); fs.mkdirSync(d, { recursive: true }); entry = d + "/main.js";
        for (const f of files(src)) fs.writeFileSync(path.join(d, path.basename(f)), (await swc.transform(fs.readFileSync(f, "utf8"), { jsc: { target: "es5", parser: { syntax: "ecmascript" }, externalHelpers: false }, module: { type: "es6" } })).code);
      }
      await new Promise((ok, no) => webpack({ mode: "production", entry, target: old ? ["web", "es5"] : "web", output: { path: out, filename: "[name].[contenthash:8].js", chunkFilename: "[id].[contenthash:8].js", publicPath: "/assets/" },
        resolve: { modules: [NM] }, performance: { hints: false }, optimization: { minimize: false } }, (e, st) => (e || st.hasErrors() ? no(e || new Error(st.toString({ all: false, errors: true }))) : ok())));
      for (const f of files(out)) fs.writeFileSync(f, (await minify(fs.readFileSync(f, "utf8"), { compress: true, mangle: true, ...(old ? { ecma: 5 } : {}) })).code);
    }
  } catch (e) { console.log(dir, site.build, "BUILD FAILED", String(e.message || e).slice(0, 500)); continue; }
  const r = spawnSync("node", [T + "/run.mjs", path.resolve(dir)], { encoding: "utf8", timeout: 20000 });
  if (r.status) console.log(dir, "RUN FAILED", (r.stderr || r.stdout).slice(-600));
}
process.exit(0);
