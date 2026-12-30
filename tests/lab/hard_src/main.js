import * as c from "./cases";
const run = n => c[n] && c[n](n);
document.addEventListener("click", e => run(e.target.dataset.run));
document.addEventListener("dblclick", () => import("./store").then(s => { s.kget(); s.send({}); s.api.endpoints.photos.initiate(1); }));
