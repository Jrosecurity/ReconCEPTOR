import axios from "axios";
import { ROOT } from "./const";
export const http = axios.create({ baseURL: `${ROOT}/ax`, timeout: 5000 });
http.interceptors.request.use(c => { c.headers["X-A"] = "1"; return c; });
export const request = ({ path, method = "GET", body }) => fetch(ROOT + "/wrap" + path, { method, body: body && JSON.stringify(body) });
export default class Service {
  constructor(name) { this.base = ROOT + "/svc/" + name; }
  one(id) { return fetch(`${this.base}/${id}/detail`); }
  all() { return fetch(this.base + "/all"); }
}
export class Resource { get endpoint() { return ""; } load() { return fetch(`${ROOT}${this.endpoint}/load`); } }
