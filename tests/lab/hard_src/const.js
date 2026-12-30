export const ROOT = "/h";
export const PATHS = { invoices: "/invoices", team: { list: "/team/list", member: id => `/team/${id}/member` } };
export default { apiUrl: ROOT + "/cfg" };
