import { createApi, fetchBaseQuery } from "@reduxjs/toolkit/query";
import ky from "ky";
import axios from "axios";
import { ROOT } from "./const";
export const api = createApi({ baseQuery: fetchBaseQuery({ baseUrl: ROOT + "/rtk" }), endpoints: b => ({
  photos: b.query({ query: id => `pets/${id}/photos` }), add: b.mutation({ query: body => ({ url: "pets/new", method: "POST", body }) }) }) });
export const k = ky.create({ prefixUrl: "/h/ky", prefix: "/h/ky" });
export const kget = () => k.get("data").json();
export const send = b => axios({ method: "post", url: ROOT + "/axobj/send", data: b });
