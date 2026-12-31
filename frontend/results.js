import { api, fill, h } from "./lib.js";
export async function showResults(out) {
  fill(out, h("p", { class: "quiet" }, "Loading"));
}
