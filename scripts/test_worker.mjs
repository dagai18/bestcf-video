import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";

const source = await readFile(new URL("../bestcf-cron-worker.js", import.meta.url));
const { default: worker, trigger } = await import("data:text/javascript;base64," + source.toString("base64"));
const env = { GH_TOKEN: "placeholder-for-offline-unit-test" };
let calls = 0;
const mock = async (url, init) => {
  calls++;
  assert.equal(url, "https://api.github.com/repos/dagai18/bestcf-video/actions/workflows/update.yml/dispatches");
  assert.equal(init.method, "POST");
  assert.equal(init.redirect, "error");
  assert.deepEqual(JSON.parse(init.body), { ref: "main" });
  assert.equal(init.headers.Authorization, "Bearer " + env.GH_TOKEN);
  return new Response(null, { status: 204 });
};
globalThis.fetch = mock;
assert.equal((await worker.fetch()).status, 404);
assert.equal(calls, 0);
await worker.scheduled({}, env);
assert.equal(calls, 1);
for (const status of [200, 202, 204]) {
  assert.equal(await trigger(env, async () => new Response(null, { status })), status);
}
await assert.rejects(trigger({}, mock), /Missing/);
await assert.rejects(trigger(env, async () => new Response(null, { status: 403 })), /403/);
console.log("worker offline tests ok");
