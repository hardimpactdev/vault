import test from "node:test";
import assert from "node:assert/strict";
import {bounded, diagnostics, redact} from "../../ChromeExtension/diagnostics.js";

function memory() {
  const values = {};
  return {values, async get(key) { return {[key]: values[key]}; }, async set(update) { Object.assign(values, update); },
    async remove(key) { delete values[key]; }};
}
test("redaction keeps only origins and bounds the length", () => {
  assert.equal(redact(new Error('Cannot access contents of url "https://shop.example.com/pay?card=4111#x".')),
    'Cannot access contents of url "https://shop.example.com".');
  assert.equal(redact("file:///Users/public/secret.txt failed"), "[file] failed");
  assert.equal(redact("x".repeat(400)).length, 300);
  assert.equal(redact(undefined), "Unknown error");
});
test("the log keeps the newest fifty entries in session storage", async () => {
  const storage = memory(); let time = 0;
  const log = diagnostics(storage, () => ++time);
  for (let i = 0; i < 55; i++) log.record("fill", `Public error ${i}`);
  await log.record("inline", "Last public error");
  const entries = await log.list();
  assert.equal(entries.length, 50);
  assert.equal(entries[0].message, "Public error 6");
  assert.deepEqual(entries.at(-1), {time: 56, area: "inline", message: "Last public error"});
  await log.clear(); assert.deepEqual(await log.list(), []);
});
test("bounded rejects a promise that never settles", async t => {
  t.mock.timers.enable({apis: ["setTimeout"]});
  const pending = bounded(new Promise(() => {}), 1000, "The page did not respond.");
  t.mock.timers.tick(1000);
  await assert.rejects(pending, /did not respond/);
  assert.equal(await bounded(Promise.resolve("done"), 1000, "late"), "done");
});
