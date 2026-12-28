// Node 24+: node --test tests/logView.test.mjs
import test, { beforeEach } from "node:test";
import assert from "node:assert/strict";
import { loadLogView, updateLogView } from "../src/store/logView.ts";

const savedKey = "ttcm.ui.logView.v1.saved";
const draftKey = "ttcm.ui.logView.v1.draft";
const initial = { level: "all", autoscroll: true };
const first = { level: "warning", autoscroll: false };
const second = { level: "error", autoscroll: true };
const values = new Map();
beforeEach(() => {
  values.clear();
  Object.defineProperty(globalThis, "localStorage", {
    configurable: true,
    value: {
      getItem: key => values.get(key) ?? null,
      setItem: (key, value) => values.set(key, value),
    },
  });
});

test("opening the log view never writes defaults", () => {
  assert.deepEqual(loadLogView(), { current: initial, saved: initial, warning: "" });
  assert.equal(values.size, 0);
});

test("a draft survives reload independently of the saved view and can be reverted", () => {
  const saved = updateLogView(loadLogView(), first, true);
  updateLogView(saved, second);
  const reloaded = loadLogView();
  assert.deepEqual(reloaded, { current: second, saved: first, warning: "" });
  updateLogView(reloaded, reloaded.saved);
  assert.deepEqual(loadLogView(), saved);
});

test("only the level and autoscroll can be persisted", () => {
  updateLogView(loadLogView(), { ...first, query: "private", logs: ["text"] }, true);
  assert.deepEqual(values, new Map([[draftKey, JSON.stringify(first)], [savedKey, JSON.stringify(first)]]));
  const state = loadLogView();
  assert.equal(updateLogView(state, { ...first, level: "private" }), state);
  assert.equal(updateLogView(state, { ...first, autoscroll: "false" }), state);
  assert.deepEqual(loadLogView().current, first);
});

test("a damaged draft falls back without overwriting either copy", () => {
  updateLogView(loadLogView(), first, true);
  for (const raw of ["{", "null", "[]", '{"level":"error"}', '{"level":"other","autoscroll":true}']) {
    values.set(draftKey, raw);
    const result = loadLogView();
    assert.ok(result.warning);
    assert.deepEqual(result.current, first);
    assert.equal(values.get(draftKey), raw);
    assert.equal(values.get(savedKey), JSON.stringify(first));
  }
});

test("a broken checkpoint does not discard a valid draft", () => {
  values.set(savedKey, "{");
  values.set(draftKey, JSON.stringify({ ...second, unknown: "ignored" }));
  assert.deepEqual(loadLogView().current, second);
  assert.deepEqual(loadLogView().saved, initial);
  assert.ok(loadLogView().warning);
});

test("a denied store leaves changes in memory and reports the problem", () => {
  Object.defineProperty(globalThis, "localStorage", { configurable: true, get() { throw Error("blocked"); } });
  const result = updateLogView(loadLogView(), first, true);
  assert.ok(result.warning);
  assert.deepEqual(result.current, first);
  assert.deepEqual(result.saved, initial);
});

test("failed checkpoint write preserves both the last saved view and the new draft", () => {
  const saved = updateLogView(loadLogView(), first, true);
  const write = localStorage.setItem;
  localStorage.setItem = (key, data) => {
    if (key === savedKey) throw Error("quota");
    write(key, data);
  };
  const result = updateLogView(saved, second, true);
  assert.ok(result.warning);
  assert.deepEqual(loadLogView(), { current: second, saved: first, warning: "" });
  localStorage.setItem = write;
  assert.equal(updateLogView(result, second, true).warning, "");
  assert.deepEqual(loadLogView().saved, second);
});
