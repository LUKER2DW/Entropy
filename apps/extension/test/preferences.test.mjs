// The real preferences view with a memory-only stand-in for the browser.
import assert from "node:assert/strict";
import test from "node:test";

const elements = new Map();
const element = () => ({
  classList: { toggle() {} },
  toggleAttribute() {},
  setAttribute() {},
  replaceChildren() {},
  append() {},
  focus() {},
});
const $ = (name) => {
  if (!elements.has(name)) elements.set(name, element());
  return elements.get(name);
};
globalThis.addEventListener = () => {};
globalThis.removeEventListener = () => {};
globalThis.document = { getElementById: $, createElementNS: element, body: element(), addEventListener() {} };
const { showPrefs } = await import("../popup/prefs.js");
const { here } = await import("../popup/state.js");

async function open(t) {
  t.mock.method(globalThis, "setTimeout", () => 1);
  elements.clear();
  const local = {};
  const applied = [];
  const saving = {
    get: async () => ({ levelOfControl: "controllable_by_this_extension" }),
    set: async ({ value }) => applied.push(value),
    clear: async () => applied.push("clear"),
  };
  globalThis.chrome = {
    storage: {
      local: { get: async () => local, set: async (entry) => Object.assign(local, entry) },
      session: { get: async () => ({}) },
    },
    runtime: { getManifest: () => ({ version: "1.0.0" }), sendMessage: async () => ({ active: false }) },
    i18n: { getMessage: (key) => key },
    privacy: { services: { passwordSavingEnabled: saving } },
  };
  await showPrefs();
  return { applied, local, saving };
}

async function toggle(name) {
  const box = $("prefs-" + name);
  assert.equal(box.disabled, false);
  box.checked = !box.checked;
  const result = box.onchange();
  assert.equal(box.disabled, true);
  await result;
  assert.equal(box.disabled, false);
  return $("toast").textContent;
}

test("preference switches confirm saved changes and undo refused writes", async (t) => {
  const { local } = await open(t);
  for (const [name, key, value] of [["agent", "vaultAgent", true], ["passkeys", "vaultPasskeys", false]]) {
    assert.equal(await toggle(name), "prefsSaved");
    assert.equal(local[key], value);
  }
  chrome.storage.local.set = async () => { throw Error(); };
  for (const [name, value] of [["saving", true], ["agent", true], ["passkeys", false]]) {
    assert.equal(await toggle(name), "prefsNotSaved");
    assert.equal($("prefs-" + name).checked, value);
  }
});

test("disabling saves drops offers and respects browser policy", async (t) => {
  const { applied, local, saving } = await open(t);
  here.pending = { id: "offer" };
  assert.equal(await toggle("saving"), "prefsSaved");
  assert.equal(here.pending, undefined);
  assert.equal(local.vaultSaves, false);
  assert.equal(await toggle("saving"), "prefsSaved");
  assert.deepEqual(applied, ["clear", false]);
  saving.get = async () => ({ levelOfControl: "not_controllable" });
  assert.equal(await toggle("saving"), "prefsSaved");
  assert.equal($("prefs-saving-state").textContent, "prefsSavingPolicy");
  assert.deepEqual(applied, ["clear", false]);
});

test("a browser refusal keeps a persisted opt-out, a read failure disables the switch", async (t) => {
  const { local, saving } = await open(t);
  saving.clear = async () => { throw Error(); };
  assert.equal(await toggle("saving"), "prefsBrowserFailed");
  assert.equal(local.vaultSaves, false);
  assert.equal($("prefs-saving").checked, false);
  chrome.storage.local.get = async () => { throw Error(); };
  await showPrefs();
  assert.equal($("prefs-saving").disabled, true);
  assert.equal($("toast").textContent, "prefsUnreadable");
});

// The direct handoff from a field must keep the vault views closed.
test("the typed check shows the active origin, clears the PIN and submits once", async (t) => {
  await open(t);
  const { showInlineCheck } = await import("../popup/guard.js");
  const messages = [];
  let closed = 0;
  let complete;
  globalThis.window = { close: () => closed++ };
  here.tab = { id: 5, url: "https://login.example/sign-in" };
  here.connection = "paired";
  chrome.runtime.sendMessage = async (message) => {
    messages.push(message);
    if (message.action === "claim") {
      return { type: "inline_check", origin: "https://login.example", ticket: "chosen", check: "pin", fill: "fill" };
    }
    if (message.check === "0000") return { type: "error", code: "wrong_check", left: 4 };
    return new Promise((resolve) => { complete = resolve; });
  };
  const checked = showInlineCheck();
  await new Promise(resolve => setImmediate(resolve));
  assert.equal($("check").hidden, false);
  assert.equal($("check-username").textContent, "https://login.example");
  assert.equal($("vault").hidden, true);
  assert.equal($("tabs").hidden, true);
  assert.equal($("check-input").inputMode, "numeric");
  const submit = (value) => {
    $("check-input").value = value;
    return $("check").onsubmit({ preventDefault() {} });
  };
  await submit("0000");
  assert.equal($("check-input").value, "");
  assert.equal($("check-error").textContent, "wrongCheck");
  const attempt = submit("4821");
  assert.equal($("check-input").value, "");
  assert.equal($("check-go").disabled, true);
  await submit("");
  complete({ type: "window_fill", result: "both" });
  await attempt;
  assert.equal(await checked, true);
  assert.equal(closed, 1);
  assert.deepEqual(messages.map(message => message.action), ["claim", "confirm", "confirm"]);
  for (const message of messages) {
    assert.equal(message.kind, "inline-check");
    assert.equal(message.tabId, 5);
    assert.equal(message.connection, "paired");
  }
});
