// The extension's own settings: whether Vault offers to save passwords instead of the browser
// (the browser's "Offer to save passwords and passkeys" is then off, and its settings say
// this extension controls it; turned off, Vault keeps and offers nothing typed into sign-in
// forms, see app.js), whether Vault keeps passkeys, and whether an AI agent or a program is
// using this browser (then nothing is shown in pages, agent.js; kept in
// `chrome.storage.local` until turned off, since a browser an agent drives is usually one kept
// for it). Back goes to where the person was.

import { applySaving, dropPendingSaves } from "../app.js";
import { here } from "./state.js";
import { $, mark, t, toast, view } from "./ui.js";

/** Keep the switch at the last persisted value if the write fails. A
 * second change waits until the browser has finished applying the first. */
async function preference(id, key, initial, after) {
  const box = $(id);
  if (box.disabled && box.onchange) return;
  box.disabled = true;
  box.onchange = null;
  let saved;
  try {
    const current = (await chrome.storage.local.get(key))[key];
    saved = current === undefined ? initial : current === true;
  } catch {
    toast(t("prefsUnreadable"));
    return;
  }
  box.checked = saved;
  box.onchange = async () => {
    if (box.disabled) return;
    box.disabled = true;
    const value = box.checked;
    try {
      await chrome.storage.local.set({ [key]: value });
      saved = value;
      if (after) await after(value);
      toast(t("prefsSaved"));
    } catch {
      // If only the browser's own switch failed, the local choice remains
      // in effect. Do not silently re-enable saving after a refusal.
      toast(t(saved === value ? "prefsBrowserFailed" : "prefsNotSaved"));
    } finally {
      box.checked = saved;
      box.disabled = false;
    }
  };
  box.disabled = false;
}

function savingStatus(level) {
  $("prefs-saving-state").textContent =
    ["controllable_by_this_extension", "controlled_by_this_extension"].includes(level)
      ? ""
      : t(level === "not_controllable" ? "prefsSavingPolicy" : "prefsSavingOther");
}

/** The settings: a place of the rail (its gear), with no tab of its own marked. */
export async function showPrefs() {
  view("tabs", "prefs");
  mark("prefs", t("prefsTitle"));
  $("prefs-saving-label").textContent = t("prefsSaving");
  $("prefs-saving-hint").textContent = t("prefsSavingHint");
  $("prefs-passkeys-label").textContent = t("prefsPasskeys");
  $("prefs-passkeys-hint").textContent = t("prefsPasskeysHint");
  $("prefs-app").textContent = t("prefsInApp");
  $("prefs-version").textContent = t("prefsVersion", chrome.runtime.getManifest().version);
  $("prefs-agent-label").textContent = t("prefsAgent");
  $("prefs-agent-hint").textContent = t("prefsAgentHint");
  await Promise.all([
    preference("prefs-passkeys", "vaultPasskeys", true),
    preference("prefs-agent", "vaultAgent", false),
    preference("prefs-saving", "vaultSaves", true, async (on) => {
      if (!on) {
        here.pending = undefined;
        await dropPendingSaves();
      }
      savingStatus(await applySaving());
    }),
    chrome.runtime.sendMessage({ kind: "agent-mode-status" }).catch(() => undefined).then((detection) => {
      $("prefs-agent-state").textContent = detection?.active
        ? t("prefsAgentMcp")
        : globalThis.navigator?.webdriver === true ? t("prefsAgentAutomated") : "";
    }),
    chrome.privacy.services.passwordSavingEnabled.get({}).then(
      (details) => savingStatus(details.levelOfControl),
      () => { $("prefs-saving-state").textContent = t("prefsUnreadable"); },
    ),
  ]);
}
