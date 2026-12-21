// The item lock, as the browser meets it. A login the app marks `locked` is opened by Windows
// Hello (the system's own prompt) when the app offers it, else by the item lock's PIN or
// password typed here. What is typed goes to the app with that one request and is kept
// nowhere. A toolbar token authorizes the window only. Protected items and
// every use covered by the browser setting ask again for each action.

import { ask, originOf } from "../app.js";
import { refusal } from "./asks.js";
import { here } from "./state.js";
import { icon } from "./icons.js";
import { $, explain, outcome, siteIcon, t, view } from "./ui.js";

/**
 * Sends `request` for a login that may be locked. Windows Hello first when the app offers it;
 * otherwise, or when Hello is closed and the app asks for the PIN, the PIN or item password
 * typed here. Resolves with the app's final reply, or `undefined` when the person turned
 * back (`back` has shown where they were).
 */
export async function guarded(entry, listing, request, goLabel, back, connection = here.connection ?? null) {
  const options = { connection, window: here.window ?? null };
  const hello = Boolean(entry.locked && listing?.hello);
  let reply;
  if (hello && (request.type === "fill" || request.type === "code")) {
    reply = await chrome.runtime.sendMessage({
      kind: "window-fill", tabId: here.tab.id, type: request.type, url: request.url,
      id: request.id, stamp: request.stamp, anyway: request.anyway === true, connection,
    }).catch(() => undefined);
    if (!reply) return { type: "error", code: "failed" };
  }
  if (!reply || reply.type === "no_document_id") reply = await ask({ ...request, hello }, options);
  if (refusal(reply, listing) !== "prompt") return reply;
  view("check", "foot");
  $("check-tile").replaceChildren(siteIcon(entry.site, entry.title || entry.username, 32));
  $("check-title").textContent = entry.title || entry.username || t("noUsername");
  $("check-username").textContent = entry.title ? entry.username : "";
  return typedCheck(reply.check, goLabel, back, (check) => ask({ ...request, check }, options));
}

/** Complete only the HTTPS login or code chosen in the verified frame.
 * Before confirmation show the active origin, never any account metadata. */
export async function showInlineCheck() {
  const tab = here.tab;
  const connection = here.connection;
  if (!tab?.id || !connection || !tab.url?.startsWith("https://")) return false;
  const send = (action, ticket, check) => chrome.runtime.sendMessage({
    kind: "inline-check", action, tabId: tab.id, connection, ticket, check,
  }).catch(() => undefined);
  const pending = await send("claim");
  if (pending?.type !== "inline_check" || pending.origin !== originOf(tab.url)) return false;
  const cancel = () => send("cancel", pending.ticket);
  addEventListener("pagehide", cancel, { once: true });
  view("check");
  $("check-tile").replaceChildren(icon("lock"));
  $("check-title").textContent = t(pending.fill === "code" ? "inlineCode" : "inlineLogin");
  $("check-username").textContent = pending.origin;
  const answer = await typedCheck(pending.check, t("fillButton"), () => {
    cancel();
    window.close();
  }, (check) => send("confirm", pending.ticket, check), true);
  removeEventListener("pagehide", cancel);
  if (answer?.type === "window_fill") {
    if (["both", "password", "filled"].includes(answer.result)) window.close();
    else outcome(answer.result === "username" ? "filledUsername" :
      answer.result === "insecure_form" ? "insecureForm" : "pageChanged");
  } else if (answer) {
    explain(answer.code);
  }
  return true;
}

function typedCheck(kind, goLabel, back, send, standalone = false) {
  return new Promise((resolve) => {
    const pin = kind === "pin";
    let cancelled = false;
    $("check-text").textContent = t(pin ? "pinText" : "passwordText");
    $("check-error").textContent = "";
    $("check-go").textContent = goLabel;
    $("check-go").disabled = false;
    $("check-back-text").textContent = t(standalone ? "cancelButton" : "backButton");
    const input = $("check-input");
    input.value = "";
    input.placeholder = t(pin ? "pinLabel" : "passwordLabel");
    input.setAttribute("aria-label", t(pin ? "pinLabel" : "passwordLabel"));
    input.inputMode = pin ? "numeric" : "text";
    input.maxLength = pin ? 12 : 256;
    input.classList.toggle("pin", pin);
    input.focus();
    $("check-back").onclick = () => {
      cancelled = true;
      input.value = "";
      back();
      resolve(undefined);
    };
    $("check").onsubmit = async (event) => {
      event.preventDefault();
      const typed = input.value;
      if (!typed || cancelled || $("check-go").disabled) return;
      input.value = "";
      $("check-go").disabled = true;
      const answer = await send(typed).catch(() => undefined) ?? { type: "error", code: "failed" };
      if (cancelled || $("check").hidden) return resolve(undefined);
      $("check-go").disabled = false;
      if (answer.code === "wrong_check") {
        $("check-error").textContent =
          answer.left === 1 ? t("wrongCheckLast") : t("wrongCheck", String(answer.left));
        return input.focus();
      }
      resolve(answer);
    };
  });
}
