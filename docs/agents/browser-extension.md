# `crates/browser` (vault-browser) and `apps/extension/`

<!-- Moved verbatim from AGENTS.md (2026-11-30). AGENTS.md links here; keep this file current. -->


The extension holds no secrets. Entropy is the user-visible name. Keep the native host ID and extension keys stable on upgrades. `popup/asks.js` maps the device-check labels to Linux
wording for the Linux account check and TPM PIN, both outside the browser. The existing protocol still calls
device verification `hello`. `origin.rs` decides which saved website belongs to which page
(exact scheme, host and port; HTTPS, plus explicit local HTTP password fills in the verified
toolbar) and which site a page may use passkeys for,
`lookalike.rs` which saved site a page only looks like (from the vault's own sites, offline)
and how a host is shown (punycode when it mixes scripts), `kit.rs` the emergency kit's keys
recognised in what a page sends, `rules.rs` the person's rules per site (never save, no card,
never fill, no passkeys, the payment frames allowed; kept in the device state),
`agents.rs` the AI agents' messages (`vault-mcp` to the app: connecting, sign-ins approved in
the app, answers with no field for a secret), `resources.rs` where a site changes its password and its password rules (the pinned
`password-manager-resources` lists in `data/`, MIT), `protocol.rs` is the JSON it exchanges with the
app (and the oldest extension the app answers, `MIN_EXTENSION_VERSION`: every sealed request
names the extension's version), `pairing.rs` is the connection key and the sealing of every
request and answer, `service.rs` answers
from an open vault (with the item lock as a `Gate` and an optional item stamp for login and code selections),
`locked.rs` handles the Windows locked-fill index and hides whole-item account details,
`window.rs` the token that opens the extension's window
for the person (Windows Hello or the item lock's answer first), `host.rs` is the native host's relay
between the browser and the app's Windows pipe or Linux socket (`browser_link::native`),
run by the desktop app's own executable when a browser
starts it with the extension's origin (`apps/desktop/src/main.rs`). In `apps/extension/`,
`manifest.json` is the Chromium browsers' manifest and `manifest.firefox.json` Firefox's (the app
writes each into a folder of its own), `popup.js` is the extension's window (its views and their
rules in `popup/`; `popup/window.js` and `window-worker.js` its verify view and token,
`popup/guard.js` routes device-confirmed login and code fills to `background.js`
for completion on the original document after popup focus loss. It can also finish
a typed item check for a specific field without claiming toolbar access.
`popup/prefs.js` reports persisted settings and calls `app.js`'s `applySaving`
for the browser's password-saving preference), `link.js`
its per-vault connection keys (agreed with the app by ECDH), pending key, and message sealing, and
`fill.js` the functions injected to type a login or code into a page (`fillChange`: an agent's
change of password into a change form). Login fill gives explicit autocomplete roles priority
and chooses a local group around a loose field. `card-fill.js` and `cards.js` handle payment
fields and the cards typed into them (another site's frames only once approved).
`signals.js` handles a site's WebAuthn Signal API calls. `content.js` and `fields.js` handle
focus, capture and warnings. Password capture waits for a native submit after the person's
action in that form. Script-controlled sign-in buttons or Enter in loose fields use the local
group. Marked usernames take precedence over email, and marked new-password confirmations
must match. `kit.js` blocks the emergency kit's keys in every page (every frame, at
`document_start`). `agent.js` tracks
whether an AI agent or a program drives the browser (then nothing is shown in pages),
`agent-jobs.js` the sign-ins an agent asked for and the person approved in the app (picked up
while the person says an agent uses the browser, filled into the site's own tab, and sent
only through a form whose destinations are on its approved HTTPS origin; Save and Update
requests use desktop offers with a compatible app, and the normal browser flow keeps
its own tab offers. With the MCP add-on on, `stage_agent_save` sends a submitted login to
the desktop for review. A `generate` job fills approved new-password fields for the
origin and leaves submission to the person. The worker tracks the job, tab and origin to
clear its own fills when the session ends or changes),
`inline.html`/`inline.js` the frame shown under a field (including HTTP and
certificate review with a manual toolbar fallback), `background.js`
the worker between them and the app, `generator.js` the
reading of a site's password rules, `app.js` the native messaging calls and active-vault
discovery through sealed status requests and bounded read-only list refreshes
during a certificate check, `update.js` the
extension reloading itself into the newer version the app wrote into its folder. Passkeys:
`passkeys-page.js` (in the page's own world, in front of `navigator.credentials`), `passkeys.js`
(the relay, which tells the content script when a conditional request starts or ends),
`passkey-worker.js` (validates the request, ties conditional choices to the field offer,
and routes explicit prompts to the card or the requesting tab's toolbar popup),
`inline.js` (the verified card for passkey choices, centered at the top for explicit requests)
and `passkey.html`/`passkey.js` (the toolbar popup for typed checks and browsers without
verified frame visibility). See
[apps/extension/README.md](../../apps/extension/README.md). Tests: `cargo test -p vault-browser` and
`node --test apps/extension/test/*.test.mjs`.

Rules for this part: UI in a page only as the extension's own frame (`inline.html`, at the
session's address `chrome.runtime.getURL` gives), never as page DOM, and every click there goes
through the visibility check; nothing in pages while an agent drives the browser, and an agent's sign-ins only as the app
approved them (`agents.rs`, `agent-jobs.js`); no new permission without
a threat-model note; passwords are made, copied and decided on by the app, not the extension;
the extension stays free of packages and build steps.

Keep each multi-step operation tied to the connection where it began. Discovery only sends
sealed status requests. If a fill, save, passkey or agent operation is refused after a vault
switch, the extension never resends it using another connection.
