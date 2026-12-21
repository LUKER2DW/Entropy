// SPDX-License-Identifier: GPL-3.0-or-later
package org.passwordvault.phone;

import android.app.Activity;
import android.app.AlertDialog;
import android.app.assist.AssistStructure;
import android.content.Intent;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.service.autofill.Dataset;
import android.view.autofill.AutofillId;
import android.view.autofill.AutofillManager;
import android.view.autofill.AutofillValue;
import android.widget.Toast;
import java.util.Arrays;
import java.util.Objects;
import java.util.function.Consumer;

/**
 * What runs when an autofill offer is chosen: a screen of its own, with nothing on it but the
 * system's prompts. Every fill is confirmed first, with a fingerprint or the phone's own lock.
 *
 * What it answers goes to the app that started it, so that has to be the app the offer was made
 * for; who it is ({@link Place}) is worked out again here, its certificate included, and the
 * login is only one that belongs there.
 *
 * - One login of the open vault ({@link #ITEM}): confirmed, then its username and password.
 * - The vault locked: with fingerprint unlock on, a fingerprint opens the vault file here just
 *   long enough to read the logins for this place (several: the person picks one); otherwise
 *   the app opens, to be unlocked first.
 * - A one-time code's field ({@link #CODE}): the same, with the login's current code (made
 *   here, filled, never copied) instead of its username and password.
 */
public class AutofillActivity extends Activity {
    static {
        System.loadLibrary("vault_mobile_android");
    }

    static final String ITEM = "org.passwordvault.phone.ITEM";
    static final String QUICK = "org.passwordvault.phone.QUICK";
    static final String PICK_ACCOUNT = "org.passwordvault.phone.PICK_ACCOUNT";
    static final String USERNAME = "org.passwordvault.phone.USERNAME";
    static final String PASSWORD = "org.passwordvault.phone.PASSWORD";
    static final String CODE = "org.passwordvault.phone.CODE";

    static final String PERSONAL = "org.passwordvault.phone.PERSONAL";
    static final String TARGET = "org.passwordvault.phone.TARGET";

    private AutofillId usernameField;
    private AutofillId passwordField;
    private AutofillId codeField;
    private byte[] vaultSecret;
    private byte[] itemSecret;
    private String personal;
    private Place recipientPlace;
    private String recipientLabel;
    private ItemCheck itemCheck;
    private boolean finished;
    private boolean reading;
    private boolean skipItemKey;
    private boolean pickerActive;
    private boolean websiteConfirmed;
    private boolean rememberApp;
    private final Handler handler = new Handler(Looper.getMainLooper());
    private final Runnable expireChoice = () -> done(null);

    @Override
    protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        Shield.guardAlways(getWindow());
        Autofill.useFolder(getFilesDir().getAbsolutePath());
        Intent intent = getIntent();
        Place place = Place.read(this, intent.getExtras());
        AutofillId target = intent.getParcelableExtra(TARGET);
        personal = intent.getStringExtra(PERSONAL);
        usernameField = intent.getParcelableExtra(USERNAME);
        passwordField = intent.getParcelableExtra(PASSWORD);
        codeField = intent.getParcelableExtra(CODE);
        Fields fields = requestedFields(place, target);
        String recipient = fields == null ? null : Autofill.recipient(place);
        if (recipient == null || !sameFields(fields, personal)) {
            done(null);
            return;
        }
        String item = intent.getStringExtra(ITEM);
        recipientPlace = place;
        recipientLabel = place.shown(recipient);
        boolean quick = intent.getBooleanExtra(QUICK, false) || !Passkeys.vaultOpen();
        boolean picker = intent.getBooleanExtra(PICK_ACCOUNT, false) || item == null || item.startsWith("protected:");
        Runnable confirmed = () -> {
            if (!current()) return;
            pickerActive = true;
            handler.postDelayed(expireChoice, 60_000);
            if (picker) loadChoices(item, false);
            else select(item);
        };
        if (quick) {
            unlockForFill(resource("autofill_title"), recipientLabel, resource("autofill_cancel"), secret -> {
                vaultSecret = secret.clone();
                confirmed.run();
            });
            return;
        }
        // When the protected offer has its own hardware enrollment, one
        // CryptoObject prompt both confirms the user and releases the item key.
        if (item != null && item.startsWith("protected:")) {
            String[] parts = item.split(":", -1);
            if (parts.length != 3) { done(null); return; }
            if (encrypted(parts[1]) && openItemKey(parts[2], confirmed, () -> {
                skipItemKey = true;
                confirm(confirmed);
            })) return;
        }
        confirm(confirmed);
    }

    private String resource(String name) { return Autofill.word(this, name); }
    private String home() { return getFilesDir().getAbsolutePath(); }

    private boolean current() {
        if (finished || isFinishing() || isDestroyed()) return false;
        Place current = Place.read(this, getIntent().getExtras());
        Fields fields = requestedFields(current, getIntent().getParcelableExtra(TARGET));
        if (fields != null && recipientPlace.same(current) && sameFields(fields, personal)
                && Autofill.recipient(current) != null) return true;
        done(null);
        return false;
    }

    private void confirm(Runnable ready) {
        Biometrics.confirm(this, resource("autofill_title"), recipientLabel, resource("autofill_cancel"), (ok, error) -> {
            if (!current()) return;
            if (ok == null) refuse(error);
            else ready.run();
        });
    }

    private static boolean encrypted(String method) {
        return "pin".equals(method) || "password".equals(method);
    }

    private boolean openItemKey(String vaultId, Runnable ready, Runnable fallback) {
        byte[] sealed = Autofill.itemHardware(home(), vaultId);
        if (sealed == null || !Biometrics.available(this)) return false;
        Biometrics.open(this, vaultId + ".item-lock", sealed, resource("autofill_item_title"),
                recipientLabel, resource("autofill_cancel"), (secret, error) -> {
                    try {
                        if (!current()) return;
                        if (secret == null) {
                            if (error == null || error.isEmpty()) done(null);
                            else fallback.run();
                            return;
                        }
                        itemSecret = secret.clone();
                        ready.run();
                    } finally {
                        if (secret != null) Arrays.fill(secret, (byte) 0);
                    }
                });
        return true;
    }

    /** Reading a locked vault or waiting for the running app must not stall
     * Android's UI, including the timer that ends an abandoned selection. */
    private void loadChoices(String group, boolean website) {
        if (reading || !pickerActive || !current()) return;
        reading = true;
        byte[] key = vaultSecret == null ? null : vaultSecret.clone();
        String folder = home();
        new Thread(() -> {
            String[] rows;
            try {
                rows = website ? Autofill.website(recipientPlace, folder, key)
                        : Autofill.privateChoices(recipientPlace, folder, key, personal, codeField != null);
            } finally {
                if (key != null) Arrays.fill(key, (byte) 0);
            }
            runOnUiThread(() -> {
                reading = false;
                if (!pickerActive || !current()) {
                    if (rows != null) Arrays.fill(rows, null);
                    return;
                }
                if (rows == null || rows.length % 3 != 0) {
                    Toast.makeText(this, resource("autofill_changed"), Toast.LENGTH_LONG).show();
                    done(null);
                } else if (website) selectWebsite(recipientPlace, rows);
                else pickAccount(group, rows);
            });
        }, "autofill-choices").start();
    }

    private void pickAccount(String group, String[] matches) {
        if (group != null && group.startsWith("protected:")) {
            String prefix = group.substring("protected:".length()) + ":";
            java.util.ArrayList<String> selected = new java.util.ArrayList<>();
            for (int i = 0; i + 2 < matches.length; i += 3) {
                if (!matches[i].startsWith(prefix)) continue;
                selected.add(matches[i]);
                selected.add(matches[i + 1]);
                selected.add(matches[i + 2]);
            }
            chooseLogin(selected.toArray(new String[0]));
        } else if (matches.length == 0 && personal == null && codeField == null && !recipientPlace.browser) {
            loadChoices(null, true);
        } else {
            chooseLogin(matches);
        }
    }

    private void select(String choice) {
        if (!pickerActive || !current()) return;
        String[] parts = choice.split(":", 4);
        if (parts.length == 4 && encrypted(parts[0]) && itemSecret == null) {
            Runnable typed = () -> askItemCheck(choice, false);
            if (!skipItemKey && openItemKey(parts[1], () -> readChoice(choice, null), typed)) return;
            typed.run();
        } else {
            readChoice(choice, null);
        }
    }

    private void askItemCheck(String choice, boolean wrong) {
        if (!pickerActive || !current()) return;
        itemCheck = new ItemCheck(this, choice.startsWith("pin:"), recipientLabel, wrong,
                bytes -> readChoice(choice, bytes), () -> done(null));
    }

    /** Vault reads, Argon2 and the call into a running controller can take
     * time. Keep Android's UI responsive, and discard a late answer. */
    private void readChoice(String choice, byte[] typed) {
        if (reading || !pickerActive || !current()) return;
        reading = true;
        byte[] key = vaultSecret == null ? null : vaultSecret.clone();
        byte[] device = itemSecret == null ? null : itemSecret.clone();
        byte[] check = typed == null ? null : typed.clone();
        String folder = home();
        new Thread(() -> {
            String[] result;
            try {
                result = Autofill.selected(recipientPlace, folder, key, choice, device, check,
                        personal, codeField != null, websiteConfirmed, rememberApp);
            } finally {
                if (key != null) Arrays.fill(key, (byte) 0);
                if (device != null) Arrays.fill(device, (byte) 0);
                if (check != null) Arrays.fill(check, (byte) 0);
            }
            runOnUiThread(() -> {
                reading = false;
                try {
                    if (pickerActive && current()) completeChoice(choice, result);
                } finally {
                    if (result != null) Arrays.fill(result, null);
                }
            });
        }, "autofill-selection").start();
    }

    private void completeChoice(String choice, String[] result) {
        if (result == null || result.length == 0) {
            if (itemSecret != null && encrypted(choice.split(":", 2)[0])) {
                Arrays.fill(itemSecret, (byte) 0);
                itemSecret = null;
                askItemCheck(choice, false);
            } else {
                Toast.makeText(this, resource("autofill_changed"), Toast.LENGTH_LONG).show();
                done(null);
            }
            return;
        }
        if ("wrong".equals(result[0])) { askItemCheck(choice, true); return; }
        if ("wait".equals(result[0]) && result.length == 2) {
            Toast.makeText(this, getString(R.string.autofill_wait, result[1]), Toast.LENGTH_LONG).show();
            done(null);
            return;
        }
        if ("locked".equals(result[0])) {
            Toast.makeText(this, resource("autofill_too_many"), Toast.LENGTH_LONG).show();
            done(null);
            return;
        }
        if (!"ok".equals(result[0])) { done(null); return; }
        if (personal != null && result.length == 2) fillPersonal(result[1]);
        else if (codeField != null && result.length == 2) code(result[1]);
        else if (result.length == 3) fill(result[1], result[2]);
        else done(null);
    }

    private void showSheet(AlertDialog.Builder builder) {
        AlertDialog dialog = builder.setOnCancelListener(d -> done(null)).create();
        Shield.guard(dialog);
        dialog.show();
        android.view.Window window = dialog.getWindow();
        if (window != null) {
            window.setGravity(android.view.Gravity.BOTTOM);
            window.setLayout(android.view.ViewGroup.LayoutParams.MATCH_PARENT, android.view.ViewGroup.LayoutParams.WRAP_CONTENT);
            window.setSoftInputMode(android.view.WindowManager.LayoutParams.SOFT_INPUT_STATE_ALWAYS_HIDDEN);
        }
    }

    private void selectWebsite(Place place, String[] choices) {
        if (choices.length < 3) {
            Toast.makeText(this, resource("autofill_nothing"), Toast.LENGTH_SHORT).show();
            done(null);
            return;
        }
        String[] rows = new String[choices.length / 3];
        for (int i = 0; i < rows.length; i++) {
            String user = choices[3*i + 2];
            rows[i] = choices[3*i + 1] + (user.isEmpty() ? "" : "\n" + user);
        }
        showSheet(new AlertDialog.Builder(this).setTitle(resource("autofill_select_password"))
                .setItems(rows, (dialog, which) -> confirmWebsite(place, choices[3*which], choices[3*which+1])));
    }

    private void confirmWebsite(Place place, String choice, String website) {
        int prompt = getResources().getIdentifier("autofill_confirm_website", "string", getPackageName());
        android.widget.CheckBox remember = new android.widget.CheckBox(this);
        remember.setText(resource("autofill_remember_app"));
        AlertDialog.Builder builder = new AlertDialog.Builder(this).setMessage(getString(prompt, website, place.app))
                .setNegativeButton(android.R.string.cancel, (d, w) -> done(null))
                .setPositiveButton(resource("autofill_use"), (d, w) -> {
                    Place current = Place.read(this, getIntent().getExtras());
                    AutofillId target = getIntent().getParcelableExtra(TARGET);
                    Fields fields = requestedFields(current, target);
                    if (!pickerActive || fields == null || !place.same(current) || !sameFields(fields, null)) {
                        done(null);
                        return;
                    }
                    websiteConfirmed = true;
                    rememberApp = vaultSecret == null && remember.isChecked();
                    select(choice);
                });
        if (vaultSecret == null) builder.setView(remember);
        AlertDialog dialog = builder.setOnCancelListener(d -> done(null)).create();
        Shield.guard(dialog);
        dialog.show();
    }

    /** Open just for this request with the existing device-bound quick unlock. */
    private void unlockForFill(String title, String shown, String cancel, Consumer<byte[]> answer) {
        String home = getFilesDir().getAbsolutePath();
        String vault = Autofill.lockedVault(home);
        byte[] sealed = vault == null ? null : Autofill.lockedSealed(home);
        if (sealed == null || !Biometrics.available(this)) {
            openApp();
            return;
        }
        Biometrics.open(this, vault, sealed, title, shown, cancel, (secret, error) -> {
            if (secret == null) {
                refuse(error);
                return;
            }
            try {
                if (!isFinishing() && !isDestroyed()) answer.accept(secret);
            } finally {
                Arrays.fill(secret, (byte) 0);
            }
        });
    }

    /** Bind the selected offer to the exact fields and recipient in Android's request. */
    private Fields requestedFields(Place place, AutofillId target) {
        AssistStructure structure = getIntent().getParcelableExtra(AutofillManager.EXTRA_ASSIST_STRUCTURE);
        if (place == null || !place.app.equals(getCallingPackage())
                || structure == null || structure.getActivityComponent() == null
                || !place.app.equals(structure.getActivityComponent().getPackageName())) return null;
        Fields fields = Fields.find(structure, target);
        return fields != null && !fields.framedByAnotherSite()
                && place.same(Place.of(this, place.app, fields)) ? fields : null;
    }

    private boolean sameFields(Fields fields, String personal) {
        if (personal != null) return personal.equals(fields.personalField) && fields.asksForPersonal();
        if (codeField != null) return codeField.equals(fields.code) && fields.asksForCode();
        // An email-only field can have both a login and a contact offer.
        return !fields.asksForCode() && (!fields.asksForPersonal() || "email".equals(fields.personalField))
                && Objects.equals(usernameField, fields.username) && Objects.equals(passwordField, fields.password);
    }

    private void fillPersonal(String selected) {
        Fields fields = requestedFields(recipientPlace, getIntent().getParcelableExtra(TARGET));
        AutofillValue value = fields != null && sameFields(fields, personal) ? personalValue(fields, selected) : null;
        if (value == null) {
            done(null);
            return;
        }
        Dataset.Builder dataset = new Dataset.Builder();
        dataset.setValue(fields.focusedField, value, Autofill.row(this, Autofill.word(this, "autofill_title"), null));
        done(dataset.build());
    }

    private static AutofillValue personalValue(Fields fields, String value) {
        if ("card_expiry".equals(fields.personalField) && value.matches("[0-9]{2}/[0-9]{2}")) {
            if ("month".equalsIgnoreCase(fields.personalHtmlType)
                    && fields.personalType == android.view.View.AUTOFILL_TYPE_TEXT) {
                return AutofillValue.forText("20" + value.substring(3) + "-" + value.substring(0, 2));
            }
            if (fields.personalType == android.view.View.AUTOFILL_TYPE_DATE) {
                value = "20" + value.substring(3) + "-" + value.substring(0, 2) + "-01";
            }
        }
        if (fields.personalType == android.view.View.AUTOFILL_TYPE_DATE) {
            try {
                java.time.LocalDate day = java.time.LocalDate.parse(value);
                return AutofillValue.forDate(day.atStartOfDay(java.time.ZoneId.systemDefault()).toInstant().toEpochMilli());
            } catch (java.time.DateTimeException invalid) {
                return null;
            }
        }
        if (fields.personalType == android.view.View.AUTOFILL_TYPE_LIST) {
            if (fields.personalOptions == null) return null;
            String translated = value;
            if ("account_type".equals(fields.personalField)) {
                switch (value) {
                    case "Checking": translated = "Corrente"; break;
                    case "Savings": translated = "Poupança"; break;
                    case "Payment": translated = "Pagamento"; break;
                    case "Salary": translated = "Salário"; break;
                }
            }
            for (int i = 0; i < fields.personalOptions.length; i++) {
                String option = String.valueOf(fields.personalOptions[i]).trim();
                if (value.equalsIgnoreCase(option) || translated.equalsIgnoreCase(option)
                        || ("bank_code".equals(fields.personalField) && option.startsWith(value + " "))
                        || ("card_month".equals(fields.personalField) && value.matches("0[1-9]") && option.equals(value.substring(1)))) {
                    return AutofillValue.forList(i);
                }
            }
            return null;
        }
        return AutofillValue.forText(value);
    }

    /** The selected login's one-time code from the open or quick-unlocked vault. */
    private void code(String code) {
        Place current = Place.read(this, getIntent().getExtras());
        if (current == null || !current.app.equals(getCallingPackage())
                || Autofill.recipient(current) == null || code.isEmpty()) {
            done(null);
            return;
        }
        Dataset.Builder dataset = new Dataset.Builder();
        android.widget.RemoteViews row = Autofill.row(this, Autofill.word(this, "autofill_code_detail"), null);
        dataset.setValue(codeField, AutofillValue.forText(code), row);
        done(dataset.build());
    }

    /** Several logins for this place: the person picks one. */
    private void chooseLogin(String[] entries) {
        int count = entries.length / 3;
        if (count == 0) {
            Toast.makeText(this, Autofill.word(this, "autofill_nothing"), Toast.LENGTH_LONG).show();
            done(null);
            return;
        }
        if (count == 1) {
            select(entries[0]);
            return;
        }
        String[] names = new String[count];
        for (int i = 0; i < count; i++) {
            String user = entries[i * 3 + 2];
            String title = entries[i * 3 + 1];
            names[i] = user.isEmpty() ? title : title.isEmpty() || title.equals(user) ? user : user + " · " + title;
        }
        AlertDialog dialog = new AlertDialog.Builder(this)
                .setTitle(Autofill.word(this, "autofill_choose_account"))
                .setItems(names, (shown, which) -> select(entries[which * 3]))
                .setOnCancelListener(shown -> done(null))
                .create();
        // The usernames and titles: out of screenshots, and no overlay over the list.
        Shield.guard(dialog);
        dialog.show();
    }

    private void fill(String username, String password) {
        // The biometric prompt or account picker may have outlived the original caller.
        Place current = Place.read(this, getIntent().getExtras());
        Fields fields = requestedFields(current, getIntent().getParcelableExtra(TARGET));
        if (fields == null || !sameFields(fields, null) || Autofill.recipient(current) == null) {
            done(null);
            return;
        }
        Dataset.Builder dataset = new Dataset.Builder();
        boolean any = false;
        android.widget.RemoteViews row = Autofill.row(this, username.isEmpty() ? "•••" : username, null);
        if (fields.registryNumber != null && fields.registryDigit != null && !username.isEmpty()) {
            String[] parts = StudentLogin.split(username);
            if (parts != null) {
                username = parts[0];
                dataset.setValue(fields.registryDigit, AutofillValue.forText(parts[1]), row);
                if (fields.registryState != null && fields.registryStates != null) {
                    for (int i = 0; i < fields.registryStates.length; i++) {
                        if (parts[2].equalsIgnoreCase(String.valueOf(fields.registryStates[i]))) {
                            dataset.setValue(fields.registryState, AutofillValue.forList(i), row);
                            break;
                        }
                    }
                }
            }
        }
        if (usernameField != null && !username.isEmpty()) {
            dataset.setValue(usernameField, AutofillValue.forText(username), row);
            any = true;
        }
        if (passwordField != null && !password.isEmpty()) {
            dataset.setValue(passwordField, AutofillValue.forText(password), row);
            any = true;
        }
        done(any ? dataset.build() : null);
    }

    private void done(Dataset dataset) {
        if (finished) return;
        finished = true;
        clearChoice();
        if (dataset == null) {
            setResult(RESULT_CANCELED);
        } else {
            Intent data = new Intent();
            data.putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, dataset);
            // Android otherwise replaces the original offer with the decoded dataset.
            data.putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT_EPHEMERAL_DATASET, true);
            setResult(RESULT_OK, data);
        }
        finish();
    }

    @Override
    protected void onStop() {
        super.onStop();
        if (vaultSecret != null || itemSecret != null || pickerActive) done(null);
    }

    @Override
    protected void onDestroy() {
        clearChoice();
        super.onDestroy();
    }

    private void clearChoice() {
        pickerActive = false;
        handler.removeCallbacks(expireChoice);
        if (itemCheck != null) {
            itemCheck.clear();
            itemCheck = null;
        }
        if (itemSecret != null) {
            Arrays.fill(itemSecret, (byte) 0);
            itemSecret = null;
        }
        if (vaultSecret != null) {
            Arrays.fill(vaultSecret, (byte) 0);
            vaultSecret = null;
        }
    }

    /** The prompt was cancelled (nothing to say) or couldn't run (the reason, briefly). */
    private void refuse(String error) {
        if ("no_lock".equals(error)) {
            Toast.makeText(this, Autofill.word(this, "autofill_no_lock"), Toast.LENGTH_LONG).show();
        } else if (error != null && !error.isEmpty() && !"invalidated".equals(error)) {
            Toast.makeText(this, error, Toast.LENGTH_LONG).show();
        } else if ("invalidated".equals(error)) {
            Toast.makeText(this, Autofill.word(this, "autofill_open_app"), Toast.LENGTH_LONG).show();
        }
        done(null);
    }

    /** The vault has to be unlocked in the app first (or its master password is due). */
    private void openApp() {
        Toast.makeText(this, Autofill.word(this, "autofill_open_app"), Toast.LENGTH_LONG).show();
        startActivity(new Intent(this, VaultActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        done(null);
    }
}
