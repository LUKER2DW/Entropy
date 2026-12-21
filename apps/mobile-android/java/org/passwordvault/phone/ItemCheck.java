// SPDX-License-Identifier: GPL-3.0-or-later
package org.passwordvault.phone;

import android.app.Activity;
import android.app.AlertDialog;
import android.text.Editable;
import android.text.InputFilter;
import android.text.InputType;
import android.view.Gravity;
import android.view.View;
import android.view.inputmethod.EditorInfo;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.function.Consumer;

/** A one-request item check inside the guarded autofill activity. The PIN
 * uses a private keypad. An item password never becomes an immutable String. */
final class ItemCheck {
    private final byte[] digits = new byte[12];
    private int length;
    private final EditText password;
    private final TextView dots;
    private final AlertDialog dialog;

    ItemCheck(Activity activity, boolean pin, String recipient, boolean wrong,
            Consumer<byte[]> answer, Runnable cancel) {
        LinearLayout body = new LinearLayout(activity);
        body.setOrientation(LinearLayout.VERTICAL);
        int margin = (int) (20 * activity.getResources().getDisplayMetrics().density);
        body.setPadding(margin, 0, margin, 0);
        body.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS);
        body.setSaveFromParentEnabled(false);
        // Keep the recipient visible after a wrong answer. The keypad can
        // scroll in landscape and when larger system text is enabled.
        ScrollView scroll = new ScrollView(activity);
        scroll.setSaveEnabled(false);
        scroll.addView(body);
        TextView destination = new TextView(activity);
        destination.setText(recipient);
        destination.setPadding(0, margin / 2, 0, margin / 4);
        body.addView(destination);
        if (wrong) {
            TextView error = new TextView(activity);
            error.setText(R.string.autofill_wrong);
            error.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
            body.addView(error);
        }
        if (pin) {
            password = null;
            dots = new TextView(activity);
            dots.setGravity(Gravity.CENTER);
            dots.setTextSize(22);
            dots.setPadding(0, margin / 2, 0, margin / 2);
            body.addView(dots);
            for (int row = 0; row < 4; row++) {
                LinearLayout line = new LinearLayout(activity);
                for (int column = 0; column < 3; column++) {
                    int value = row * 3 + column + 1;
                    Button key = new Button(activity);
                    key.setFilterTouchesWhenObscured(true);
                    key.setText(value == 12 ? "⌫" : Integer.toString(value == 11 ? 0 : value));
                    if (value == 10) key.setVisibility(View.INVISIBLE);
                    if (value == 12) key.setContentDescription(activity.getString(R.string.autofill_backspace));
                    key.setOnClickListener(v -> digit(value));
                    line.addView(key, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1));
                }
                body.addView(line);
            }
        } else {
            dots = null;
            password = new EditText(activity);
            password.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD
                    | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
            password.setImeOptions(EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING
                    | EditorInfo.IME_FLAG_NO_EXTRACT_UI | EditorInfo.IME_ACTION_DONE);
            password.setSingleLine(true);
            password.setLongClickable(false);
            password.setTextIsSelectable(false);
            password.setFilterTouchesWhenObscured(true);
            password.setSaveEnabled(false);
            password.setFilters(new InputFilter[]{new InputFilter.LengthFilter(1024)});
            body.addView(password);
        }
        dialog = new AlertDialog.Builder(activity)
                .setTitle(pin ? R.string.autofill_item_pin : R.string.autofill_item_password)
                .setView(scroll)
                .setPositiveButton(R.string.autofill_use, null)
                .setNegativeButton(android.R.string.cancel, (d, w) -> cancel.run())
                .setOnCancelListener(d -> cancel.run())
                .setOnDismissListener(d -> wipe())
                .create();
        Shield.guard(dialog);
        dialog.show();
        Button submit = dialog.getButton(AlertDialog.BUTTON_POSITIVE);
        submit.setFilterTouchesWhenObscured(true);
        submit.setOnClickListener(v -> {
            if (pin ? length < 4 : password.length() == 0) return;
            byte[] input = pin ? Arrays.copyOf(digits, length) : encode(password.getText());
            clear();
            try {
                answer.accept(input);
            } finally {
                Arrays.fill(input, (byte) 0);
            }
        });
        if (pin) submit.setEnabled(false);
        else {
            password.setOnEditorActionListener((v, action, event) ->
                    action == EditorInfo.IME_ACTION_DONE && submit.performClick());
            password.requestFocus();
        }
    }

    private void digit(int value) {
        if (value == 12) {
            if (length > 0) digits[--length] = 0;
        } else if (length < digits.length && value != 10) {
            digits[length++] = (byte) ('0' + (value == 11 ? 0 : value));
        }
        dots.setText("••••••••••••".substring(0, length));
        dialog.getButton(AlertDialog.BUTTON_POSITIVE).setEnabled(length >= 4);
    }

    private static byte[] encode(Editable text) {
        char[] chars = new char[text.length()];
        text.getChars(0, chars.length, chars, 0);
        try {
            ByteBuffer buffer = StandardCharsets.UTF_8.encode(CharBuffer.wrap(chars));
            byte[] result = new byte[buffer.remaining()];
            buffer.get(result);
            if (buffer.hasArray()) Arrays.fill(buffer.array(), (byte) 0);
            return result;
        } finally {
            Arrays.fill(chars, '\0');
        }
    }

    private void wipe() {
        Arrays.fill(digits, (byte) 0);
        length = 0;
        if (password != null) password.getText().clear();
        if (dots != null) dots.setText("");
    }

    void clear() {
        wipe();
        dialog.dismiss();
    }
}
