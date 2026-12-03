// SPDX-License-Identifier: GPL-3.0-or-later
package org.passwordvault.phone;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;

/**
 * What the checks while the app is closed tell ({@link Background}): saved passwords found in
 * new leaks, and a new version of the app. Each kind has a channel of its own, which the person
 * can silence in Android's settings: leaks with sound, updates quiet. The words come from the
 * app's resources (English and Portuguese) and never name a login, a site or a vault; on a
 * locked screen only a generic line shows. A tap opens the app, through an explicit, immutable
 * intent. Told once per finding, and cleared when the app comes on screen.
 */
final class Notices {
    private static final String LEAKS = "leaks";
    private static final String UPDATES = "updates";
    private static final int LEAK_NOTICE = 1;
    private static final int UPDATE_NOTICE = 2;

    private Notices() {}

    /** The two channels (made once; Android keeps the person's choices for them). */
    static void channels(Context context) {
        NotificationManager manager = context.getSystemService(NotificationManager.class);
        if (manager == null) {
            return;
        }
        NotificationChannel leaks = new NotificationChannel(LEAKS,
                context.getString(R.string.notify_channel_leaks), NotificationManager.IMPORTANCE_DEFAULT);
        leaks.setDescription(context.getString(R.string.notify_channel_leaks_detail));
        leaks.setLockscreenVisibility(Notification.VISIBILITY_PRIVATE);
        NotificationChannel updates = new NotificationChannel(UPDATES,
                context.getString(R.string.notify_channel_updates), NotificationManager.IMPORTANCE_LOW);
        updates.setDescription(context.getString(R.string.notify_channel_updates_detail));
        updates.setLockscreenVisibility(Notification.VISIBILITY_PRIVATE);
        manager.createNotificationChannel(leaks);
        manager.createNotificationChannel(updates);
    }

    /** {@code count} saved passwords were found in new leaks since the app was last opened. */
    static void leaks(Context context, int count) {
        String title = context.getResources().getQuantityString(R.plurals.notify_leaks_title, count, count);
        post(context, LEAKS, LEAK_NOTICE, title, context.getString(R.string.notify_leaks_text));
    }

    /** Version {@code version} of the app is out. */
    static void update(Context context, String version) {
        post(context, UPDATES, UPDATE_NOTICE, context.getString(R.string.notify_update_title, version),
                context.getString(R.string.notify_update_text));
    }

    /** Whether Android lets the app show notifications. */
    static boolean allowed(Context context) {
        NotificationManager manager = context.getSystemService(NotificationManager.class);
        return manager != null && manager.areNotificationsEnabled();
    }

    /** The app came on screen: what was told is seen. */
    static void clear(Context context) {
        NotificationManager manager = context.getSystemService(NotificationManager.class);
        if (manager != null) {
            manager.cancelAll();
        }
    }

    private static void post(Context context, String channel, int id, String title, String text) {
        NotificationManager manager = context.getSystemService(NotificationManager.class);
        if (manager == null || !manager.areNotificationsEnabled()) {
            return;
        }
        channels(context);
        Intent intent = new Intent(context, VaultActivity.class)
                .setAction(Intent.ACTION_MAIN)
                .addCategory(Intent.CATEGORY_LAUNCHER)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        PendingIntent open = PendingIntent.getActivity(context, id, intent,
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        Notification shown = new Notification.Builder(context, channel)
                .setSmallIcon(R.drawable.notify)
                .setContentTitle(context.getString(R.string.notify_public))
                .build();
        Notification notice = new Notification.Builder(context, channel)
                .setSmallIcon(R.drawable.notify)
                .setContentTitle(title)
                .setContentText(text)
                .setStyle(new Notification.BigTextStyle().bigText(text))
                .setContentIntent(open)
                .setAutoCancel(true)
                .setVisibility(Notification.VISIBILITY_PRIVATE)
                .setPublicVersion(shown)
                .build();
        manager.notify(id, notice);
    }
}
