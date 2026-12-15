// SPDX-License-Identifier: GPL-3.0-or-later
package org.passwordvault.phone;

import android.app.job.JobInfo;
import android.app.job.JobParameters;
import android.app.job.JobScheduler;
import android.app.job.JobService;
import android.content.ComponentName;
import android.content.Context;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.Key;
import java.security.KeyStore;
import java.util.Arrays;
import java.util.Enumeration;
import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * The checks while the app is closed (docs/MOBILE.md, "Notifications"): one periodic job of
 * Android's job scheduler, about hourly, with a network and the battery not low, kept across
 * restarts. No foreground service, no push, nothing that stays on screen. Each run asks the
 * native library (apps/mobile-android/src/background.rs) what the person turned on and what to
 * tell, and posts that through {@link Notices}. It never opens the vault, syncs or installs.
 *
 * The closed-app leak watch of each vault ({@code closed-<vault id>.bin}, made by the app while
 * the vault is open, vault_platform::closed_watch) is sealed here with AES-256-GCM under a key of
 * the Android Keystore of its own ({@code closed-watch-<vault id>}, StrongBox when the phone has
 * one), which works only while the phone is unlocked and needs no person (the job has none to
 * ask): a run while the phone is locked leaves it for a later one. The file is bound to its
 * vault (the vault id is the additional data). Deleting it deletes its key too, so a copy taken
 * earlier stays unreadable. The app's writes and the job's go through one lock, and a run that
 * read an older file than the one there now drops its result: the app's copy wins.
 */
public class Background extends JobService {
    private static final int JOB = 1;
    private static final long EVERY = 60 * 60 * 1000L;
    private static final String KEY_PREFIX = "closed-watch-";
    private static final String FILE_PREFIX = "closed-";
    private static final String FILE_SUFFIX = ".bin";
    private static final String STORE = "AndroidKeyStore";
    private static final byte VERSION = 1;
    private static final int IV = 12;
    private static final Object FILES = new Object();

    static {
        System.loadLibrary("vault_mobile_android");
    }

    private volatile Thread worker;

    /** Starts the job (left as it is when it is there already: its hour keeps running), or stops it. */
    static void schedule(Context context, boolean on) {
        JobScheduler jobs = context.getSystemService(JobScheduler.class);
        if (jobs == null) {
            return;
        }
        if (!on) {
            jobs.cancel(JOB);
            return;
        }
        Notices.channels(context);
        if (jobs.getPendingJob(JOB) != null) {
            return;
        }
        JobInfo job = new JobInfo.Builder(JOB, new ComponentName(context, Background.class))
                .setPeriodic(EVERY)
                .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                .setRequiresBatteryNotLow(true)
                .setPersisted(true)
                .build();
        jobs.schedule(job);
    }

    @Override
    public boolean onStartJob(JobParameters params) {
        Context context = getApplicationContext();
        Thread thread = new Thread(() -> {
            try {
                run(context);
            } catch (Throwable ignored) {
                // The next run tries again.
            } finally {
                jobFinished(params, false);
            }
        }, "vault-background");
        worker = thread;
        thread.start();
        return true;
    }

    @Override
    public boolean onStopJob(JobParameters params) {
        Thread thread = worker;
        if (thread != null) {
            thread.interrupt();
        }
        return false;
    }

    private static void run(Context context) {
        String home = context.getFilesDir().getAbsolutePath();
        int wanted = wanted(home);
        if (wanted == 0) {
            schedule(context, false);
        }
        if ((wanted & 1) != 0) {
            String installed = installedVersion(context);
            String version = installed == null ? null : checkUpdate(home, installed);
            if (version != null) {
                Notices.update(context, version);
            }
        }
        if ((wanted & 2) == 0) {
            forgetAll(context);
            return;
        }
        File[] files = context.getFilesDir().listFiles(
                (dir, name) -> name.startsWith(FILE_PREFIX) && name.endsWith(FILE_SUFFIX));
        if (files == null) {
            return;
        }
        for (File file : files) {
            if (Thread.currentThread().isInterrupted()) {
                return;
            }
            String name = file.getName();
            String vaultId = name.substring(FILE_PREFIX.length(), name.length() - FILE_SUFFIX.length());
            if (isVaultId(vaultId)) {
                watch(context, home, vaultId, file);
            }
        }
    }

    /** One run of a vault's closed-app leak watch. */
    private static void watch(Context context, String home, String vaultId, File file) {
        byte[] sealed;
        synchronized (FILES) {
            sealed = read(file);
        }
        if (sealed == null) {
            return;
        }
        byte[] plain;
        try {
            plain = open(vaultId, sealed);
        } catch (AEADBadTagException | IllegalStateException e) {
            // Damaged, another vault's, or its key is gone: it can never be read again.
            forget(context, vaultId);
            return;
        } catch (Exception e) {
            // Most likely the phone is locked: the key works only while it is unlocked.
            return;
        }
        try {
            int answer = checkLeaks(home, plain);
            if (answer < 0) {
                forget(context, vaultId);
                return;
            }
            if (answer == 0) {
                return;
            }
            byte[] resealed = seal(vaultId, plain);
            synchronized (FILES) {
                if (Arrays.equals(read(file), sealed)) {
                    write(file, resealed);
                }
            }
            if (answer > 1) {
                Notices.leaks(context, answer - 1);
            }
        } catch (Exception e) {
            // Kept as it was; the next run tries again.
        } finally {
            Arrays.fill(plain, (byte) 0);
        }
    }

    // ---- what the app asks (VaultActivity, while the vault is open) ----

    /**
     * Seals and keeps a vault's closed-app leak watch ({@code plain} is wiped), or deletes it
     * and its key when {@code plain} is null. False when the phone can't keep it as it should
     * (no key tied to an unlocked phone): nothing is kept then.
     */
    static boolean keep(Context context, String vaultId, byte[] plain) {
        if (!isVaultId(vaultId)) {
            wipe(plain);
            return false;
        }
        if (plain == null) {
            forget(context, vaultId);
            return true;
        }
        try {
            byte[] sealed = seal(vaultId, plain);
            synchronized (FILES) {
                return write(fileOf(context, vaultId), sealed);
            }
        } catch (Exception e) {
            forget(context, vaultId);
            return false;
        } finally {
            wipe(plain);
        }
    }

    /** Deletes every vault's closed-app leak watch and its key. */
    static void forgetAll(Context context) {
        File[] files = context.getFilesDir().listFiles(
                (dir, name) -> name.startsWith(FILE_PREFIX) && name.endsWith(FILE_SUFFIX));
        synchronized (FILES) {
            if (files != null) {
                for (File file : files) {
                    file.delete();
                }
            }
            try {
                KeyStore store = keyStore();
                Enumeration<String> aliases = store.aliases();
                while (aliases.hasMoreElements()) {
                    String alias = aliases.nextElement();
                    if (alias.startsWith(KEY_PREFIX)) {
                        store.deleteEntry(alias);
                    }
                }
            } catch (Exception ignored) {
                // No key store: no keys.
            }
        }
    }

    private static void forget(Context context, String vaultId) {
        synchronized (FILES) {
            fileOf(context, vaultId).delete();
            try {
                keyStore().deleteEntry(KEY_PREFIX + vaultId);
            } catch (Exception ignored) {
                // Gone already.
            }
        }
    }

    // ---- the seal ----

    private static byte[] seal(String vaultId, byte[] plain) throws Exception {
        Key key = keyStore().getKey(KEY_PREFIX + vaultId, null);
        if (key == null) {
            key = newKey(vaultId);
        }
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        cipher.updateAAD(label(vaultId));
        byte[] iv = cipher.getIV();
        byte[] body = cipher.doFinal(plain);
        byte[] out = new byte[1 + iv.length + body.length];
        out[0] = VERSION;
        System.arraycopy(iv, 0, out, 1, iv.length);
        System.arraycopy(body, 0, out, 1 + iv.length, body.length);
        return out;
    }

    /** The bytes {@link #seal} sealed; IllegalStateException when they never can be read. */
    private static byte[] open(String vaultId, byte[] sealed) throws Exception {
        if (sealed.length < 1 + IV + 16 || sealed[0] != VERSION) {
            throw new IllegalStateException("not a closed-app leak watch");
        }
        Key key = keyStore().getKey(KEY_PREFIX + vaultId, null);
        if (key == null) {
            throw new IllegalStateException("its key is gone");
        }
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, sealed, 1, IV));
        cipher.updateAAD(label(vaultId));
        return cipher.doFinal(sealed, 1 + IV, sealed.length - 1 - IV);
    }

    private static byte[] label(String vaultId) {
        return ("closed-watch:" + vaultId).getBytes(StandardCharsets.UTF_8);
    }

    /**
     * AES-256-GCM, used without a person (the job has none to ask) but only while the phone is
     * unlocked: a phone taken locked, or a copy of its storage, can't use it. A Keystore that
     * refuses that rule gets no key at all, and nothing is kept.
     */
    private static SecretKey newKey(String vaultId) throws Exception {
        KeyGenParameterSpec.Builder spec = new KeyGenParameterSpec.Builder(KEY_PREFIX + vaultId,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setUnlockedDeviceRequired(true);
        KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, STORE);
        try {
            spec.setIsStrongBoxBacked(true);
            generator.init(spec.build());
            return generator.generateKey();
        } catch (Exception e) {
            // No StrongBox on this phone: the Keystore's own secure hardware.
            spec.setIsStrongBoxBacked(false);
        }
        generator.init(spec.build());
        return generator.generateKey();
    }

    private static KeyStore keyStore() throws Exception {
        KeyStore store = KeyStore.getInstance(STORE);
        store.load(null);
        return store;
    }

    // ---- files ----

    private static File fileOf(Context context, String vaultId) {
        return new File(context.getFilesDir(), FILE_PREFIX + vaultId + FILE_SUFFIX);
    }

    /** A vault id as the app writes it: lower-case hex, nothing that could leave the folder. */
    private static boolean isVaultId(String id) {
        return id != null && id.matches("[0-9a-f]{1,64}");
    }

    private static byte[] read(File file) {
        try {
            return Files.readAllBytes(file.toPath());
        } catch (Exception e) {
            return null;
        }
    }

    /** Written whole next to it, then moved over it: never half a file. */
    private static boolean write(File file, byte[] data) {
        File temp = new File(file.getPath() + ".tmp");
        try (FileOutputStream out = new FileOutputStream(temp)) {
            out.write(data);
            out.getFD().sync();
        } catch (Exception e) {
            temp.delete();
            return false;
        }
        if (!temp.renameTo(file)) {
            temp.delete();
            return false;
        }
        return true;
    }

    private static void wipe(byte[] bytes) {
        if (bytes != null) {
            Arrays.fill(bytes, (byte) 0);
        }
    }

    private static String installedVersion(Context context) {
        try {
            return context.getPackageManager().getPackageInfo(context.getPackageName(), 0).versionName;
        } catch (Exception e) {
            return null;
        }
    }

    /** What is turned on: 1 a new version, 2 new leaks. */
    private static native int wanted(String home);

    /** The version to tell, once, or null. Blocks. */
    private static native String checkUpdate(String home, String installed);

    /** One run over a vault's watch, {@code plain} rewritten: -1 delete, 0 keep, 1 + n seal again (n told). */
    private static native int checkLeaks(String home, byte[] plain);
}
