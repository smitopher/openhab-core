/*
 * Copyright (c) 2010-2026 Contributors to the openHAB project
 *
 * See the NOTICE file(s) distributed with this work for additional
 * information.
 *
 * This program and the accompanying materials are made available under the
 * terms of the Eclipse Public License 2.0 which is available at
 * http://www.eclipse.org/legal/epl-2.0
 *
 * SPDX-License-Identifier: EPL-2.0
 */
package org.openhab.core.secrets.internal.local;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Function;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.openhab.core.OpenHAB;
import org.openhab.core.secrets.PlatformKeyException;
import org.openhab.core.secrets.PlatformSecureStorage;
import org.openhab.core.secrets.internal.SecretServiceImpl;
import org.openhab.core.secrets.internal.platform.KeyStoreFile;
import org.openhab.core.secrets.internal.platform.PlatformFiles;
import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Modified;
import org.osgi.service.component.annotations.Reference;
import org.osgi.service.component.annotations.ReferenceCardinality;
import org.osgi.service.component.annotations.ReferencePolicy;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Keeps the key of the built-in encryption in a Java keystore in the user data, encrypted with a master password.
 * <p>
 * The key file names the source of its master password. When the settings name another source, the store opens the key
 * with the old source and encrypts it for the new one. If the new source does not work, the key stays as it is.
 * <p>
 * Without a source in the settings, a key keeps the source that it has, because settings can arrive late.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
@Component(service = LocalKeyStore.class, configurationPid = SecretServiceImpl.CONFIGURATION_PID)
public class LocalKeyStore {

    static final String CONFIG_SOURCE = "masterPasswordSource";
    static final String CONFIG_FILE = "masterPasswordFile";
    static final String KEY_FILE = KeyStoreFile.FILE_NAME;
    static final String SHOWN_FILE = "recovery-shown";
    static final String EXPOSED_FILE = "exposed";
    private static final int MAX_RECORD_SIZE = 64;

    private final Logger logger = LoggerFactory.getLogger(LocalKeyStore.class);
    private final Path folder;
    private final MasterPasswords passwords;

    // Guarded by this, except the listener
    private @Nullable MasterPasswordSource configuredSource;
    private @Nullable String userFile;
    private @Nullable String settingsProblem;
    private @Nullable LocalKey cachedKey;
    private @Nullable String changeProblem;
    private boolean changePending = true;

    private volatile @Nullable Runnable listener;

    @Activate
    public LocalKeyStore(Map<String, Object> config) {
        this(Path.of(OpenHAB.getUserDataFolder(), "secrets", "openhab"), System::getenv, config);
    }

    LocalKeyStore(Path folder, Function<String, @Nullable String> environment, Map<String, Object> config) {
        this.folder = folder;
        this.passwords = new MasterPasswords(folder, environment);
        applySettings(config);
    }

    @Modified
    protected void modified(Map<String, Object> config) {
        boolean changed;
        synchronized (this) {
            changed = applySettings(config);
        }
        if (changed) {
            tryAgain();
        }
    }

    @Reference(cardinality = ReferenceCardinality.OPTIONAL, policy = ReferencePolicy.DYNAMIC)
    protected void setPlatformSecureStorage(PlatformSecureStorage storage) {
        passwords.setStorage(storage);
        boolean waiting;
        synchronized (this) {
            changePending = true;
            waiting = getTargetSource() == MasterPasswordSource.HARDWARE
                    || getStoredSource() == MasterPasswordSource.HARDWARE;
        }
        if (waiting) {
            tryAgain();
        }
    }

    protected void unsetPlatformSecureStorage(PlatformSecureStorage storage) {
        // a replacement is bound before the old service is unbound
        if (storage.equals(passwords.getStorage())) {
            passwords.setStorage(null);
        }
    }

    /**
     * @param listener called when a key that could not be opened can be opened now
     */
    void setListener(@Nullable Runnable listener) {
        this.listener = listener;
    }

    private synchronized boolean applySettings(Map<String, Object> config) {
        String id = setting(config, CONFIG_SOURCE);
        MasterPasswordSource configured = id == null ? null : MasterPasswordSource.ofId(id);
        String file = setting(config, CONFIG_FILE);
        String problem = id != null && configured == null
                ? "The settings name the unknown source '" + id + "' for the master password"
                : null;
        if (problem != null) {
            logger.warn("{}", problem);
        }
        settingsProblem = problem;
        boolean changed = configured != configuredSource || !Objects.equals(file, userFile);
        configuredSource = configured;
        userFile = file;
        passwords.setUserFile(file);
        changePending |= changed;
        return changed;
    }

    private static @Nullable String setting(Map<String, Object> config, String name) {
        Object value = config.get(name);
        String text = value == null ? "" : value.toString().trim();
        return text.isEmpty() ? null : text;
    }

    private @Nullable MasterPasswordSource getStoredSource() {
        try {
            return readKeyFile().map(KeyFile::getSource).orElse(null);
        } catch (PlatformKeyException e) {
            return null;
        }
    }

    /**
     * @return <code>true</code> if the hardware protects the key, but there is no platform storage at the moment
     */
    synchronized boolean isWaitingForHardware() {
        return passwords.getStorage() == null && getStoredSource() == MasterPasswordSource.HARDWARE;
    }

    /**
     * @return the source that the key should have
     */
    private MasterPasswordSource getTargetSource() {
        MasterPasswordSource source = configuredSource;
        if (source == null) {
            source = getStoredSource();
        }
        return source == null ? MasterPasswordSource.GENERATED : source;
    }

    /**
     * Opens the key after a change, so that a change of the source takes effect at once.
     */
    private void tryAgain() {
        boolean wasClosed;
        boolean isOpen;
        synchronized (this) {
            wasClosed = cachedKey == null;
            try {
                isOpen = load().isPresent();
            } catch (PlatformKeyException e) {
                logger.warn("Cannot open the key for encrypted passwords: {}", e.getMessage());
                return;
            }
        }
        Runnable listener = this.listener;
        if (wasClosed && isOpen && listener != null) {
            listener.run();
        }
    }

    /**
     * @return the key, or an empty {@link Optional} if this host has no key yet
     * @throws PlatformKeyException if a key exists but cannot be opened
     */
    synchronized Optional<LocalKey> load() throws PlatformKeyException {
        LocalKey key = cachedKey;
        MasterPasswordSource openedWith = null;
        if (key == null) {
            Optional<KeyFile> file = readKeyFile();
            if (file.isEmpty()) {
                return Optional.empty();
            }
            openedWith = file.get().getSource();
            key = open(file.get(), openedWith);
            cachedKey = key;
            if (openedWith == MasterPasswordSource.GENERATED) {
                recordExposure(key);
            }
        }
        if (changePending && settingsProblem == null) {
            changeSource(key, openedWith);
        }
        return Optional.of(key);
    }

    private Optional<KeyFile> readKeyFile() throws PlatformKeyException {
        Path file = folder.resolve(KEY_FILE);
        return Files.exists(file, LinkOption.NOFOLLOW_LINKS)
                ? Optional.of(new KeyFile(PlatformFiles.read(file, KeyStoreFile.MAX_SIZE)))
                : Optional.empty();
    }

    private LocalKey open(KeyFile file, MasterPasswordSource source) throws PlatformKeyException {
        char[] password = passwords.read(source);
        try {
            return file.decrypt(password);
        } finally {
            Arrays.fill(password, '\0');
        }
    }

    /**
     * Encrypts the open key for the source in the settings, if the key file does not already fit to it.
     *
     * @param openedWith the source that opened the key file a moment ago, or <code>null</code>
     */
    private void changeSource(LocalKey key, @Nullable MasterPasswordSource openedWith) {
        changePending = false;
        changeProblem = null;
        MasterPasswordSource source = getTargetSource();
        MasterPasswordSource previous = openedWith;
        try {
            Optional<KeyFile> file = readKeyFile();
            previous = file.map(KeyFile::getSource).orElse(null);
            if (previous == source && (openedWith == source || isOpenedBy(file.get(), source))) {
                if (source != MasterPasswordSource.GENERATED) {
                    // left over if openHAB stopped in the middle of a change
                    passwords.deleteGenerated();
                }
                return;
            }
            write(key);
            logger.info("The master password for encrypted passwords now has the source '{}'", source.getId());
        } catch (PlatformKeyException e) {
            changeProblem = "The key still uses the master password from '"
                    + (previous == null ? source : previous).getId() + "', because the change did not work: "
                    + e.getMessage();
            logger.warn("{}", changeProblem);
        }
    }

    private boolean isOpenedBy(KeyFile file, MasterPasswordSource source) throws PlatformKeyException {
        // only the user can change these two
        if (source != MasterPasswordSource.FILE && source != MasterPasswordSource.ENVIRONMENT) {
            return true;
        }
        char[] password = passwords.read(source);
        try {
            file.decrypt(password);
            return true;
        } catch (PlatformKeyException e) {
            return false;
        } finally {
            Arrays.fill(password, '\0');
        }
    }

    /**
     * Writes the key file for the source in the settings. The old key file is valid until the new one replaces it, so
     * the generated password is deleted last.
     */
    private void write(LocalKey key) throws PlatformKeyException {
        String problem = settingsProblem;
        if (problem != null) {
            throw new PlatformKeyException(problem);
        }
        MasterPasswordSource source = getTargetSource();
        char[] password = passwords.readOrCreate(source);
        KeyFile file;
        try {
            file = KeyFile.encrypt(key, password, source);
        } finally {
            Arrays.fill(password, '\0');
        }
        PlatformFiles.write(folder, KEY_FILE, file.toBytes());
        if (source == MasterPasswordSource.GENERATED) {
            recordExposure(key);
        } else {
            passwords.deleteGenerated();
        }
    }

    /**
     * @return the id of the key, also if it cannot be opened, or <code>null</code> if there is no readable key file
     */
    synchronized @Nullable String getStoredKeyId() {
        try {
            return readKeyFile().map(KeyFile::getKeyId).orElse(null);
        } catch (PlatformKeyException e) {
            return null;
        }
    }

    /**
     * @return <code>true</code> if openHAB can write a key file now, <code>false</code> if an administrator of the host
     *         must first run the {@link #getSetupCommands() setup commands}
     */
    synchronized boolean isWritable() {
        return getSetupCommands() == null;
    }

    /**
     * @return the commands with which root creates the master password, or <code>null</code> if they are not necessary
     */
    synchronized @Nullable String getSetupCommands() {
        return getTargetSource() == MasterPasswordSource.HARDWARE ? passwords.getSetupCommands() : null;
    }

    /**
     * @return what protects the key: the id of a source, or the id of the hardware backend. Without a key, it is what
     *         will protect the key.
     */
    synchronized String getProtection() {
        MasterPasswordSource stored = getStoredSource();
        MasterPasswordSource current = stored != null ? stored : getTargetSource();
        PlatformSecureStorage storage = passwords.getStorage();
        return current == MasterPasswordSource.HARDWARE && storage != null ? storage.getBackendId() : current.getId();
    }

    /**
     * @return why the source in the settings is not in use, although the key works, or <code>null</code>
     */
    synchronized @Nullable String getWarning() {
        String settingsProblem = this.settingsProblem;
        return settingsProblem != null ? settingsProblem : changeProblem;
    }

    /**
     * Creates the key if this host has none.
     *
     * @return <code>false</code> if this host has a key already
     * @throws PlatformKeyException if a key exists but cannot be opened, or if the new key cannot be stored
     */
    synchronized boolean create() throws PlatformKeyException {
        if (load().isPresent()) {
            return false;
        }
        loadOrCreate();
        return true;
    }

    synchronized LocalKey loadOrCreate() throws PlatformKeyException {
        Optional<LocalKey> existing = load();
        if (existing.isPresent()) {
            return existing.get();
        }
        LocalKey key = LocalKey.random();
        store(key);
        logger.info("Created the key {} for encrypted passwords. Show its recovery key in the Main UI under Settings,"
                + " Secrets, and keep it offline.", key.id());
        return key;
    }

    /**
     * Stores a key and replaces the existing one.
     */
    synchronized void store(LocalKey key) throws PlatformKeyException {
        write(key);
        cachedKey = key;
        changePending = false;
        changeProblem = null;
    }

    /**
     * Records the id of a key that the generated password protects. When another source protects the key later,
     * an older copy of the user data still opens it.
     */
    private void recordExposure(LocalKey key) {
        if (!isRecorded(EXPOSED_FILE, key)) {
            try {
                record(EXPOSED_FILE, key);
            } catch (IOException e) {
                logger.warn("Cannot record that the generated password protects the key {}: {}", key.id(),
                        e.getMessage());
            }
        }
    }

    /**
     * @return <code>true</code> if another source protects this key now, but the generated password protected it before
     */
    synchronized boolean isExposed(LocalKey key) {
        return !MasterPasswordSource.GENERATED.getId().equals(getProtection()) && isRecorded(EXPOSED_FILE, key);
    }

    /**
     * @return <code>true</code> if a person already saw the recovery key of this key
     */
    synchronized boolean isRecoveryShown(LocalKey key) {
        return isRecorded(SHOWN_FILE, key);
    }

    synchronized void setRecoveryShown(LocalKey key) throws IOException {
        record(SHOWN_FILE, key);
    }

    private boolean isRecorded(String fileName, LocalKey key) {
        Path file = folder.resolve(fileName);
        if (!Files.exists(file, LinkOption.NOFOLLOW_LINKS)) {
            return false;
        }
        try {
            return key.id()
                    .equals(new String(PlatformFiles.read(file, MAX_RECORD_SIZE), StandardCharsets.US_ASCII).trim());
        } catch (PlatformKeyException e) {
            logger.debug("Cannot read {}: {}", fileName, e.getMessage());
            return false;
        }
    }

    private void record(String fileName, LocalKey key) throws IOException {
        try {
            PlatformFiles.write(folder, fileName, key.id().getBytes(StandardCharsets.US_ASCII));
        } catch (PlatformKeyException e) {
            throw new IOException(e.getMessage(), e);
        }
    }
}
