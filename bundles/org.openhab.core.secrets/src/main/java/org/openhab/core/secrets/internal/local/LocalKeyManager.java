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
import java.util.Optional;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.openhab.core.secrets.EncryptionKeyException;
import org.openhab.core.secrets.EncryptionKeyException.Reason;
import org.openhab.core.secrets.EncryptionKeyManager;
import org.openhab.core.secrets.EncryptionKeyState;
import org.openhab.core.secrets.PlatformKeyException;
import org.osgi.service.component.ComponentContext;
import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Deactivate;
import org.osgi.service.component.annotations.Reference;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Offers the actions on the key of the built-in encryption to the console and to the Main UI.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
@Component(immediate = true, service = { EncryptionKeyManager.class, LocalKeyManager.class })
public class LocalKeyManager implements EncryptionKeyManager {

    static final String UNKNOWN_KEY = "that this host cannot open";

    private final Logger logger = LoggerFactory.getLogger(LocalKeyManager.class);
    private final LocalKeyStore keyStore;
    private final ComponentContext componentContext;

    @Activate
    public LocalKeyManager(final @Reference LocalKeyStore keyStore, ComponentContext componentContext) {
        this.keyStore = keyStore;
        this.componentContext = componentContext;
        keyStore.setListener(this::restartProvider);
    }

    @Deactivate
    protected void deactivate() {
        keyStore.setListener(null);
    }

    @Override
    public String getProviderId() {
        return LocalEncryptionProvider.PROVIDER_ID;
    }

    @Override
    public EncryptionKeyState getKeyState() {
        try {
            Optional<LocalKey> key = keyStore.load();
            return new EncryptionKeyState(key.map(LocalKey::id).orElse(null),
                    key.isPresent() && keyStore.isRecoveryShown(key.get()), keyStore.isWritable(), null,
                    keyStore.getSetupCommands(), key.isPresent() && keyStore.isExposed(key.get()), false,
                    keyStore.getProtection(), keyStore.getWarning());
        } catch (PlatformKeyException e) {
            return new EncryptionKeyState(null, false, keyStore.isWritable(), String.valueOf(e.getMessage()),
                    keyStore.getSetupCommands(), false, false, keyStore.getProtection(), keyStore.getWarning());
        }
    }

    @Override
    public synchronized void createKey() throws EncryptionKeyException {
        checkWritable();
        boolean created;
        try {
            created = keyStore.create();
        } catch (PlatformKeyException e) {
            throw new EncryptionKeyException(Reason.UNAVAILABLE, String.valueOf(e.getMessage()), e);
        }
        if (!created) {
            throw new EncryptionKeyException(Reason.OTHER_KEY_EXISTS, "This host already has a key.");
        }
    }

    @Override
    public synchronized char[] takeRecoveryKey() throws EncryptionKeyException {
        LocalKey key = load().orElseThrow(LocalKeyManager::noKey);
        if (keyStore.isRecoveryShown(key)) {
            throw new EncryptionKeyException(Reason.ALREADY_SHOWN, "The recovery key was already shown.");
        }
        // recorded first, so that nobody sees the key if the record fails
        setRecoveryShown(key);
        return key.toRecoveryKey().toCharArray();
    }

    @Override
    public synchronized void restoreKey(char[] recoveryKey, boolean replace) throws EncryptionKeyException {
        checkWritable();
        LocalKey restored;
        try {
            restored = LocalKey.fromRecoveryKey(new String(recoveryKey));
        } catch (IllegalArgumentException e) {
            throw new EncryptionKeyException(Reason.INVALID_RECOVERY_KEY, String.valueOf(e.getMessage()), e);
        }
        String currentId = currentKeyId();
        boolean same = restored.id().equals(currentId);
        if (same && isOpen()) {
            return;
        }
        if (currentId != null && !same && !replace) {
            throw new EncryptionKeyException(Reason.OTHER_KEY_EXISTS, "This host already has a key (" + currentId
                    + "). Values that it encrypted do not work after you replace it.");
        }
        store(restored);
        try {
            keyStore.setRecoveryShown(restored);
        } catch (IOException e) {
            // the key is in use already, and the only effect is that openHAB offers its recovery key once more
            logger.debug("Cannot record that the recovery key was shown: {}", e.getMessage());
        }
        restartProvider();
    }

    @Override
    public synchronized void resetKey() throws EncryptionKeyException {
        checkWritable();
        if (currentKeyId() == null) {
            throw noKey();
        }
        store(LocalKey.random());
        restartProvider();
    }

    /**
     * @return the id of the key, {@value #UNKNOWN_KEY} if a key exists that cannot be opened, or <code>null</code> if
     *         there is no key
     */
    private @Nullable String currentKeyId() {
        try {
            return keyStore.load().map(LocalKey::id).orElse(null);
        } catch (PlatformKeyException e) {
            // the recovery key of this key does not replace it, but opens it again
            String keyId = keyStore.getStoredKeyId();
            return keyId != null ? keyId : UNKNOWN_KEY;
        }
    }

    private Optional<LocalKey> load() throws EncryptionKeyException {
        try {
            return keyStore.load();
        } catch (PlatformKeyException e) {
            throw new EncryptionKeyException(Reason.UNAVAILABLE, String.valueOf(e.getMessage()), e);
        }
    }

    private void store(LocalKey key) throws EncryptionKeyException {
        try {
            keyStore.store(key);
        } catch (PlatformKeyException e) {
            throw new EncryptionKeyException(Reason.UNAVAILABLE, String.valueOf(e.getMessage()), e);
        }
    }

    private void setRecoveryShown(LocalKey key) throws EncryptionKeyException {
        try {
            keyStore.setRecoveryShown(key);
        } catch (IOException e) {
            throw new EncryptionKeyException(Reason.UNAVAILABLE,
                    "Cannot record that the recovery key was shown: " + e.getMessage(), e);
        }
    }

    private boolean isOpen() {
        try {
            return keyStore.load().isPresent();
        } catch (PlatformKeyException e) {
            return false;
        }
    }

    private void checkWritable() throws EncryptionKeyException {
        if (!keyStore.isWritable()) {
            throw new EncryptionKeyException(Reason.READ_ONLY, "An administrator of this host must first run the setup"
                    + " commands on the page Secrets of the settings, because openHAB cannot write to its TPM.");
        }
    }

    private static EncryptionKeyException noKey() {
        return new EncryptionKeyException(Reason.NO_KEY,
                "This host has no key yet. The first value that you encrypt creates it.");
    }

    // a new registration makes core resolve the references again at once
    private void restartProvider() {
        componentContext.disableComponent(LocalEncryptionProvider.COMPONENT_NAME);
        componentContext.enableComponent(LocalEncryptionProvider.COMPONENT_NAME);
    }
}
