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

import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.openhab.core.secrets.Ciphertext;
import org.openhab.core.secrets.DecryptionException;
import org.openhab.core.secrets.EncryptionProvider;
import org.openhab.core.secrets.PlatformKeyException;
import org.openhab.core.secrets.SecretProviderException;
import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Reference;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Encrypts and decrypts <code>${ENCRYPTED:openhab/...}</code> values with the key of this host.
 * <p>
 * Core has this provider built in, so passwords can be encrypted on every host without an add-on.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
@Component(name = LocalEncryptionProvider.COMPONENT_NAME, service = EncryptionProvider.class, immediate = true)
public class LocalEncryptionProvider implements EncryptionProvider {

    static final String PROVIDER_ID = "openhab";
    static final String COMPONENT_NAME = "org.openhab.core.secrets.local.provider";

    private final Logger logger = LoggerFactory.getLogger(LocalEncryptionProvider.class);
    private final LocalKeyStore keyStore;
    private final Set<String> reportedKeyIds = ConcurrentHashMap.newKeySet();

    @Activate
    public LocalEncryptionProvider(final @Reference LocalKeyStore keyStore) {
        this.keyStore = keyStore;
        try {
            keyStore.load().filter(key -> !keyStore.isRecoveryShown(key))
                    .ifPresent(key -> logger.warn("Nobody saw the recovery key for the encrypted passwords yet. Show it"
                            + " in the Main UI under Settings, Secrets, and keep it offline. Without it, the"
                            + " encrypted values are lost when this host fails."));
        } catch (PlatformKeyException e) {
            if (keyStore.isWaitingForHardware()) {
                // the platform storage is often not there yet when openHAB starts, and this component starts again with
                // it
                logger.debug("The key for encrypted passwords waits for the hardware of this host");
            } else {
                logger.warn("Cannot open the key for encrypted passwords: {}", e.getMessage());
            }
        }
    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }

    @Override
    public Ciphertext encrypt(char[] plaintext, String context) throws SecretProviderException {
        try {
            return new Ciphertext(keyStore.loadOrCreate().encrypt(plaintext, context));
        } catch (PlatformKeyException e) {
            throw new SecretProviderException("Cannot encrypt: " + e.getMessage(), e);
        }
    }

    @Override
    public char[] decrypt(Ciphertext ciphertext, String context) throws SecretProviderException {
        String keyId = LocalKey.keyIdOf(ciphertext.text());
        LocalKey key;
        try {
            key = keyStore.load().orElse(null);
        } catch (PlatformKeyException e) {
            throw new SecretProviderException("Cannot open the key for encrypted passwords: " + e.getMessage(), e);
        }
        if (key == null || !key.id().equals(keyId)) {
            // core reports only a reason in the status of the Thing, which does not say what to do
            if (reportedKeyIds.add(keyId)) {
                logger.warn("The configuration has values that need the encryption key {}, but this host has"
                        + " {}. Restore the recovery key of {} in the Main UI under Settings, Secrets, or encrypt the values again.",
                        keyId, key == null ? "no key" : "the key " + key.id(), keyId);
            }
            if (key == null) {
                throw new SecretProviderException("This host has no key for encrypted passwords");
            }
            throw new DecryptionException(
                    "The value needs the key " + keyId + ", but this host has the key " + key.id());
        }
        return key.decrypt(ciphertext.text(), context);
    }
}
