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

import static org.junit.jupiter.api.Assertions.*;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.openhab.core.secrets.Ciphertext;
import org.openhab.core.secrets.DecryptionException;
import org.openhab.core.secrets.SecretProviderException;
import org.openhab.core.test.java.JavaTest;

/**
 * Tests {@link LocalEncryptionProvider}.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
class LocalEncryptionProviderTest extends JavaTest {

    private static final String CONTEXT = "hue:bridge:1/password";

    private @TempDir @NonNullByDefault({}) Path folder;

    private LocalEncryptionProvider provider(String host) {
        return new LocalEncryptionProvider(store(host));
    }

    private LocalKeyStore store(String host) {
        return new LocalKeyStore(folder.resolve(host), name -> null, Map.of());
    }

    private static String encrypt(LocalEncryptionProvider provider) throws SecretProviderException {
        return provider.encrypt("correct-horse".toCharArray(), CONTEXT).text();
    }

    @Test
    void createsTheKeyOnTheFirstEncryptionAndKeepsIt() throws Exception {
        LocalEncryptionProvider provider = provider("host");
        assertFalse(Files.exists(folder.resolve("host")));
        String value = encrypt(provider);
        assertEquals(LocalKey.keyIdOf(value), LocalKey.keyIdOf(encrypt(provider)));

        // a new instance, as after a restart
        assertEquals("correct-horse", new String(provider("host").decrypt(new Ciphertext(value), CONTEXT)));
    }

    @Test
    void doesNotCreateAKeyToDecrypt() throws Exception {
        String value = encrypt(provider("other"));
        SecretProviderException e = assertThrows(SecretProviderException.class,
                () -> provider("host").decrypt(new Ciphertext(value), CONTEXT));
        // the reference waits for a key, so it is not a wrong value
        assertFalse(e instanceof DecryptionException);
        assertFalse(Files.exists(folder.resolve("host")));
    }

    @Test
    void reportsAValueOfAnotherHost() throws Exception {
        String value = encrypt(provider("other"));
        LocalEncryptionProvider provider = provider("host");
        encrypt(provider);
        assertThrows(DecryptionException.class, () -> provider.decrypt(new Ciphertext(value), CONTEXT));
    }

    @Test
    void readsAValueOfTheEarlierAddOnWithItsRecoveryKey() throws Exception {
        LocalKeyStore store = store("host");
        store.store(LocalKey.fromRecoveryKey(LocalKeyTest.KNOWN_RECOVERY_KEY));
        assertEquals("correct-horse-ü", new String(new LocalEncryptionProvider(store)
                .decrypt(new Ciphertext(LocalKeyTest.KNOWN_VALUE), LocalKeyTest.CONTEXT)));
    }

    @Test
    void remembersPerKeyThatTheRecoveryKeyWasShown() throws Exception {
        LocalKeyStore store = store("host");
        LocalKey key = store.loadOrCreate();
        assertFalse(store.isRecoveryShown(key));
        store.setRecoveryShown(key);
        assertTrue(store("host").isRecoveryShown(key));
        assertFalse(store.isRecoveryShown(LocalKey.random()));
    }

    @Test
    void doesNotWarnWhileItWaitsForTheHardware() throws Exception {
        storeKeyWithHardware(new MemoryStorage());
        setupInterceptedLogger(LocalEncryptionProvider.class, LogLevel.INFO);

        // the platform storage comes only after the start
        provider("host");
        assertNoLogMessage(LocalEncryptionProvider.class);
    }

    @Test
    void warnsIfTheHardwareDoesNotOpenTheKey() throws Exception {
        MemoryStorage storage = new MemoryStorage();
        storeKeyWithHardware(storage);
        storage.broken = true;
        LocalKeyStore store = store("host");
        store.setPlatformSecureStorage(storage);
        setupInterceptedLogger(LocalEncryptionProvider.class, LogLevel.INFO);

        new LocalEncryptionProvider(store);
        assertLogMessage(LocalEncryptionProvider.class, LogLevel.WARN,
                "Cannot open the key for encrypted passwords: the TPM does not open it");
    }

    private void storeKeyWithHardware(MemoryStorage storage) throws Exception {
        LocalKeyStore store = new LocalKeyStore(folder.resolve("host"), name -> null,
                Map.of(LocalKeyStore.CONFIG_SOURCE, "hardware"));
        store.setPlatformSecureStorage(storage);
        store.setRecoveryShown(store.loadOrCreate());
    }
}
