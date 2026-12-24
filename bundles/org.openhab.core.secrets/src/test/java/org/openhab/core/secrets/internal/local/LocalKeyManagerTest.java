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
import static org.mockito.Mockito.*;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.api.io.TempDir;
import org.openhab.core.secrets.EncryptionKeyException;
import org.openhab.core.secrets.EncryptionKeyException.Reason;
import org.openhab.core.secrets.EncryptionKeyState;
import org.osgi.service.component.ComponentContext;

/**
 * Tests {@link LocalKeyManager}. {@link SecretsConsoleCommandTest} covers the same actions from the console.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
class LocalKeyManagerTest {

    private @TempDir @NonNullByDefault({}) Path folder;
    private final ComponentContext componentContext = mock(ComponentContext.class);
    private @NonNullByDefault({}) LocalKeyStore store;
    private @NonNullByDefault({}) LocalKeyManager manager;

    @BeforeEach
    void setUp() {
        store = new LocalKeyStore(folder, name -> null, Map.of());
        manager = new LocalKeyManager(store, componentContext);
    }

    private static EncryptionKeyState state(@Nullable String keyId, boolean recoveryKeyShown, boolean writable) {
        return new EncryptionKeyState(keyId, recoveryKeyShown, writable, null, null, false, false, "generated", null);
    }

    private static void assertReason(Reason reason, Executable action) {
        assertEquals(reason, assertThrows(EncryptionKeyException.class, action).getReason());
    }

    @Test
    void reportsTheStateWithoutCreatingAKey() throws Exception {
        assertEquals(state(null, false, true), manager.getKeyState());
        assertFalse(Files.exists(folder.resolve(LocalKeyStore.KEY_FILE)));

        LocalKey key = store.loadOrCreate();
        assertEquals(state(key.id(), false, true), manager.getKeyState());
        manager.takeRecoveryKey();
        assertEquals(state(key.id(), true, true), manager.getKeyState());
    }

    @Test
    void givesTheRecoveryKeyOnlyOnce() throws Exception {
        assertReason(Reason.NO_KEY, manager::takeRecoveryKey);
        LocalKey key = store.loadOrCreate();
        assertEquals(key.toRecoveryKey(), new String(manager.takeRecoveryKey()));
        assertReason(Reason.ALREADY_SHOWN, manager::takeRecoveryKey);
    }

    @Test
    void replacesAKeyOnlyWhenAsked() throws Exception {
        LocalKey old = store.loadOrCreate();
        LocalKey key = LocalKey.random();
        char[] recoveryKey = key.toRecoveryKey().toCharArray();

        assertReason(Reason.OTHER_KEY_EXISTS, () -> manager.restoreKey(recoveryKey, false));
        assertEquals(old.id(), manager.getKeyState().keyId());
        verifyNoInteractions(componentContext);

        manager.restoreKey(recoveryKey, true);
        assertEquals(state(key.id(), true, true), manager.getKeyState());
        verify(componentContext).enableComponent(LocalEncryptionProvider.COMPONENT_NAME);
    }

    @Test
    void refusesAWrongRecoveryKeyWithoutRepeatingIt() {
        EncryptionKeyException e = assertThrows(EncryptionKeyException.class,
                () -> manager.restoreKey("correct-horse".toCharArray(), true));
        assertEquals(Reason.INVALID_RECOVERY_KEY, e.getReason());
        assertFalse(String.valueOf(e.getMessage()).contains("correct-horse"));
        assertFalse(Files.exists(folder.resolve(LocalKeyStore.KEY_FILE)));
    }

    @Test
    void resetMakesANewKeyWithItsOwnRecoveryKey() throws Exception {
        assertReason(Reason.NO_KEY, manager::resetKey);
        LocalKey old = store.loadOrCreate();
        manager.takeRecoveryKey();

        manager.resetKey();

        EncryptionKeyState state = manager.getKeyState();
        assertNotEquals(old.id(), state.keyId());
        assertFalse(state.recoveryKeyShown());
        verify(componentContext).enableComponent(LocalEncryptionProvider.COMPONENT_NAME);
    }

    @Test
    void createsAKeyOnlyOnce() throws Exception {
        manager.createKey();
        EncryptionKeyState state = manager.getKeyState();
        assertNotNull(state.keyId());
        assertFalse(state.recoveryKeyShown());

        assertReason(Reason.OTHER_KEY_EXISTS, manager::createKey);
        assertEquals(state, manager.getKeyState());
    }

    @Test
    void opensAKeyWithItsRecoveryKeyAfterThePasswordIsLost() throws Exception {
        LocalKey key = store.loadOrCreate();
        Files.delete(folder.resolve(MasterPasswords.FILE_NAME));
        setUp();
        EncryptionKeyState state = manager.getKeyState();
        assertNull(state.keyId());
        assertTrue(String.valueOf(state.problem()).contains("recovery key"));
        assertTrue(state.writable());
        assertReason(Reason.UNAVAILABLE, manager::takeRecoveryKey);
        assertReason(Reason.UNAVAILABLE, manager::createKey);
        // another recovery key would replace the key
        assertReason(Reason.OTHER_KEY_EXISTS,
                () -> manager.restoreKey(LocalKey.random().toRecoveryKey().toCharArray(), false));

        manager.restoreKey(key.toRecoveryKey().toCharArray(), false);

        assertEquals(key.id(), manager.getKeyState().keyId());
        verify(componentContext).enableComponent(LocalEncryptionProvider.COMPONENT_NAME);
    }

    @Test
    void doesNotGiveTheRecoveryKeyIfItCannotRecordIt() throws Exception {
        store.loadOrCreate();
        Files.createDirectories(folder.resolve(LocalKeyStore.SHOWN_FILE).resolve("x"));
        assertReason(Reason.UNAVAILABLE, manager::takeRecoveryKey);
    }

    @Test
    void waitsForAnAdministrator() {
        MemoryStorage storage = new MemoryStorage();
        storage.backendId = "systemd-creds";
        storage.writable = false;
        store = new LocalKeyStore(folder, name -> null, Map.of(LocalKeyStore.CONFIG_SOURCE, "hardware"));
        store.setPlatformSecureStorage(storage);
        manager = new LocalKeyManager(store, componentContext);

        EncryptionKeyState state = manager.getKeyState();
        assertFalse(state.writable());
        assertNotNull(state.setupCommand());
        assertEquals("systemd-creds", state.protection());
        char[] recoveryKey = LocalKey.random().toRecoveryKey().toCharArray();
        assertReason(Reason.READ_ONLY, manager::createKey);
        assertReason(Reason.READ_ONLY, () -> manager.restoreKey(recoveryKey, true));
        assertReason(Reason.READ_ONLY, manager::resetKey);
    }
}
