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
import static org.junit.jupiter.api.Assumptions.assumeTrue;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.CALLS_REAL_METHODS;
import static org.mockito.Mockito.mockStatic;

import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.MockedStatic;
import org.openhab.core.secrets.PlatformKeyException;
import org.openhab.core.secrets.internal.platform.PlatformFiles;

/**
 * Tests {@link LocalKeyStore} with each source of the master password.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
class LocalKeyStoreTest {

    private static final String PASSWORD = "correct-horse-battery";

    private @TempDir @NonNullByDefault({}) Path temp;
    private @NonNullByDefault({}) Path folder;
    private @NonNullByDefault({}) Path userFile;
    private final Map<String, String> environment = new HashMap<>();
    private final MemoryStorage hardware = new MemoryStorage();

    @BeforeEach
    void setUp() throws Exception {
        folder = temp.resolve("openhab");
        userFile = Files.writeString(temp.resolve("secret"), PASSWORD + "\n");
        environment.put(MasterPasswords.VARIABLE, PASSWORD);
    }

    private Map<String, Object> settings(String source) {
        return Map.of(LocalKeyStore.CONFIG_SOURCE, source, LocalKeyStore.CONFIG_FILE, userFile.toString());
    }

    /** A new instance, as after a restart */
    private LocalKeyStore start(Map<String, Object> settings) {
        LocalKeyStore store = new LocalKeyStore(folder, environment::get, settings);
        store.setPlatformSecureStorage(hardware);
        return store;
    }

    private MasterPasswordSource storedSource() throws Exception {
        return new KeyFile(Files.readAllBytes(folder.resolve(LocalKeyStore.KEY_FILE))).getSource();
    }

    private Path generated() {
        return folder.resolve(MasterPasswords.FILE_NAME);
    }

    private static String problem(LocalKeyStore store) {
        return String.valueOf(assertThrows(PlatformKeyException.class, store::load).getMessage());
    }

    @Test
    void createsNothingUntilAKeyIsNecessary() throws Exception {
        assertTrue(start(Map.of()).load().isEmpty());
        assertFalse(Files.exists(folder));
    }

    @Test
    void usesAGeneratedPasswordByDefault() throws Exception {
        LocalKey key = start(Map.of()).loadOrCreate();

        assertEquals(MasterPasswordSource.GENERATED, storedSource());
        LocalKeyStore store = start(Map.of());
        assertEquals(key.id(), store.load().orElseThrow().id());
        assertEquals("generated", store.getProtection());
        assertNull(store.getWarning());
        assertEquals(0, hardware.stores);
    }

    @Test
    void onlyTheOwnerCanReadTheFiles() throws Exception {
        assumeTrue(FileSystems.getDefault().supportedFileAttributeViews().contains("posix"));
        start(Map.of()).loadOrCreate();
        assertEquals("rwx------", PosixFilePermissions.toString(Files.getPosixFilePermissions(folder)));
        assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(generated())));

        Files.setPosixFilePermissions(generated(), PosixFilePermissions.fromString("rw-r--r--"));
        assertTrue(start(Map.of()).load().isPresent());
        assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(generated())));
    }

    @Test
    void opensTheKeyIfItCannotRestrictTheFile() throws Exception {
        assumeTrue(FileSystems.getDefault().supportedFileAttributeViews().contains("posix"));
        LocalKey key = start(Map.of()).loadOrCreate();
        Files.setPosixFilePermissions(generated(), PosixFilePermissions.fromString("rw-r--r--"));

        // as on Windows, after an administrator restored a backup for a service account
        try (MockedStatic<PlatformFiles> files = mockStatic(PlatformFiles.class, CALLS_REAL_METHODS)) {
            files.when(() -> PlatformFiles.write(any(), eq(MasterPasswords.FILE_NAME), any()))
                    .thenThrow(new PlatformKeyException("access denied"));
            assertEquals(key.id(), start(Map.of()).load().orElseThrow().id());
        }
    }

    @Test
    void changesBetweenAllSourcesAndKeepsTheKey() throws Exception {
        LocalKeyStore store = start(Map.of());
        LocalKey key = store.loadOrCreate();
        for (String source : new String[] { "file", "environment", "hardware", "generated", "hardware", "environment",
                "file", "generated" }) {
            store.modified(settings(source));

            assertNull(store.getWarning(), source);
            assertEquals(source, storedSource().getId());
            assertEquals("hardware".equals(source) ? "cng" : source, store.getProtection());
            assertEquals("generated".equals(source), Files.exists(generated()), source);
            assertEquals(key.id(), start(settings(source)).load().orElseThrow().id());
        }
    }

    @Test
    void changesTheSourceAtTheNextStart() throws Exception {
        LocalKey key = start(Map.of()).loadOrCreate();
        assertEquals(key.id(), start(settings("file")).load().orElseThrow().id());
        assertEquals(MasterPasswordSource.FILE, storedSource());
        assertFalse(Files.exists(generated()));
    }

    @Test
    void keepsTheSourceWhenTheSettingsAreMissingOrWrong() throws Exception {
        LocalKey key = start(settings("environment")).loadOrCreate();

        assertEquals(key.id(), start(Map.of()).load().orElseThrow().id());
        LocalKeyStore store = start(settings("enviroment"));
        assertEquals(key.id(), store.load().orElseThrow().id());
        assertTrue(String.valueOf(store.getWarning()).contains("enviroment"));

        assertEquals(MasterPasswordSource.ENVIRONMENT, storedSource());
        assertFalse(Files.exists(generated()));
    }

    @Test
    void doesNotCreateAKeyWithWrongSettings() {
        LocalKeyStore store = start(settings("enviroment"));
        assertThrows(PlatformKeyException.class, store::loadOrCreate);
        assertFalse(Files.exists(folder));
    }

    @Test
    void keepsTheKeyWhenTheNewSourceDoesNotWork() throws Exception {
        LocalKeyStore store = start(Map.of());
        LocalKey key = store.loadOrCreate();
        environment.put(MasterPasswords.VARIABLE, "too-short");

        store.modified(settings("environment"));

        assertTrue(String.valueOf(store.getWarning()).contains("fewer than 12"));
        assertFalse(String.valueOf(store.getWarning()).contains("too-short"));
        assertEquals(key.id(), store.load().orElseThrow().id());
        assertEquals("generated", store.getProtection());
        assertTrue(Files.exists(generated()));
        assertTrue(start(settings("environment")).load().isPresent());
    }

    @Test
    void neverUsesAnotherSourceWhenOneFails() throws Exception {
        start(settings("environment")).loadOrCreate();
        byte[] before = Files.readAllBytes(folder.resolve(LocalKeyStore.KEY_FILE));
        environment.clear();

        LocalKeyStore store = start(settings("generated"));
        assertTrue(problem(store).contains(MasterPasswords.VARIABLE));
        assertThrows(PlatformKeyException.class, store::loadOrCreate);

        assertArrayEquals(before, Files.readAllBytes(folder.resolve(LocalKeyStore.KEY_FILE)));
        assertFalse(Files.exists(generated()));
    }

    @Test
    void asksForTheRecoveryKeyWhenTheGeneratedPasswordIsMissing() throws Exception {
        LocalKey key = start(Map.of()).loadOrCreate();
        Files.delete(generated());

        LocalKeyStore store = start(Map.of());
        assertTrue(problem(store).contains("recovery key"));
        assertThrows(PlatformKeyException.class, store::loadOrCreate);
        assertFalse(Files.exists(generated()));
        assertEquals(key.id(), store.getStoredKeyId());

        store.store(LocalKey.fromRecoveryKey(key.toRecoveryKey()));
        assertEquals(key.id(), start(Map.of()).load().orElseThrow().id());
    }

    @Test
    void replacesADamagedGeneratedPasswordOnlyWithANewKey() throws Exception {
        start(Map.of()).loadOrCreate();
        Files.writeString(generated(), "x");
        LocalKeyStore store = start(Map.of());
        problem(store);
        assertEquals("x", Files.readString(generated()));

        LocalKey key = LocalKey.random();
        store.store(key);
        assertEquals(key.id(), start(Map.of()).load().orElseThrow().id());
    }

    @Test
    void doesNotReplaceADamagedKeyFile() throws Exception {
        start(Map.of()).loadOrCreate();
        Files.write(folder.resolve(LocalKeyStore.KEY_FILE), new byte[10]);
        LocalKeyStore store = start(Map.of());
        assertThrows(PlatformKeyException.class, store::loadOrCreate);
        assertEquals(10, Files.size(folder.resolve(LocalKeyStore.KEY_FILE)));
        assertNull(store.getStoredKeyId());
    }

    @Test
    void continuesAfterAStopInTheMiddleOfAChange() throws Exception {
        LocalKey key = start(settings("environment")).loadOrCreate();
        byte[] keyFile = Files.readAllBytes(folder.resolve(LocalKeyStore.KEY_FILE));

        // to the generated password, before the new key file was written
        Files.writeString(generated(), "a-password-that-nothing-uses-yet");
        assertEquals(key.id(), start(settings("generated")).load().orElseThrow().id());
        assertEquals(MasterPasswordSource.GENERATED, storedSource());

        // away from the generated password, before that was deleted
        Files.write(folder.resolve(LocalKeyStore.KEY_FILE), keyFile);
        assertEquals(key.id(), start(settings("environment")).load().orElseThrow().id());
        assertFalse(Files.exists(generated()));
    }

    @Test
    void readsAUserFileAndRefusesOneThatIsNotUsable() throws Exception {
        LocalKey key = start(settings("file")).loadOrCreate();
        // the line break of an editor is not a part of the password
        Files.writeString(userFile, PASSWORD + "\r\n");
        assertEquals(key.id(), start(settings("file")).load().orElseThrow().id());

        Files.writeString(userFile, "another-password");
        String message = problem(start(settings("file")));
        assertTrue(message.contains("does not open"), message);
        assertFalse(message.contains("another-password"), message);
        Files.write(userFile, new byte[5000]);
        assertTrue(problem(start(settings("file"))).contains("too large"));
        Files.write(userFile, new byte[] { (byte) 0xff, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 });
        assertTrue(problem(start(settings("file"))).contains("UTF-8"));
        Files.writeString(userFile, "correct-hörse-battery");
        message = problem(start(settings("file")));
        assertTrue(message.contains("English letters"), message);
        assertFalse(message.contains("battery"), message);
        Files.delete(userFile);
        assertTrue(problem(start(settings("file"))).contains("Cannot read"));
        assertTrue(problem(start(Map.of("masterPasswordSource", "file", "masterPasswordFile", "secret")))
                .contains("absolute"));
        assertTrue(problem(start(Map.of("masterPasswordSource", "file"))).contains("no file"));
    }

    @Test
    void usesANewPathWhileTheKeyIsOpen() throws Exception {
        LocalKeyStore store = start(settings("file"));
        LocalKey key = store.loadOrCreate();
        userFile = Files.writeString(temp.resolve("secret2"), "another-password");

        store.modified(settings("file"));

        assertNull(store.getWarning());
        assertEquals(key.id(), start(settings("file")).load().orElseThrow().id());
    }

    @Test
    void opensTheKeyWhenTheHardwareArrives() throws Exception {
        start(settings("hardware")).loadOrCreate();
        LocalKeyStore store = new LocalKeyStore(folder, environment::get, settings("hardware"));
        AtomicInteger calls = new AtomicInteger();
        store.setListener(calls::incrementAndGet);
        problem(store);

        store.setPlatformSecureStorage(hardware);

        assertEquals(1, calls.get());
        assertTrue(store.load().isPresent());
        store.unsetPlatformSecureStorage(hardware);
        assertTrue(store.load().isPresent());
    }

    @Test
    void refusesTheSoftwareBackendAsHardware() {
        hardware.backendId = "software";
        LocalKeyStore store = start(settings("hardware"));
        assertTrue(String.valueOf(assertThrows(PlatformKeyException.class, store::loadOrCreate).getMessage())
                .contains("software"));
        assertEquals(0, hardware.stores);
    }

    @Test
    void waitsForTheCommandsOfAnAdministrator() throws Exception {
        LocalKeyStore store = start(Map.of());
        LocalKey key = store.loadOrCreate();
        hardware.backendId = "systemd-creds";
        hardware.writable = false;
        assertNull(store.getSetupCommands());

        store.modified(settings("hardware"));
        String commands = String.valueOf(store.getSetupCommands());
        assertTrue(commands.contains("--name=" + MasterPasswords.STORAGE_NAME + " - "), commands);
        assertTrue(String.valueOf(store.getWarning()).contains("administrator"));
        assertFalse(store.isWritable());
        assertEquals("generated", store.getProtection());

        hardware.values.put(MasterPasswords.STORAGE_NAME, new byte[32]);
        store = start(settings("hardware"));
        assertEquals(key.id(), store.load().orElseThrow().id());
        assertEquals("systemd-creds", store.getProtection());
        assertNull(store.getSetupCommands());
        assertFalse(Files.exists(generated()));
    }

    @Test
    void reportsAKeyThatTheGeneratedPasswordProtectedBefore() throws Exception {
        LocalKeyStore store = start(Map.of());
        LocalKey key = store.loadOrCreate();
        assertFalse(store.isExposed(key));
        store.modified(settings("hardware"));
        assertTrue(store.isExposed(key));

        LocalKey other = LocalKey.random();
        store.store(other);
        assertFalse(store.isExposed(other));
    }
}
