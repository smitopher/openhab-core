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
package org.openhab.core.secrets.internal.platform;

import static org.junit.jupiter.api.Assertions.*;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.util.Set;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.openhab.core.secrets.PlatformKeyException;

/**
 * Tests for {@link SoftwareBackend}.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
public class SoftwareBackendTest {

    private static final String NAME = "org.openhab.secrets.openbao";

    private @TempDir @NonNullByDefault({}) Path tempDir;

    private Path sealedDirectory() {
        return tempDir.resolve("platform");
    }

    private Path keyFile() {
        return tempDir.resolve("software").resolve(SoftwareBackend.KEY_FILE_NAME);
    }

    private Path oldKeyFile() {
        return tempDir.resolve("software").resolve(SoftwareBackend.OLD_KEY_FILE_NAME);
    }

    private Path passwordFile() {
        return tempDir.resolve("software").resolve(SoftwareBackend.PASSWORD_FILE_NAME);
    }

    private SoftwareBackend backend(@Nullable String confirmation) {
        return new SoftwareBackend(confirmation, sealedDirectory(), tempDir.resolve("software"));
    }

    private SoftwareBackend availableBackend() {
        SoftwareBackend backend = backend(SoftwareBackend.CONFIRMATION_WORD);
        assertNull(backend.getUnavailableReason());
        return backend;
    }

    private String assertRefused(@Nullable String confirmation, String expected) {
        SoftwareBackend backend = backend(confirmation);
        String reason = backend.getUnavailableReason();
        assertNotNull(reason);
        assertTrue(String.valueOf(reason).contains(expected), reason);
        assertThrows(PlatformKeyException.class, () -> backend.load(NAME));
        return String.valueOf(reason);
    }

    private static KeyPair newKeyPair() {
        try (SoftwareTokenKey key = new SoftwareTokenKey("secp256r1")) {
            return key.getKeyPair();
        }
    }

    private void storeOneValue() throws PlatformKeyException {
        SoftwareBackend backend = availableBackend();
        backend.store(NAME, "s3cr3t".getBytes(StandardCharsets.UTF_8));
        backend.close();
    }

    @Test
    public void refusesToStartWithoutTheConfirmationWord() {
        for (String confirmation : new String[] { "", "insecure", "yes", " INSECURE" }) {
            String reason = assertRefused(confirmation, "NOT SECURE");
            assertTrue(reason.contains(SoftwareBackend.CONFIRMATION_WORD), reason);
        }
        assertRefused(null, "NOT SECURE");

        assertFalse(Files.exists(keyFile()));
    }

    @Test
    public void storesAndLoadsValues() throws PlatformKeyException {
        SoftwareBackend backend = availableBackend();

        backend.store(NAME, "s3cr3t".getBytes(StandardCharsets.UTF_8));

        assertEquals("s3cr3t", new String(backend.load(NAME).orElseThrow(), StandardCharsets.UTF_8));
        assertTrue(backend.load("org.openhab.secrets.missing").isEmpty());
        assertTrue(backend.isWritable());
        assertEquals(SoftwareBackend.ID, backend.getBackendId());
    }

    @Test
    public void storesNoPlaintext() throws PlatformKeyException, IOException {
        storeOneValue();

        String blob = new String(Files.readAllBytes(sealedDirectory().resolve(NAME)), StandardCharsets.ISO_8859_1);
        assertFalse(blob.contains("s3cr3t"));
        assertTrue(blob.startsWith("OHPK"));
    }

    @Test
    public void reusesTheKeyAfterARestart() throws PlatformKeyException, IOException {
        storeOneValue();
        byte[] keyFile = Files.readAllBytes(keyFile());

        SoftwareBackend second = availableBackend();

        assertEquals("s3cr3t", new String(second.load(NAME).orElseThrow(), StandardCharsets.UTF_8));
        assertArrayEquals(keyFile, Files.readAllBytes(keyFile()));
    }

    @Test
    public void writesAKeystoreOutsideTheSealedDirectory() throws PlatformKeyException, IOException {
        storeOneValue();

        KeyStoreFile keyStore = new KeyStoreFile(Files.readAllBytes(keyFile()));
        assertTrue(
                new String(keyStore.open(Files.readString(passwordFile()).toCharArray()), StandardCharsets.ISO_8859_1)
                        .startsWith("OHSW"));
        assertFalse(Files.exists(oldKeyFile()));
        assertEquals(1, PlatformFiles.countSealedValues(sealedDirectory()));
    }

    @Test
    @DisabledOnOs(OS.WINDOWS)
    public void onlyTheOwnerCanReadTheKeyFile() throws PlatformKeyException, IOException {
        storeOneValue();

        assertEquals(Set.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE),
                Files.getPosixFilePermissions(keyFile()));
        assertEquals(Set.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE),
                Files.getPosixFilePermissions(passwordFile()));
        assertEquals(Set.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE,
                PosixFilePermission.OWNER_EXECUTE), Files.getPosixFilePermissions(keyFile().getParent()));
    }

    @Test
    public void createsNoNewKeyWhenTheKeyFileIsLostButSealedValuesExist() throws PlatformKeyException, IOException {
        storeOneValue();
        Files.delete(keyFile());

        String reason = assertRefused(SoftwareBackend.CONFIRMATION_WORD, "does not exist");

        assertTrue(reason.contains("1 sealed values"), reason);
        assertFalse(Files.exists(keyFile()));
    }

    @Test
    public void refusesACorruptKeystore() throws PlatformKeyException, IOException {
        storeOneValue();
        Files.writeString(keyFile(), "not a keystore");

        assertRefused(SoftwareBackend.CONFIRMATION_WORD, "Cannot use the software key");
        assertEquals("not a keystore", Files.readString(keyFile()));
    }

    @Test
    public void refusesAKeystoreWithoutItsPassword() throws PlatformKeyException, IOException {
        storeOneValue();
        Files.delete(passwordFile());

        assertRefused(SoftwareBackend.CONFIRMATION_WORD, "is missing");
        assertFalse(Files.exists(passwordFile()));
    }

    /** As the alphas before the keystore did it */
    private void useTheOldKeyFile() throws PlatformKeyException, IOException {
        storeOneValue();
        byte[] key = new KeyStoreFile(Files.readAllBytes(keyFile()))
                .open(Files.readString(passwordFile()).toCharArray());
        Files.write(oldKeyFile(), key);
        Files.delete(keyFile());
        Files.delete(passwordFile());
    }

    @Test
    public void movesAnOldKeyToAKeystore() throws PlatformKeyException, IOException {
        useTheOldKeyFile();

        SoftwareBackend backend = availableBackend();

        assertEquals("s3cr3t", new String(backend.load(NAME).orElseThrow(), StandardCharsets.UTF_8));
        assertFalse(Files.exists(oldKeyFile()));
        assertEquals("s3cr3t", new String(availableBackend().load(NAME).orElseThrow(), StandardCharsets.UTF_8));
    }

    @Test
    public void finishesAMoveThatWasInterrupted() throws PlatformKeyException, IOException {
        useTheOldKeyFile();
        byte[] oldKey = Files.readAllBytes(oldKeyFile());
        // the password was written, but not the keystore
        Files.writeString(passwordFile(), "a-password-that-nothing-uses");
        assertEquals("s3cr3t", new String(availableBackend().load(NAME).orElseThrow(), StandardCharsets.UTF_8));

        // the keystore was written, but the old key not deleted
        Files.write(oldKeyFile(), oldKey);
        assertEquals("s3cr3t", new String(availableBackend().load(NAME).orElseThrow(), StandardCharsets.UTF_8));
        assertFalse(Files.exists(oldKeyFile()));
    }

    @Test
    public void keepsAnOldKeyThatIsNotTheKeyInTheKeystore() throws PlatformKeyException, IOException {
        storeOneValue();
        byte[] other = SoftwareBackend.encode(newKeyPair());
        Files.write(oldKeyFile(), other);

        assertEquals("s3cr3t", new String(availableBackend().load(NAME).orElseThrow(), StandardCharsets.UTF_8));
        assertArrayEquals(other, Files.readAllBytes(oldKeyFile()));
    }

    @Test
    public void refusesADamagedOldKeyFileAndKeepsIt() throws IOException, GeneralSecurityException {
        Files.createDirectories(keyFile().getParent());
        Files.writeString(oldKeyFile(), "not a key file");
        assertRefused(SoftwareBackend.CONFIRMATION_WORD, "not a software key file");

        KeyPair first = newKeyPair();
        KeyPair second = newKeyPair();
        Files.write(oldKeyFile(), SoftwareBackend.encode(new KeyPair(second.getPublic(), first.getPrivate())));
        assertRefused(SoftwareBackend.CONFIRMATION_WORD, "Cannot use the software key");

        assertTrue(Files.exists(oldKeyFile()));
        assertFalse(Files.exists(keyFile()));
    }

    @Test
    public void encodesAndDecodesTheKeyFile() throws GeneralSecurityException {
        KeyPair keyPair = newKeyPair();
        byte[] file = SoftwareBackend.encode(keyPair);

        KeyPair decoded = SoftwareBackend.decode(file);

        assertArrayEquals(keyPair.getPublic().getEncoded(), decoded.getPublic().getEncoded());
        assertArrayEquals(keyPair.getPrivate().getEncoded(), decoded.getPrivate().getEncoded());
        assertThrows(GeneralSecurityException.class, () -> SoftwareBackend.decode(new byte[] { 'O', 'H', 'S', 'W' }));
        byte[] longer = new byte[file.length + 1];
        System.arraycopy(file, 0, longer, 0, file.length);
        assertThrows(GeneralSecurityException.class, () -> SoftwareBackend.decode(longer));
    }

    @Test
    public void refusesInvalidNamesAndLargeValues() {
        SoftwareBackend backend = availableBackend();

        assertThrows(IllegalArgumentException.class, () -> backend.store("../escape", new byte[1]));
        assertThrows(PlatformKeyException.class,
                () -> backend.store(NAME, new byte[SoftwareBackend.MAX_PLAINTEXT_SIZE + 1]));
    }
}
