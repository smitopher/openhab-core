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
import static org.junit.jupiter.api.Assumptions.assumeFalse;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.security.GeneralSecurityException;
import java.util.Set;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.openhab.core.secrets.PlatformKeyException;

/**
 * Tests for {@link SecureEnclaveBackend}, with software keys in place of the Secure Enclave.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
public class SecureEnclaveBackendTest {

    private static final String NAME = "org.openhab.secrets.openbao";

    private @TempDir @NonNullByDefault({}) Path tempDir;

    private final FakeSecureEnclaveProvider provider = new FakeSecureEnclaveProvider();

    private Path sealedDirectory() {
        return tempDir.resolve("platform");
    }

    private Path keyFile() {
        return tempDir.resolve("secure-enclave").resolve(SecureEnclaveBackend.KEY_FILE_NAME);
    }

    private SecureEnclaveBackend backend() {
        return new SecureEnclaveBackend(sealedDirectory(), tempDir.resolve("secure-enclave"), provider::open);
    }

    private SecureEnclaveBackend availableBackend() {
        SecureEnclaveBackend backend = backend();
        assertNull(backend.getUnavailableReason());
        return backend;
    }

    private String assertRefused(String expected) {
        SecureEnclaveBackend backend = backend();
        String reason = backend.getUnavailableReason();
        assertNotNull(reason);
        assertTrue(String.valueOf(reason).contains(expected), reason);
        assertThrows(PlatformKeyException.class, () -> backend.load(NAME));
        return String.valueOf(reason);
    }

    private void storeOneValue() throws PlatformKeyException {
        SecureEnclaveBackend backend = availableBackend();
        backend.store(NAME, "s3cr3t".getBytes(StandardCharsets.UTF_8));
        backend.close();
    }

    @Test
    @DisabledOnOs(OS.MAC)
    public void isUnavailableOffMacOs() {
        SecureEnclaveBackend backend = new SecureEnclaveBackend(sealedDirectory(), tempDir.resolve("secure-enclave"),
                SecureEnclaveBackend::openPlatformProvider);

        String reason = backend.getUnavailableReason();

        assertNotNull(reason);
        assertTrue(String.valueOf(reason).contains("needs macOS"), reason);
    }

    @Test
    public void storesAndLoadsValues() throws PlatformKeyException {
        SecureEnclaveBackend backend = availableBackend();

        backend.store(NAME, "s3cr3t".getBytes(StandardCharsets.UTF_8));

        assertEquals("s3cr3t", new String(backend.load(NAME).orElseThrow(), StandardCharsets.UTF_8));
        assertTrue(backend.load("org.openhab.secrets.missing").isEmpty());
        assertTrue(backend.isWritable());
        assertEquals(SecureEnclaveBackend.ID, backend.getBackendId());
    }

    @Test
    public void storesNoPlaintext() throws PlatformKeyException, IOException {
        storeOneValue();

        String blob = new String(Files.readAllBytes(sealedDirectory().resolve(NAME)), StandardCharsets.ISO_8859_1);
        assertFalse(blob.contains("s3cr3t"));
        assertTrue(blob.startsWith("OHPK"));
    }

    @Test
    public void createsTheKeyOnceAndReusesItAfterARestart() throws PlatformKeyException {
        storeOneValue();

        SecureEnclaveBackend second = availableBackend();

        assertEquals(1, provider.createdKeys);
        assertEquals("s3cr3t", new String(second.load(NAME).orElseThrow(), StandardCharsets.UTF_8));
    }

    @Test
    public void writesTheKeyFileOutsideTheSealedDirectory() throws PlatformKeyException, IOException {
        storeOneValue();

        assertTrue(Files.isRegularFile(keyFile()));
        assertTrue(new String(Files.readAllBytes(keyFile()), StandardCharsets.ISO_8859_1).startsWith("OHSE"));
        assertEquals(1, PlatformFiles.countSealedValues(sealedDirectory()));
    }

    @Test
    public void reportsAKeyThatTheSecureEnclaveCannotLoad() throws PlatformKeyException {
        storeOneValue();
        provider.keys.clear();

        assertRefused("Cannot use the Secure Enclave key in");
        assertEquals(1, provider.createdKeys);
    }

    @Test
    public void refusesALoadedKeyWithAnotherPublicKey() throws PlatformKeyException {
        storeOneValue();
        provider.loadCreatesNewKey = true;

        assertRefused("does not match the public key");
    }

    @Test
    public void refusesAKeyThatFailsTheSelfTest() throws PlatformKeyException {
        storeOneValue();
        provider.agreementFails = true;

        assertRefused("CryptoTokenKit error -3");
    }

    @Test
    @DisabledOnOs(OS.WINDOWS)
    public void namesTheUserWhenTheDirectoryOfAnotherUserIsUnreadable() throws Exception {
        storeOneValue();
        Files.delete(keyFile());
        Set<PosixFilePermission> permissions = Files.getPosixFilePermissions(sealedDirectory());
        Files.setPosixFilePermissions(sealedDirectory(), Set.of());
        try {
            assumeFalse(Files.isReadable(sealedDirectory()), "the test user can read every directory");

            String reason = assertRefused("cannot read the directory");

            assertTrue(reason.contains("Run openHAB as that user again"), reason);
        } finally {
            Files.setPosixFilePermissions(sealedDirectory(), permissions);
        }
    }

    @Test
    public void createsNoNewKeyWhenTheKeyFileIsLostButSealedValuesExist() throws PlatformKeyException, IOException {
        storeOneValue();
        Files.delete(keyFile());

        String reason = assertRefused("does not exist");

        assertTrue(reason.contains("1 sealed values"), reason);
        assertEquals(1, provider.createdKeys);
        assertFalse(Files.exists(keyFile()));
    }

    @Test
    public void refusesACorruptKeyFile() throws IOException {
        Files.createDirectories(keyFile().getParent());
        Files.writeString(keyFile(), "not a key file");

        assertRefused("not a Secure Enclave key file");
        assertEquals(0, provider.createdKeys);
    }

    @Test
    public void refusesAKeyOutsideTheSecureEnclave() {
        provider.tokenId = "com.example.softtoken";

        assertRefused("not in the Secure Enclave");
        assertFalse(Files.exists(keyFile()));
    }

    @Test
    public void refusesAnExportableKey() {
        provider.exportable = true;

        assertRefused("can be exported");
        assertFalse(Files.exists(keyFile()));
    }

    @Test
    public void reportsWhyTheProviderCannotBeOpened() {
        provider.openFailure = new GeneralSecurityException("Cannot call the Security framework through JNA");

        assertRefused("Cannot call the Security framework");
    }

    @Test
    public void opensTheProviderOnce() {
        SecureEnclaveBackend backend = backend();

        backend.getUnavailableReason();
        backend.getUnavailableReason();

        assertEquals(1, provider.opens);
    }

    @Test
    public void closesTheKeyOnCloseAndOnFailure() throws PlatformKeyException {
        SecureEnclaveBackend backend = availableBackend();
        backend.close();
        assertTrue(provider.handedOut.get(0).closed);

        provider.agreementFails = true;
        assertRefused("CryptoTokenKit error -3");
        assertTrue(provider.handedOut.get(1).closed);
    }

    @Test
    public void refusesInvalidNamesAndLargeValues() {
        SecureEnclaveBackend backend = availableBackend();

        assertThrows(IllegalArgumentException.class, () -> backend.load("../escape"));
        assertThrows(PlatformKeyException.class,
                () -> backend.store(NAME, new byte[SecureEnclaveBackend.MAX_PLAINTEXT_SIZE + 1]));
    }

    @Test
    public void encodesAndDecodesTheKeyFile() throws GeneralSecurityException {
        byte[] id = { 1, 2, 3 };
        byte[] publicKey = new byte[SecureEnclaveTokenKey.X963_SIZE];
        publicKey[0] = 4;

        SecureEnclaveBackend.StoredKey decoded = SecureEnclaveBackend.StoredKey
                .decode(new SecureEnclaveBackend.StoredKey(id, publicKey).encode());

        assertArrayEquals(id, decoded.tokenObjectId());
        assertArrayEquals(publicKey, decoded.publicKey());
        byte[] truncated = new SecureEnclaveBackend.StoredKey(id, publicKey).encode();
        assertThrows(GeneralSecurityException.class,
                () -> SecureEnclaveBackend.StoredKey.decode(java.util.Arrays.copyOf(truncated, truncated.length - 1)));
    }
}
