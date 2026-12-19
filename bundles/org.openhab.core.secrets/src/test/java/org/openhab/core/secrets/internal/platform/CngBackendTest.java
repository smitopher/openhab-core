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
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.security.GeneralSecurityException;
import java.util.List;
import java.util.Set;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.openhab.core.secrets.PlatformKeyException;

/**
 * Tests for {@link CngBackend}, with software keys in place of the TPM.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
public class CngBackendTest {

    private static final String NAME = "org.openhab.secrets.openbao";

    private @TempDir @NonNullByDefault({}) Path tempDir;

    private final FakeCngProvider provider = new FakeCngProvider();

    private CngBackend backend(@Nullable String keyName) {
        return new CngBackend(keyName, tempDir.resolve("platform"), provider::open);
    }

    private CngBackend availableBackend() {
        CngBackend backend = backend(null);
        assertNull(backend.getUnavailableReason());
        return backend;
    }

    @Test
    @DisabledOnOs(OS.WINDOWS)
    public void isUnavailableOffWindows() {
        CngBackend backend = new CngBackend(null, tempDir, CngBackend::openPlatformProvider);

        String reason = backend.getUnavailableReason();

        assertNotNull(reason);
        assertTrue(String.valueOf(reason).contains("needs Windows"), reason);
        assertThrows(PlatformKeyException.class, () -> backend.load(NAME));
    }

    @Test
    public void storesAndLoadsValues() throws PlatformKeyException {
        CngBackend backend = availableBackend();

        backend.store(NAME, "s3cr3t".getBytes(StandardCharsets.UTF_8));

        assertEquals("s3cr3t", new String(backend.load(NAME).orElseThrow(), StandardCharsets.UTF_8));
        assertTrue(backend.isWritable());
        assertEquals(CngBackend.ID, backend.getBackendId());
    }

    @Test
    public void storesNoPlaintext() throws PlatformKeyException, IOException {
        CngBackend backend = availableBackend();

        backend.store(NAME, "s3cr3t".getBytes(StandardCharsets.UTF_8));

        String blob = new String(Files.readAllBytes(tempDir.resolve("platform").resolve(NAME)),
                StandardCharsets.ISO_8859_1);
        assertFalse(blob.contains("s3cr3t"));
        assertTrue(blob.startsWith("OHPK"));
    }

    @Test
    public void createsTheKeyOnceAndReusesItAfterARestart() throws PlatformKeyException {
        CngBackend first = availableBackend();
        first.store(NAME, "s3cr3t".getBytes(StandardCharsets.UTF_8));
        first.close();

        CngBackend second = availableBackend();

        assertEquals(List.of(CngBackend.DEFAULT_KEY_NAME), provider.createdKeys);
        assertEquals("s3cr3t", new String(second.load(NAME).orElseThrow(), StandardCharsets.UTF_8));
    }

    @Test
    public void usesTheConfiguredKeyName() {
        assertNull(backend("openHAB test").getUnavailableReason());

        assertEquals(List.of("openHAB test"), provider.createdKeys);
    }

    @Test
    public void createsNoNewKeyWhenTheKeyIsLostButSealedValuesExist() throws PlatformKeyException {
        CngBackend first = availableBackend();
        first.store(NAME, "s3cr3t".getBytes(StandardCharsets.UTF_8));
        first.close();
        provider.keys.clear();

        CngBackend second = backend(null);
        String reason = second.getUnavailableReason();

        assertNotNull(reason);
        assertTrue(String.valueOf(reason).contains("does not exist"), reason);
        assertTrue(String.valueOf(reason).contains("1 sealed values"), reason);
        assertEquals(List.of(CngBackend.DEFAULT_KEY_NAME), provider.createdKeys);
        assertTrue(provider.closed);
        assertThrows(PlatformKeyException.class, () -> second.load(NAME));
    }

    @Test
    @DisabledOnOs(OS.WINDOWS)
    public void namesTheServiceAccountWhenTheDirectoryOfAnotherAccountIsUnreadable() throws Exception {
        CngBackend first = availableBackend();
        first.store(NAME, "s3cr3t".getBytes(StandardCharsets.UTF_8));
        first.close();
        provider.keys.clear();
        Path directory = tempDir.resolve("platform");
        Set<PosixFilePermission> permissions = Files.getPosixFilePermissions(directory);
        Files.setPosixFilePermissions(directory, Set.of());
        try {
            assumeFalse(Files.isReadable(directory), "the test user can read every directory");

            String reason = backend(null).getUnavailableReason();

            assertNotNull(reason);
            assertTrue(String.valueOf(reason).contains("cannot read the directory"), reason);
            assertTrue(String.valueOf(reason).contains("Run the openHAB service as that account again"), reason);
        } finally {
            Files.setPosixFilePermissions(directory, permissions);
        }
    }

    @Test
    public void ignoresTemporaryFilesAndOtherEntriesWhenItCreatesTheKey() throws IOException {
        Path directory = Files.createDirectories(tempDir.resolve("platform"));
        Files.writeString(directory.resolve(".1234.tmp"), "partial");
        Files.createDirectory(directory.resolve("subdirectory"));

        assertNull(backend(null).getUnavailableReason());

        assertEquals(List.of(CngBackend.DEFAULT_KEY_NAME), provider.createdKeys);
    }

    @Test
    public void cannotOpenValuesOfAnotherKey() throws PlatformKeyException, GeneralSecurityException {
        CngBackend first = backend("first key");
        assertNull(first.getUnavailableReason());
        first.store(NAME, "s3cr3t".getBytes(StandardCharsets.UTF_8));
        first.close();
        provider.createKey("second key").close();

        CngBackend second = backend("second key");
        assertNull(second.getUnavailableReason());

        assertThrows(PlatformKeyException.class, () -> second.load(NAME));
    }

    @Test
    public void returnsEmptyForMissingValue() throws PlatformKeyException {
        assertTrue(availableBackend().load(NAME).isEmpty());
    }

    @Test
    public void refusesBlobCopiedToAnotherName() throws PlatformKeyException, IOException {
        CngBackend backend = availableBackend();
        backend.store(NAME, "s3cr3t".getBytes(StandardCharsets.UTF_8));
        Path directory = tempDir.resolve("platform");

        Files.copy(directory.resolve(NAME), directory.resolve("org.openhab.secrets.other"));

        assertThrows(PlatformKeyException.class, () -> backend.load("org.openhab.secrets.other"));
    }

    @Test
    public void refusesInvalidNamesAndLargeValues() {
        CngBackend backend = availableBackend();

        assertThrows(IllegalArgumentException.class, () -> backend.load("../escape"));
        assertThrows(IllegalArgumentException.class, () -> backend.store("../escape", new byte[1]));
        assertThrows(PlatformKeyException.class,
                () -> backend.store(NAME, new byte[CngBackend.MAX_PLAINTEXT_SIZE + 1]));
    }

    @Test
    public void refusesASoftwareProviderAndCreatesNoKey() {
        provider.implementationType = CngProvider.IMPL_SOFTWARE_FLAG;

        assertRefused("does not keep keys in hardware");
        assertTrue(provider.createdKeys.isEmpty());
    }

    @Test
    public void refusesAProviderThatReportsSoftwareAndHardware() {
        provider.implementationType = CngProvider.IMPL_HARDWARE_FLAG | CngProvider.IMPL_SOFTWARE_FLAG;

        assertRefused("does not keep keys in hardware");
    }

    @Test
    public void refusesAnExportableKey() {
        provider.exportPolicy = 0x1;

        assertRefused("can be exported");
    }

    @Test
    public void refusesAKeyThatIsNotEcdhP256() {
        provider.publicBlob = ByteBuffer.allocate(8 + 64).order(ByteOrder.LITTLE_ENDIAN).putInt(0x31534345).putInt(32)
                .array();

        assertRefused("not an ECDH P-256 key");
    }

    @Test
    public void refusesTpm12BeforeItCreatesAKey() {
        provider.platformType = "TPM-Version:1.2 -Level:2-Revision:116-VendorID:'IFX '-Firmware:4.40";

        assertRefused("needs TPM 2.0, but this host has TPM 1.2");
        assertTrue(provider.createdKeys.isEmpty());
    }

    @Test
    public void continuesWhenTheTpmVersionIsUnknown() {
        provider.platformType = "unexpected format";
        assertNull(backend("first").getUnavailableReason());

        provider.platformTypeFailure = new GeneralSecurityException("NTE_NOT_SUPPORTED");
        assertNull(backend("second").getUnavailableReason());

        assertEquals(List.of("first", "second"), provider.createdKeys);
    }

    @Test
    public void reportsWhyTheProviderCannotBeOpened() {
        provider.openFailure = new GeneralSecurityException("NCryptOpenStorageProvider failed with 0x80284001");
        CngBackend backend = backend(null);

        assertEquals("NCryptOpenStorageProvider failed with 0x80284001", backend.getUnavailableReason());
        assertTrue(provider.createdKeys.isEmpty());
    }

    @Test
    public void opensTheProviderOnlyOnce() {
        CngBackend backend = availableBackend();

        assertNull(backend.getUnavailableReason());

        assertEquals(1, provider.opens);
    }

    @Test
    public void closesTheKeyAndTheProvider() {
        CngBackend backend = availableBackend();

        backend.close();

        assertTrue(provider.closed);
        assertTrue(provider.openedKeys.get(0).closed);
        assertThrows(PlatformKeyException.class, () -> backend.load(NAME));
    }

    private void assertRefused(String expected) {
        CngBackend backend = backend(null);

        String reason = backend.getUnavailableReason();

        assertNotNull(reason);
        assertTrue(String.valueOf(reason).contains(expected), reason);
        assertTrue(provider.closed);
        assertTrue(provider.openedKeys.stream().allMatch(key -> key.closed));
        assertThrows(PlatformKeyException.class, () -> backend.store(NAME, new byte[1]));
    }
}
