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
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermissions;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.openhab.core.secrets.PlatformKeyException;

/**
 * Tests for {@link Pkcs11Pin}.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
public class Pkcs11PinTest {

    private static final String CREDENTIAL = "pkcs11-pin";

    private @TempDir @NonNullByDefault({}) Path tempDir;
    private @NonNullByDefault({}) Path credentialsDirectory;
    private @NonNullByDefault({}) Path encryptedDirectory;
    private @NonNullByDefault({}) SystemdCredsBackend credentials;
    private @NonNullByDefault({}) String pinFile;

    @BeforeEach
    public void setUp() throws IOException {
        credentialsDirectory = Files.createDirectory(tempDir.resolve("credentials"));
        encryptedDirectory = Files.createDirectory(tempDir.resolve("credstore.openhab"));
        credentials = new SystemdCredsBackend(credentialsDirectory.toString(), encryptedDirectory);
        Path file = Files.writeString(tempDir.resolve("pin"), "123456\n");
        // The PIN file must not be readable by every user
        if (Files.getFileStore(file).supportsFileAttributeView(PosixFileAttributeView.class)) {
            Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-------"));
        }
        pinFile = file.toString();
    }

    private void provideCredential(String sealType, String pin) throws IOException {
        Files.writeString(encryptedDirectory.resolve(CREDENTIAL),
                SystemdCredsBackendTest.encryptedCredential(sealType));
        Files.writeString(credentialsDirectory.resolve(CREDENTIAL), pin);
    }

    private String failure(@Nullable String pinFile, @Nullable String pinCredential, boolean tpmCanSealPin) {
        return String.valueOf(assertThrows(PlatformKeyException.class,
                () -> Pkcs11Pin.read(pinFile, pinCredential, credentials, tpmCanSealPin)).getMessage());
    }

    @Test
    public void readsPinFromCredentialThatTheTpmProtects() throws IOException, PlatformKeyException {
        provideCredential(SystemdCredsBackendTest.BY_TPM2_HMAC, "654321\r\n");

        assertArrayEquals("654321".toCharArray(), Pkcs11Pin.read(null, CREDENTIAL, credentials, true));
    }

    @Test
    public void refusesCredentialThatTheTpmAloneDoesNotProtect() throws IOException {
        provideCredential(SystemdCredsBackendTest.BY_HOST, "654321");

        String message = failure(null, CREDENTIAL, true);

        assertTrue(message.contains("--with-key=tpm2"), message);
        assertFalse(message.contains("654321"), message);
    }

    @Test
    public void refusesPinFileOnHostWithTpm() {
        String message = failure(pinFile, null, true);

        assertTrue(message.contains("has a TPM"), message);
    }

    @Test
    public void reportsTheMissingSourceForTheHost() {
        assertEquals("No PIN credential is configured", failure(null, null, true));
        assertEquals("No PIN file is configured", failure(null, null, false));
    }

    @Test
    public void detectsTpmFromSysfsWhenDeviceNodesAreHidden() throws IOException {
        Path root = Files.createDirectory(tempDir.resolve("root"));
        Files.createDirectories(root.resolve("run/systemd/system"));
        assertFalse(Pkcs11Pin.tpmCanSealPin(root));

        Files.createDirectories(root.resolve("sys/class/tpm/tpm0"));

        assertTrue(Pkcs11Pin.tpmCanSealPin(root));
    }

    @Test
    public void detectsTpmFromDeviceNode() throws IOException {
        Path root = Files.createDirectory(tempDir.resolve("root"));
        Files.createDirectories(root.resolve("run/systemd/system"));
        Files.createDirectories(root.resolve("dev"));
        Files.writeString(root.resolve("dev/tpmrm0"), "");

        assertTrue(Pkcs11Pin.tpmCanSealPin(root));
    }

    @Test
    public void allowsPinFileWithoutSystemd() throws IOException {
        Path root = Files.createDirectory(tempDir.resolve("root"));
        Files.createDirectories(root.resolve("sys/class/tpm/tpm0"));
        Files.createDirectories(root.resolve("dev"));
        Files.writeString(root.resolve("dev/tpmrm0"), "");

        assertFalse(Pkcs11Pin.tpmCanSealPin(root));
    }

    @Test
    public void readsPinFileOnHostWithoutTpm() throws PlatformKeyException {
        assertArrayEquals("123456".toCharArray(), Pkcs11Pin.read(pinFile, null, credentials, false));
    }

    @Test
    public void refusesBothSources() throws IOException {
        provideCredential(SystemdCredsBackendTest.BY_TPM2_HMAC, "654321");

        assertTrue(failure(pinFile, CREDENTIAL, false).contains("not both"));
    }

    @Test
    public void reportsCredentialThatTheServiceDidNotLoad() {
        assertTrue(failure(null, CREDENTIAL, true).contains("has no PIN credential"));
    }

    @Test
    public void reportsMissingCredentialsDirectory() {
        credentials = new SystemdCredsBackend(null, encryptedDirectory);

        String message = failure(null, CREDENTIAL, true);

        assertTrue(message.startsWith("Cannot load the PIN credential: "), message);
        assertTrue(message.contains(SystemdCredsBackend.CREDENTIALS_DIRECTORY_VARIABLE), message);
    }

    @Test
    public void refusesInvalidCredentialName() {
        assertTrue(failure(null, "../pin", true).contains("is not valid"));
    }

    @Test
    public void refusesInvalidCredentialContent() throws IOException {
        provideCredential(SystemdCredsBackendTest.BY_TPM2_HMAC, "1".repeat(Pkcs11Pin.MAX_PIN_SIZE + 1));
        assertTrue(failure(null, CREDENTIAL, true).contains("is larger"));

        provideCredential(SystemdCredsBackendTest.BY_TPM2_HMAC, "\n");
        assertTrue(failure(null, CREDENTIAL, true).contains("is empty"));
    }
}
