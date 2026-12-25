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
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.openhab.core.secrets.PlatformKeyException;

/**
 * Tests for {@link SystemdCredsBackend}.
 * <p>
 * The encrypted copies follow struct encrypted_credential_header in systemd's creds-util.c: a 16-byte seal type,
 * four 32-bit sizes and the IV, base64 encoded with line breaks.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
public class SystemdCredsBackendTest {

    private static final String NAME = "org.openhab.secrets.openbao";
    static final String BY_TPM2_HMAC = "0c7cc07b117645919c4b0bea08bc20fe";
    private static final String BY_TPM2_HMAC_WITH_PK = "faf7eb9341e3412ca1a436f95a29362f";
    private static final String BY_HOST_AND_TPM2_HMAC = "93a894094874449090caf2fc93cab553";
    private static final String BY_HOST_AND_TPM2_HMAC_WITH_PK = "af4950a849134eb1a73846304ff30c05";
    static final String BY_HOST = "5a1c6a86df9d4096b1d5a65e0862f19a";
    private static final String BY_HOST_SCOPED = "55b9ed1d38594d43a8319d2ebb332ac6";
    private static final String BY_NULL = "058469daf6f54324800549da0f8ea2fb";

    private @TempDir @NonNullByDefault({}) Path tempDir;
    private @NonNullByDefault({}) Path credentialsDirectory;
    private @NonNullByDefault({}) Path encryptedDirectory;
    private @NonNullByDefault({}) SystemdCredsBackend backend;

    @BeforeEach
    public void setUp() throws IOException {
        credentialsDirectory = Files.createDirectory(tempDir.resolve("credentials"));
        encryptedDirectory = Files.createDirectory(tempDir.resolve("credstore.encrypted"));
        backend = new SystemdCredsBackend(credentialsDirectory.toString(), encryptedDirectory);
    }

    /**
     * Builds an encrypted credential as systemd-creds writes it. Only the header matters to the backend.
     */
    static String encryptedCredential(String sealType) {
        byte[] blob = new byte[256];
        System.arraycopy(HexFormat.of().parseHex(sealType), 0, blob, 0, 16);
        blob[16] = 32; // key_size
        blob[20] = 16; // block_size
        blob[24] = 12; // iv_size
        blob[28] = 16; // tag_size
        return Base64.getMimeEncoder(79, "\n".getBytes(StandardCharsets.US_ASCII)).encodeToString(blob) + "\n";
    }

    private void provide(String name, String sealType, String plaintext) throws IOException {
        Files.writeString(encryptedDirectory.resolve(name), encryptedCredential(sealType));
        Files.writeString(credentialsDirectory.resolve(name), plaintext);
    }

    private String loadFailure(String name) {
        return String.valueOf(assertThrows(PlatformKeyException.class, () -> backend.load(name)).getMessage());
    }

    @ParameterizedTest
    @ValueSource(strings = { BY_TPM2_HMAC, BY_TPM2_HMAC_WITH_PK })
    public void loadsCredentialThatTheTpmProtects(String sealType) throws IOException, PlatformKeyException {
        provide(NAME, sealType, "s3cr3t");

        Optional<byte[]> value = backend.load(NAME);

        assertTrue(value.isPresent());
        assertEquals("s3cr3t", new String(value.get(), StandardCharsets.UTF_8));
    }

    @ParameterizedTest
    @ValueSource(strings = { BY_HOST, BY_HOST_SCOPED, BY_NULL, BY_HOST_AND_TPM2_HMAC, BY_HOST_AND_TPM2_HMAC_WITH_PK })
    public void refusesCredentialNotSealedByTpmAlone(String sealType) throws IOException {
        provide(NAME, sealType, "s3cr3t");

        String message = loadFailure(NAME);

        assertTrue(message.contains("--with-key=tpm2"), message);
        assertFalse(message.contains("s3cr3t"), message);
    }

    @Test
    public void acceptsOnlyTpmOnlySealTypes() {
        assertEquals(4, SystemdCredsBackend.TPM_SEAL_TYPES.size());
        assertFalse(SystemdCredsBackend.TPM_SEAL_TYPES.contains(BY_HOST_AND_TPM2_HMAC));
        assertFalse(SystemdCredsBackend.TPM_SEAL_TYPES.contains(BY_HOST));
        assertFalse(SystemdCredsBackend.TPM_SEAL_TYPES.contains(BY_HOST_SCOPED));
        assertFalse(SystemdCredsBackend.TPM_SEAL_TYPES.contains(BY_NULL));
    }

    @Test
    public void refusesCredentialWithoutEncryptedCopy() throws IOException {
        Files.writeString(credentialsDirectory.resolve(NAME), "s3cr3t");

        assertTrue(loadFailure(NAME).contains("No encrypted copy"));
    }

    @Test
    public void missingCredentialIsEmpty() throws PlatformKeyException {
        assertEquals(Optional.empty(), backend.load(NAME));
    }

    @Test
    public void reportsEncryptedCopyThatTheServiceDidNotLoad() throws IOException {
        Files.writeString(encryptedDirectory.resolve(NAME), encryptedCredential(BY_TPM2_HMAC));

        assertTrue(
                loadFailure(NAME).contains("LoadCredentialEncrypted=" + NAME + ":" + encryptedDirectory.resolve(NAME)));
    }

    @Test
    public void refusesEncryptedCopyThatIsNotACredential() throws IOException {
        Files.writeString(credentialsDirectory.resolve(NAME), "s3cr3t");
        Files.writeString(encryptedDirectory.resolve(NAME), "c2hvcnQ=\n");

        assertTrue(loadFailure(NAME).contains("is not a systemd credential"));
    }

    @Test
    public void refusesLinks() throws IOException {
        provide("target", BY_TPM2_HMAC, "s3cr3t");
        Files.createSymbolicLink(credentialsDirectory.resolve(NAME), credentialsDirectory.resolve("target"));
        Files.createSymbolicLink(encryptedDirectory.resolve(NAME), encryptedDirectory.resolve("target"));

        assertTrue(loadFailure(NAME).contains("is not a regular file"));

        Files.delete(credentialsDirectory.resolve(NAME));
        Files.writeString(credentialsDirectory.resolve(NAME), "s3cr3t");

        assertTrue(loadFailure(NAME).contains("is not a regular file"));
    }

    @ParameterizedTest
    @ValueSource(strings = { "", "../etc/passwd", "a/b", ".hidden", "name with space" })
    public void refusesInvalidNames(String name) {
        assertThrows(IllegalArgumentException.class, () -> backend.load(name));
        assertThrows(IllegalArgumentException.class, () -> backend.store(name, new byte[1]));
    }

    @Test
    public void isReadOnly() {
        assertFalse(backend.isWritable());
        assertThrows(UnsupportedOperationException.class, () -> backend.store(NAME, new byte[1]));
    }

    @Test
    public void needsCredentialsDirectory() throws IOException {
        assertNull(backend.getUnavailableReason());
        assertNotNull(new SystemdCredsBackend(null, encryptedDirectory).getUnavailableReason());
        assertNotNull(new SystemdCredsBackend("", encryptedDirectory).getUnavailableReason());
        Path file = Files.writeString(tempDir.resolve("file"), "x");
        assertNotNull(new SystemdCredsBackend(file.toString(), encryptedDirectory).getUnavailableReason());
    }

    @Test
    public void isEmptyButAvailableWhileRootCanSetItUp() throws Exception {
        for (SystemdCredsBackend unused : List.of(new SystemdCredsBackend(null, encryptedDirectory, true),
                new SystemdCredsBackend("", encryptedDirectory, true))) {
            assertNull(unused.getUnavailableReason());
            assertTrue(unused.load(NAME).isEmpty());
        }

        // root sealed the key, but did not change or restart the service
        Files.writeString(encryptedDirectory.resolve(NAME), encryptedCredential(BY_TPM2_HMAC));
        backend = new SystemdCredsBackend(null, encryptedDirectory, true);
        assertTrue(loadFailure(NAME).contains("LoadCredentialEncrypted="));
    }

    private Path root(String controlGroup, String... files) throws IOException {
        Path root = Files.createTempDirectory(tempDir, "root");
        Files.createDirectories(root.resolve("proc/self"));
        Files.writeString(root.resolve("proc/self/cgroup"), controlGroup);
        for (String file : files) {
            Files.createDirectories(root.resolve(file).getParent());
            Files.writeString(root.resolve(file), "");
        }
        return root;
    }

    @Test
    public void rootCanSetItUpOnlyForASystemServiceWithATpm() throws IOException {
        String service = "0::/system.slice/openhab.service\n";
        String tpm = "sys/class/tpmrm/tpmrm0";
        String program = "usr/bin/systemd-creds";
        assertTrue(SystemdCredsBackend.canBeSetUp(root(service, tpm, program)));
        assertTrue(SystemdCredsBackend.canBeSetUp(root(service, "dev/tpmrm0", program, "run/systemd/container")));
        assertTrue(SystemdCredsBackend
                .canBeSetUp(root("12:cpu:/\n1:name=systemd:/system.slice/openhab.service\n", tpm, program)));

        assertFalse(SystemdCredsBackend.canBeSetUp(root(service, program)));
        assertFalse(SystemdCredsBackend.canBeSetUp(root(service, tpm)));
        // the TPM of the container host
        assertFalse(SystemdCredsBackend.canBeSetUp(root(service, tpm, program, "run/systemd/container")));
        assertFalse(SystemdCredsBackend.canBeSetUp(root(service, tpm, program, ".dockerenv")));
        assertFalse(SystemdCredsBackend.canBeSetUp(root(service, tpm, program, "run/.containerenv")));
        // a container without systemd, a terminal and a service of a user
        assertFalse(SystemdCredsBackend.canBeSetUp(root("0::/\n", tpm, program)));
        assertFalse(
                SystemdCredsBackend.canBeSetUp(root("0::/user.slice/user-1000.slice/session-3.scope\n", tpm, program)));
        assertFalse(SystemdCredsBackend.canBeSetUp(
                root("0::/user.slice/user-1000.slice/user@1000.service/app.slice/openhab.service\n", tpm, program)));
        assertFalse(SystemdCredsBackend.canBeSetUp(tempDir));
    }

    @Test
    public void aCredentialOfAnotherPurposeDoesNotCount() throws IOException {
        Path loaded = Files.createDirectory(tempDir.resolve("loaded"));
        Path sealed = Files.createDirectory(tempDir.resolve("sealed"));
        assertFalse(SystemdCredsBackend.hasCredential(tempDir.resolve("missing"), sealed));
        Files.writeString(loaded.resolve("tls-key"), "");
        Files.writeString(sealed.resolve(NAME), "");
        assertFalse(SystemdCredsBackend.hasCredential(loaded, sealed));
        Files.writeString(loaded.resolve(NAME), "");
        assertTrue(SystemdCredsBackend.hasCredential(loaded, sealed));
    }
}
