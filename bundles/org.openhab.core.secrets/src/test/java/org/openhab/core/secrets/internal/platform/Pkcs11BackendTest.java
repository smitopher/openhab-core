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
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;
import java.security.interfaces.ECPublicKey;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.openhab.core.secrets.PlatformKeyException;

/**
 * Tests for {@link Pkcs11Backend}, with a software key in place of the token.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
public class Pkcs11BackendTest {

    private static final String NAME = "org.openhab.secrets.openbao";
    private static final String ALIAS = "X.509 Certificate for Key Management";

    private @TempDir @NonNullByDefault({}) Path tempDir;
    private @NonNullByDefault({}) Path library;
    private @NonNullByDefault({}) Path pinFile;
    private @NonNullByDefault({}) Path directory;

    private final SoftwareTokenKey token = new SoftwareTokenKey("secp256r1");
    private final FailingTokenKey failingToken = new FailingTokenKey();
    private final List<String> pins = new ArrayList<>();
    private final List<char[]> pinArrays = new ArrayList<>();
    private int slotListIndex = -1;
    private @Nullable PlatformKeyException openFailure;

    @BeforeEach
    public void setUp() throws IOException {
        library = Files.writeString(tempDir.resolve("libykcs11.so"), "");
        pinFile = privateFile("pin", "123456\n".getBytes(StandardCharsets.UTF_8));
        directory = tempDir.resolve("userdata").resolve("secrets").resolve("platform");
    }

    /**
     * Writes a file that only the owner can read, because the backend refuses a PIN file that every user can read.
     */
    private Path privateFile(String name, byte[] content) throws IOException {
        Path file = Files.write(tempDir.resolve(name), content);
        if (Files.getFileStore(file).supportsFileAttributeView(PosixFileAttributeView.class)) {
            Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-------"));
        }
        return file;
    }

    private Pkcs11Backend backend(@Nullable String library, @Nullable String slotListIndex, @Nullable String keyAlias,
            @Nullable String pinFile) {
        SystemdCredsBackend noCredentials = new SystemdCredsBackend(null, tempDir);
        return new Pkcs11Backend(library, slotListIndex, keyAlias,
                () -> Pkcs11Pin.read(pinFile, null, noCredentials, false), directory, (path, index, alias, pin) -> {
                    pins.add(new String(pin));
                    pinArrays.add(pin);
                    this.slotListIndex = index;
                    PlatformKeyException failure = openFailure;
                    if (failure != null) {
                        throw failure;
                    }
                    return token;
                });
    }

    private Pkcs11Backend availableBackend() {
        Pkcs11Backend backend = backend(library.toString(), null, ALIAS, pinFile.toString());
        assertNull(backend.getUnavailableReason());
        return backend;
    }

    @Test
    public void storesAndLoadsValues() throws PlatformKeyException {
        Pkcs11Backend backend = availableBackend();

        backend.store(NAME, "s3cr3t".getBytes(StandardCharsets.UTF_8));
        Optional<byte[]> value = backend.load(NAME);

        assertTrue(value.isPresent());
        assertEquals("s3cr3t", new String(value.get(), StandardCharsets.UTF_8));
        assertTrue(backend.isWritable());
        assertEquals(Pkcs11Backend.ID, backend.getBackendId());
    }

    @Test
    public void storesNoPlaintext() throws PlatformKeyException, IOException {
        Pkcs11Backend backend = availableBackend();

        backend.store(NAME, "s3cr3t".getBytes(StandardCharsets.UTF_8));

        String blob = new String(Files.readAllBytes(directory.resolve(NAME)), StandardCharsets.ISO_8859_1);
        assertFalse(blob.contains("s3cr3t"));
    }

    @Test
    public void replacesStoredValue() throws PlatformKeyException, IOException {
        Pkcs11Backend backend = availableBackend();

        backend.store(NAME, "old".getBytes(StandardCharsets.UTF_8));
        backend.store(NAME, "new".getBytes(StandardCharsets.UTF_8));

        assertEquals("new", new String(backend.load(NAME).orElseThrow(), StandardCharsets.UTF_8));
        try (var files = Files.list(directory)) {
            assertEquals(List.of(directory.resolve(NAME)), files.toList());
        }
    }

    @Test
    @DisabledOnOs(OS.WINDOWS)
    public void keepsBlobsPrivateToTheOpenHABUser() throws PlatformKeyException, IOException {
        Pkcs11Backend backend = availableBackend();

        backend.store(NAME, "s3cr3t".getBytes(StandardCharsets.UTF_8));

        assertEquals(Set.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE),
                Files.getPosixFilePermissions(directory.resolve(NAME)));
        assertEquals(Set.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE,
                PosixFilePermission.OWNER_EXECUTE), Files.getPosixFilePermissions(directory));
    }

    @Test
    public void returnsEmptyForMissingValue() throws PlatformKeyException {
        assertTrue(availableBackend().load(NAME).isEmpty());
    }

    @Test
    public void refusesBlobCopiedToAnotherName() throws PlatformKeyException, IOException {
        Pkcs11Backend backend = availableBackend();
        backend.store(NAME, "s3cr3t".getBytes(StandardCharsets.UTF_8));

        Files.copy(directory.resolve(NAME), directory.resolve("org.openhab.secrets.other"));

        assertThrows(PlatformKeyException.class, () -> backend.load("org.openhab.secrets.other"));
    }

    @Test
    @DisabledOnOs(OS.WINDOWS)
    public void doesNotFollowLinks() throws PlatformKeyException, IOException {
        Pkcs11Backend backend = availableBackend();
        backend.store("target", "s3cr3t".getBytes(StandardCharsets.UTF_8));

        Files.createSymbolicLink(directory.resolve(NAME), directory.resolve("target"));

        assertThrows(PlatformKeyException.class, () -> backend.load(NAME));
    }

    @Test
    public void refusesInvalidNames() {
        Pkcs11Backend backend = availableBackend();

        for (String name : new String[] { "", ".hidden", "../escape", "a/b", "a".repeat(256) }) {
            assertThrows(IllegalArgumentException.class, () -> backend.load(name), name);
            assertThrows(IllegalArgumentException.class, () -> backend.store(name, new byte[1]), name);
        }
    }

    @Test
    public void refusesValueOverTheSizeLimit() {
        Pkcs11Backend backend = availableBackend();

        assertThrows(PlatformKeyException.class,
                () -> backend.store(NAME, new byte[Pkcs11Backend.MAX_PLAINTEXT_SIZE + 1]));
    }

    @Test
    public void readsPinWithoutLineBreakAndClearsIt() {
        Pkcs11Backend backend = availableBackend();

        assertEquals(List.of("123456"), pins);
        assertArrayEquals(new char[6], pinArrays.get(0));
        assertEquals(0, slotListIndex);
        assertNotNull(backend);
    }

    @Test
    public void passesSlotListIndex() {
        assertNull(backend(library.toString(), "2", ALIAS, pinFile.toString()).getUnavailableReason());

        assertEquals(2, slotListIndex);
    }

    @Test
    public void triesTheTokenOnlyOnce() {
        openFailure = new PlatformKeyException("The token refused the PIN");
        Pkcs11Backend backend = backend(library.toString(), null, ALIAS, pinFile.toString());

        assertEquals("The token refused the PIN", backend.getUnavailableReason());
        assertEquals("The token refused the PIN", backend.getUnavailableReason());

        assertEquals(1, pins.size());
        assertThrows(PlatformKeyException.class, () -> backend.load(NAME));
    }

    @Test
    public void reportsMissingConfiguration() throws IOException {
        String libraryName = library.toString();
        String pinFileName = pinFile.toString();

        assertReason("No PKCS#11 library is configured", backend(null, null, ALIAS, pinFileName));
        assertReason("does not exist", backend(tempDir.resolve("missing.so").toString(), null, ALIAS, pinFileName));
        assertReason("slot list index", backend(libraryName, "-1", ALIAS, pinFileName));
        assertReason("slot list index", backend(libraryName, "first", ALIAS, pinFileName));
        assertReason("No key alias", backend(libraryName, null, null, pinFileName));
        assertReason("No PIN file", backend(libraryName, null, ALIAS, null));
        assertReason("does not exist", backend(libraryName, null, ALIAS, tempDir.resolve("missing").toString()));
        assertReason("is empty",
                backend(libraryName, null, ALIAS, privateFile("empty", new byte[] { '\n' }).toString()));
        assertReason("is larger", backend(libraryName, null, ALIAS,
                privateFile("large", "1".repeat(257).getBytes(StandardCharsets.UTF_8)).toString()));
        assertReason("not UTF-8",
                backend(libraryName, null, ALIAS, privateFile("binary", new byte[] { (byte) 0xff }).toString()));

        assertTrue(pins.isEmpty());
    }

    @Test
    public void reportsTheCauseOfALoginFailure() {
        openFailure = new PlatformKeyException("Cannot log in to the PKCS#11 token",
                new IOException("load failed", new IllegalStateException("CKR_PIN_LOCKED")));

        assertEquals("Cannot log in to the PKCS#11 token: load failed: CKR_PIN_LOCKED",
                backend(library.toString(), null, ALIAS, pinFile.toString()).getUnavailableReason());
    }

    @Test
    public void separatesASentenceFromItsCause() {
        openFailure = new PlatformKeyException("The token refused the PIN. Each failed login uses one PIN attempt.",
                new IOException("load failed", new IllegalStateException("CKR_PIN_INCORRECT")));

        assertEquals(
                "The token refused the PIN. Each failed login uses one PIN attempt. Cause: load failed: CKR_PIN_INCORRECT",
                backend(library.toString(), null, ALIAS, pinFile.toString()).getUnavailableReason());
    }

    @Test
    @DisabledOnOs(OS.WINDOWS)
    public void refusesAPinFileThatEveryUserCanRead() throws IOException {
        Files.setPosixFilePermissions(pinFile, PosixFilePermissions.fromString("rw-r--r--"));

        assertReason("Every user can read or change the PIN file",
                backend(library.toString(), null, ALIAS, pinFile.toString()));
        assertTrue(pins.isEmpty());
    }

    @Test
    @DisabledOnOs(OS.WINDOWS)
    public void refusesAPinFileThatEveryUserCanChange() throws IOException {
        Files.setPosixFilePermissions(pinFile, PosixFilePermissions.fromString("rw-----w-"));

        assertReason("Every user can read or change the PIN file",
                backend(library.toString(), null, ALIAS, pinFile.toString()));
        assertTrue(pins.isEmpty());
    }

    @Test
    @DisabledOnOs(OS.WINDOWS)
    public void explainsAPinFileThatTheOpenHABUserCannotRead() throws IOException {
        Files.setPosixFilePermissions(pinFile, PosixFilePermissions.fromString("---------"));
        // root reads every file, so the test needs a user without that right
        assumeFalse(Files.isReadable(pinFile));

        assertReason("The openHAB user cannot read the PIN file",
                backend(library.toString(), null, ALIAS, pinFile.toString()));
        assertTrue(pins.isEmpty());
    }

    @Test
    @DisabledOnOs(OS.WINDOWS)
    public void namesTheHostFileForADockerComposeSecret() throws IOException {
        Files.setPosixFilePermissions(pinFile, PosixFilePermissions.fromString("rw-r--r--"));

        assertReason("Docker Compose mounts a file secret from the host",
                backend(library.toString(), null, ALIAS, pinFile.toString()));
    }

    @Test
    @DisabledOnOs(OS.WINDOWS)
    public void acceptsAPinFileThatItsGroupCanRead() throws IOException {
        Files.setPosixFilePermissions(pinFile, PosixFilePermissions.fromString("r--r-----"));

        assertNull(backend(library.toString(), null, ALIAS, pinFile.toString()).getUnavailableReason());
    }

    @Test
    public void refusesAKeyThatCannotRunEcdh() {
        failingToken.failure = new GeneralSecurityException("The PKCS#11 token cannot run ECDH",
                new IllegalStateException("CKR_KEY_FUNCTION_NOT_PERMITTED"));
        Pkcs11Backend backend = new Pkcs11Backend(library.toString(), null, ALIAS, () -> "123456".toCharArray(),
                directory, (path, index, alias, pin) -> failingToken);

        String reason = backend.getUnavailableReason();

        assertNotNull(reason);
        assertTrue(String.valueOf(reason).contains("CKR_KEY_FUNCTION_NOT_PERMITTED"), reason);
        assertTrue(String.valueOf(reason).contains("CKA_DERIVE"), reason);
        assertTrue(failingToken.closed);
        assertThrows(PlatformKeyException.class, () -> backend.store(NAME, new byte[] { 1 }));
    }

    @Test
    public void refusesRelativePaths() {
        assertReason("not an absolute path", backend("libykcs11.so", null, ALIAS, pinFile.toString()));
        assertReason("not an absolute path", backend(library.toString(), null, ALIAS, "pin"));

        assertTrue(pins.isEmpty());
    }

    @Test
    @DisabledOnOs(OS.WINDOWS)
    public void tightensAnExistingDirectory() throws PlatformKeyException, IOException {
        Files.createDirectories(directory);
        Files.setPosixFilePermissions(directory, PosixFilePermissions.fromString("rwxr-xr-x"));
        Pkcs11Backend backend = availableBackend();

        backend.store(NAME, "s3cr3t".getBytes(StandardCharsets.UTF_8));

        assertEquals(PosixFilePermissions.fromString("rwx------"), Files.getPosixFilePermissions(directory));
    }

    @Test
    public void closesTheToken() {
        Pkcs11Backend backend = availableBackend();

        backend.close();

        assertTrue(token.closed);
        assertThrows(PlatformKeyException.class, () -> backend.load(NAME));
    }

    private static class FailingTokenKey extends SoftwareTokenKey {
        @Nullable
        GeneralSecurityException failure;

        FailingTokenKey() {
            super("secp256r1");
        }

        @Override
        public byte[] agree(ECPublicKey otherKey) throws GeneralSecurityException {
            GeneralSecurityException failure = this.failure;
            if (failure != null) {
                throw failure;
            }
            return super.agree(otherKey);
        }
    }

    private static void assertReason(String expected, Pkcs11Backend backend) {
        String reason = backend.getUnavailableReason();
        assertNotNull(reason);
        assertTrue(String.valueOf(reason).contains(expected), reason);
    }
}
