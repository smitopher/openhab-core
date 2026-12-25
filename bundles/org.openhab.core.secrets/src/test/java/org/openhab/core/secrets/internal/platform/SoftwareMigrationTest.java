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

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.openhab.core.secrets.PlatformKeyException;

/**
 * Tests for {@link SoftwareMigration}, with a fake Secure Enclave as the hardware backend.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
public class SoftwareMigrationTest {

    private static final String FIRST = "org.openhab.secrets.openbao";
    private static final String SECOND = "org.openhab.secrets.openbao.embedded";

    private @TempDir @NonNullByDefault({}) Path tempDir;

    private final FakeSecureEnclaveProvider provider = new FakeSecureEnclaveProvider();

    private Path sealedDirectory() {
        return tempDir.resolve("platform");
    }

    private Path softwareDirectory() {
        return tempDir.resolve("software");
    }

    private Path movedDirectory() {
        return tempDir.resolve("platform" + SoftwareMigration.MOVED_SUFFIX);
    }

    private SecureEnclaveBackend hardware() {
        return new SecureEnclaveBackend(sealedDirectory(), tempDir.resolve("secure-enclave"), provider::open);
    }

    private void storeWithSoftware(String... names) throws PlatformKeyException {
        SoftwareBackend software = new SoftwareBackend(SoftwareBackend.CONFIRMATION_WORD, sealedDirectory(),
                softwareDirectory());
        assertNull(software.getUnavailableReason());
        for (String name : names) {
            software.store(name, ("value of " + name).getBytes(StandardCharsets.UTF_8));
        }
        software.close();
    }

    private static String load(PlatformBackend backend, String name) throws PlatformKeyException {
        return new String(backend.load(name).orElseThrow(), StandardCharsets.UTF_8);
    }

    @Test
    public void sealsTheValuesAgainWithHardwareAndDeletesTheSoftwareKey() throws PlatformKeyException {
        storeWithSoftware(FIRST, SECOND);
        SecureEnclaveBackend hardware = hardware();

        SoftwareMigration.Result result = SoftwareMigration.run(sealedDirectory(), softwareDirectory(), hardware);

        assertNull(result.failure());
        assertEquals(2, result.moved());
        assertEquals("value of " + FIRST, load(hardware, FIRST));
        assertEquals("value of " + SECOND, load(hardware, SECOND));
        assertFalse(Files.exists(softwareDirectory()));
        assertFalse(Files.exists(movedDirectory()));
        assertNull(hardware().getUnavailableReason());
    }

    @Test
    public void movesTheValuesOfAKeyInTheOldFormat() throws PlatformKeyException, IOException {
        storeWithSoftware(FIRST);
        Path keyFile = softwareDirectory().resolve(SoftwareBackend.KEY_FILE_NAME);
        Path passwordFile = softwareDirectory().resolve(SoftwareBackend.PASSWORD_FILE_NAME);
        Files.write(softwareDirectory().resolve(SoftwareBackend.OLD_KEY_FILE_NAME),
                new KeyStoreFile(Files.readAllBytes(keyFile)).open(Files.readString(passwordFile).toCharArray()));
        Files.delete(keyFile);
        Files.delete(passwordFile);
        SecureEnclaveBackend hardware = hardware();

        SoftwareMigration.Result result = SoftwareMigration.run(sealedDirectory(), softwareDirectory(), hardware);

        assertNull(result.failure());
        assertEquals("value of " + FIRST, load(hardware, FIRST));
        assertFalse(Files.exists(softwareDirectory()));
    }

    @Test
    public void finishesAMoveThatACrashInterrupted() throws PlatformKeyException, IOException {
        storeWithSoftware(FIRST, SECOND);
        Files.move(sealedDirectory(), movedDirectory());
        SecureEnclaveBackend first = hardware();
        assertNull(first.getUnavailableReason());
        first.store(FIRST, ("value of " + FIRST).getBytes(StandardCharsets.UTF_8));
        first.close();
        SecureEnclaveBackend hardware = hardware();

        SoftwareMigration.Result result = SoftwareMigration.run(sealedDirectory(), softwareDirectory(), hardware);

        assertNull(result.failure());
        assertEquals("value of " + SECOND, load(hardware, SECOND));
        assertFalse(Files.exists(movedDirectory()));
    }

    @Test
    public void movesNothingWithoutASoftwareKey() {
        SoftwareMigration.Result result = SoftwareMigration.run(sealedDirectory(), softwareDirectory(), hardware());

        assertNull(result.failure());
        assertEquals(0, result.moved());
        assertEquals(0, provider.opens);
    }

    @Test
    public void neverMovesValuesThatTheSoftwareKeyCannotOpen() throws PlatformKeyException {
        storeWithSoftware();
        SecureEnclaveBackend earlier = hardware();
        assertNull(earlier.getUnavailableReason());
        earlier.store(FIRST, ("value of " + FIRST).getBytes(StandardCharsets.UTF_8));
        earlier.close();

        SoftwareMigration.Result result = SoftwareMigration.run(sealedDirectory(), softwareDirectory(), hardware());

        assertNotNull(result.failure());
        assertTrue(String.valueOf(result.failure()).contains("another backend sealed it"), result.failure());
        assertTrue(Files.exists(sealedDirectory().resolve(FIRST)));
        assertFalse(Files.exists(movedDirectory()));
    }

    @Test
    public void leavesTheValuesForAReadOnlyBackendWithAWarning() throws PlatformKeyException {
        storeWithSoftware(FIRST);

        SoftwareMigration.Result result = SoftwareMigration.run(sealedDirectory(), softwareDirectory(),
                new SystemdCredsBackend(tempDir.toString(), tempDir));

        assertNull(result.failure());
        assertEquals(0, result.moved());
        assertTrue(String.valueOf(result.warning()).contains("read-only"), result.warning());
        assertTrue(Files.exists(sealedDirectory().resolve(FIRST)));
        assertTrue(Files.exists(softwareDirectory()));
    }
}
