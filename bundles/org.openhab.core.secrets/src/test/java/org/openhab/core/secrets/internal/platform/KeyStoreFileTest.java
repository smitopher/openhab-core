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

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.util.Arrays;

import javax.crypto.spec.SecretKeySpec;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.junit.jupiter.api.Test;
import org.openhab.core.secrets.PlatformKeyException;

/**
 * Tests {@link KeyStoreFile}.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
class KeyStoreFileTest {

    private static final char[] PASSWORD = "correct-horse-battery".toCharArray();
    private static final byte[] SECRET = "a secret of any length, not only 32 bytes"
            .getBytes(StandardCharsets.US_ASCII);

    @Test
    void opensWithItsPassword() throws Exception {
        KeyStoreFile file = new KeyStoreFile(KeyStoreFile.create("an-alias", SECRET, PASSWORD));
        assertEquals("an-alias", file.getAlias());
        assertArrayEquals(SECRET, file.open(PASSWORD));
        assertEquals("correct-horse-battery", new String(PASSWORD));
        PlatformKeyException e = assertThrows(PlatformKeyException.class,
                () -> file.open("another-password".toCharArray()));
        assertFalse(String.valueOf(e.getMessage()).contains("another-password"));
    }

    @Test
    void isAnOrdinaryKeystoreWithoutPlaintext() throws Exception {
        byte[] content = KeyStoreFile.create("an-alias", SECRET, PASSWORD);
        assertFalse(new String(content, StandardCharsets.ISO_8859_1).contains("a secret of any"));

        // as keytool does, with a password for the whole file
        KeyStore keyStore = KeyStore.getInstance("PKCS12");
        keyStore.load(new ByteArrayInputStream(content), PASSWORD);
        assertArrayEquals(SECRET, keyStore.getKey("an-alias", PASSWORD).getEncoded());
    }

    @Test
    void doesNotDependOnTheSettingsOfJava() throws Exception {
        String property = "keystore.pkcs12.keyProtectionAlgorithm";
        System.setProperty(property, "PBEWithSHA1AndRC2_40");
        try {
            String content = new String(KeyStoreFile.create("an-alias", SECRET, PASSWORD), StandardCharsets.ISO_8859_1);
            // the object identifiers of HMAC-SHA512 and AES-256-CBC
            assertTrue(content.contains("\u002a\u0086\u0048\u0086\u00f7\r\u0002\u000b"));
            assertTrue(content.contains("\u0060\u0086\u0048\u0001\u0065\u0003\u0004\u0001\u002a"));
        } finally {
            System.clearProperty(property);
        }
    }

    @Test
    void refusesDamagedContent() throws Exception {
        byte[] content = KeyStoreFile.create("an-alias", SECRET, PASSWORD);
        assertThrows(PlatformKeyException.class, () -> new KeyStoreFile(new byte[0]));
        assertThrows(PlatformKeyException.class, () -> new KeyStoreFile(new byte[100]));
        assertThrows(PlatformKeyException.class,
                () -> new KeyStoreFile(Arrays.copyOf(content, content.length - 1)).open(PASSWORD));
        for (int i = 0; i < 30; i++) {
            byte[] changed = content.clone();
            changed[i] ^= 0x55;
            try {
                assertNotNull(new KeyStoreFile(changed));
            } catch (PlatformKeyException e) {
                // no other exception may leave the class
            }
        }
    }

    @Test
    void refusesAKeystoreWithoutExactlyOneKey() throws Exception {
        for (int count : new int[] { 0, 2 }) {
            KeyStore keyStore = KeyStore.getInstance("PKCS12");
            keyStore.load(null, null);
            for (int i = 0; i < count; i++) {
                keyStore.setKeyEntry("key" + i, new SecretKeySpec(SECRET, "AES"), PASSWORD, null);
            }
            ByteArrayOutputStream content = new ByteArrayOutputStream();
            keyStore.store(content, null);
            assertThrows(PlatformKeyException.class, () -> new KeyStoreFile(content.toByteArray()));
        }
    }
}
