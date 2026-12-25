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

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.junit.jupiter.api.Test;
import org.openhab.core.secrets.PlatformKeyException;
import org.openhab.core.secrets.internal.platform.KeyStoreFile;

/**
 * Tests {@link KeyFile}.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
class KeyFileTest {

    private static final char[] PASSWORD = "correct-horse-~ 1".toCharArray();

    private final LocalKey key = LocalKey.random();

    private byte[] encrypt() throws PlatformKeyException {
        return KeyFile.encrypt(key, PASSWORD, MasterPasswordSource.ENVIRONMENT).toBytes();
    }

    @Test
    void opensWithItsPasswordAndNamesSourceAndKeyWithoutIt() throws Exception {
        KeyFile file = new KeyFile(encrypt());
        assertEquals(MasterPasswordSource.ENVIRONMENT, file.getSource());
        assertEquals(key.id(), file.getKeyId());
        assertArrayEquals(key.toBytes(), file.decrypt(PASSWORD).toBytes());
        assertEquals("correct-horse-~ 1", new String(PASSWORD));
    }

    @Test
    void refusesAWrongPasswordWithoutRepeatingIt() throws Exception {
        KeyFile file = new KeyFile(encrypt());
        PlatformKeyException e = assertThrows(PlatformKeyException.class,
                () -> file.decrypt("wrong-password".toCharArray()));
        assertFalse(String.valueOf(e.getMessage()).contains("wrong-password"));
    }

    @Test
    void neverGivesAWrongKeyAfterAChange() throws Exception {
        byte[] content = encrypt();
        for (int i = 0; i < content.length; i += 3) {
            byte[] changed = content.clone();
            changed[i] ^= 1;
            try {
                assertArrayEquals(key.toBytes(), new KeyFile(changed).decrypt(PASSWORD).toBytes(), "byte " + i);
            } catch (PlatformKeyException e) {
                // also good
            }
        }
    }

    @Test
    void refusesAnotherKeystore() throws Exception {
        for (String alias : new String[] { "mykey", "openhab-unknown-" + key.id(), "openhab-generated-xyz" }) {
            byte[] content = KeyStoreFile.create(alias, key.toBytes(), PASSWORD);
            assertThrows(PlatformKeyException.class, () -> new KeyFile(content), alias);
        }
        String otherId = LocalKey.random().id();
        for (byte[] secret : new byte[][] { key.toBytes(), new byte[5] }) {
            byte[] content = KeyStoreFile.create("openhab-generated-" + otherId, secret, PASSWORD);
            assertThrows(PlatformKeyException.class, () -> new KeyFile(content).decrypt(PASSWORD));
        }
    }
}
