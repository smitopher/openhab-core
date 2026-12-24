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

import java.util.Arrays;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.junit.jupiter.api.Test;
import org.openhab.core.secrets.PlatformKeyException;

/**
 * Tests {@link KeyFile}.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
class KeyFileTest {

    private static final char[] PASSWORD = "correct-horse-ü".toCharArray();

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
        assertEquals("correct-horse-ü", new String(PASSWORD));
    }

    @Test
    void refusesAWrongPasswordWithoutRepeatingIt() throws Exception {
        KeyFile file = new KeyFile(encrypt());
        PlatformKeyException e = assertThrows(PlatformKeyException.class,
                () -> file.decrypt("wrong-password".toCharArray()));
        assertFalse(String.valueOf(e.getMessage()).contains("wrong-password"));
    }

    @Test
    void refusesAChangeInEachField() throws Exception {
        byte[] content = encrypt();
        // the last byte of each field, and the version and the source with a valid number
        for (int i : new int[] { 3, 4, 5, 9, 13, 29, 41, 73, 89 }) {
            byte[] changed = content.clone();
            changed[i] ^= 1;
            assertThrows(PlatformKeyException.class, () -> new KeyFile(changed).decrypt(PASSWORD), "byte " + i);
        }
    }

    @Test
    void refusesTheWrongLengthAndTooManyIterations() throws Exception {
        byte[] content = encrypt();
        assertThrows(PlatformKeyException.class, () -> new KeyFile(new byte[0]));
        assertThrows(PlatformKeyException.class, () -> new KeyFile(Arrays.copyOf(content, KeyFile.SIZE - 1)));
        content[10] = 0x7f;
        assertThrows(PlatformKeyException.class, () -> new KeyFile(content));
    }
}
