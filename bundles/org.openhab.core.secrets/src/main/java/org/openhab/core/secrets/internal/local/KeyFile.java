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

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.HexFormat;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.openhab.core.secrets.PlatformKeyException;

/**
 * The content of the key file: a {@link LocalKey}, encrypted with a master password.
 * <p>
 * The file is "OHLK", version 1, the source of the master password (1 byte), the id of the key (4 bytes), the
 * iterations of PBKDF2 with HMAC-SHA512 (4 bytes), the salt (16 bytes), the nonce (12 bytes), and the ciphertext with
 * its tag from AES-256-GCM (48 bytes). Everything before the ciphertext is its associated data, so a change in it makes
 * the file useless.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
final class KeyFile {

    static final int SIZE = 90;
    static final int ITERATIONS = 210_000;
    // A damaged or changed file must not make openHAB calculate for minutes
    private static final int MIN_ITERATIONS = 100_000;
    private static final int MAX_ITERATIONS = 5_000_000;

    private static final byte[] MAGIC = "OHLK".getBytes(StandardCharsets.US_ASCII);
    private static final int VERSION = 1;
    private static final int KEY_ID_LENGTH = 4;
    private static final int SALT_LENGTH = 16;
    private static final int NONCE_LENGTH = 12;
    private static final int TAG_LENGTH = 16;
    private static final int HEADER_LENGTH = SIZE - LocalKey.KEY_LENGTH - TAG_LENGTH;
    private static final SecureRandom RANDOM = new SecureRandom();

    private final byte[] content;
    private final MasterPasswordSource source;
    private final String keyId;
    private final int iterations;
    private final byte[] salt = new byte[SALT_LENGTH];
    private final byte[] nonce = new byte[NONCE_LENGTH];

    /**
     * Reads the header. This does not need the master password.
     *
     * @throws PlatformKeyException if the content is not a key file
     */
    KeyFile(byte[] content) throws PlatformKeyException {
        if (content.length != SIZE || !Arrays.equals(MAGIC, 0, MAGIC.length, content, 0, MAGIC.length)) {
            throw new PlatformKeyException("The key file is damaged");
        }
        this.content = content.clone();
        ByteBuffer buffer = ByteBuffer.wrap(content, MAGIC.length, content.length - MAGIC.length);
        int version = Byte.toUnsignedInt(buffer.get());
        if (version != VERSION) {
            throw new PlatformKeyException("The key file has the unknown version " + version);
        }
        source = MasterPasswordSource.ofCode(buffer.get());
        byte[] id = new byte[KEY_ID_LENGTH];
        buffer.get(id);
        keyId = HexFormat.of().formatHex(id);
        iterations = buffer.getInt();
        if (iterations < MIN_ITERATIONS || iterations > MAX_ITERATIONS) {
            throw new PlatformKeyException("The key file is damaged");
        }
        buffer.get(salt);
        buffer.get(nonce);
    }

    /**
     * Encrypts a key.
     */
    static KeyFile encrypt(LocalKey key, char[] masterPassword, MasterPasswordSource source)
            throws PlatformKeyException {
        byte[] salt = new byte[SALT_LENGTH];
        byte[] nonce = new byte[NONCE_LENGTH];
        RANDOM.nextBytes(salt);
        RANDOM.nextBytes(nonce);
        byte[] content = new byte[SIZE];
        ByteBuffer.wrap(content).put(MAGIC).put((byte) VERSION).put(source.getCode())
                .put(HexFormat.of().parseHex(key.id())).putInt(ITERATIONS).put(salt).put(nonce);
        byte[] plaintext = key.toBytes();
        try {
            cipher(Cipher.ENCRYPT_MODE, masterPassword, salt, ITERATIONS, nonce, content).doFinal(plaintext, 0,
                    plaintext.length, content, HEADER_LENGTH);
        } catch (GeneralSecurityException e) {
            throw new PlatformKeyException("Cannot encrypt the key", e);
        } finally {
            Arrays.fill(plaintext, (byte) 0);
        }
        return new KeyFile(content);
    }

    byte[] toBytes() {
        return content.clone();
    }

    MasterPasswordSource getSource() {
        return source;
    }

    /**
     * @return the id of the key, which is known also without the master password
     */
    String getKeyId() {
        return keyId;
    }

    /**
     * @throws PlatformKeyException if the master password is wrong or the file is damaged
     */
    LocalKey decrypt(char[] masterPassword) throws PlatformKeyException {
        byte[] plaintext = {};
        try {
            plaintext = cipher(Cipher.DECRYPT_MODE, masterPassword, salt, iterations, nonce, content).doFinal(content,
                    HEADER_LENGTH, SIZE - HEADER_LENGTH);
            LocalKey key = new LocalKey(plaintext);
            if (!key.id().equals(keyId)) {
                throw new PlatformKeyException("The key file is damaged");
            }
            return key;
        } catch (AEADBadTagException e) {
            throw new PlatformKeyException(
                    "The master password does not open the key " + keyId + ", or the key file is damaged");
        } catch (GeneralSecurityException e) {
            throw new PlatformKeyException("Cannot decrypt the key " + keyId, e);
        } finally {
            Arrays.fill(plaintext, (byte) 0);
        }
    }

    private static Cipher cipher(int mode, char[] masterPassword, byte[] salt, int iterations, byte[] nonce,
            byte[] content) throws GeneralSecurityException {
        PBEKeySpec specification = new PBEKeySpec(masterPassword, salt, iterations, LocalKey.KEY_LENGTH * 8);
        byte[] derived = {};
        try {
            derived = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA512").generateSecret(specification).getEncoded();
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(mode, new SecretKeySpec(derived, "AES"), new GCMParameterSpec(TAG_LENGTH * 8, nonce));
            cipher.updateAAD(content, 0, HEADER_LENGTH);
            return cipher;
        } finally {
            specification.clearPassword();
            Arrays.fill(derived, (byte) 0);
        }
    }
}
