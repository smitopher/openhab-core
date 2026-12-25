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

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.util.Collections;
import java.util.List;

import javax.crypto.spec.PBEParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import javax.security.auth.DestroyFailedException;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.openhab.core.secrets.PlatformKeyException;

/**
 * The content of a Java keystore in the format PKCS#12 that holds one secret. <code>keytool</code> can open it.
 * <p>
 * The entry is encrypted with AES-256 and a key from PBKDF2 with HMAC-SHA512. The class sets both, because the defaults
 * depend on the version and the settings of Java. The keystore has no outer checksum (MAC) for two reasons: Java
 * versions differ in its default format, so an older Java could not open the file of a newer one, and its own key
 * derivation has fewer iterations, so it would make it easier to guess the password. The caller must therefore check
 * that the secret is the expected one.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
public final class KeyStoreFile {

    public static final String FILE_NAME = "keystore.p12";
    public static final int MAX_SIZE = 8192;

    private static final String TYPE = "PKCS12";
    private static final String PROTECTION = "PBEWithHmacSHA512AndAES_256";
    private static final int ITERATIONS = 210_000;
    private static final int SALT_LENGTH = 16;
    private static final SecureRandom RANDOM = new SecureRandom();

    private final KeyStore keyStore;
    private final String alias;

    /**
     * Reads the keystore. This does not need the password.
     *
     * @throws PlatformKeyException if the content is not a keystore with one key
     */
    public KeyStoreFile(byte[] content) throws PlatformKeyException {
        List<String> aliases;
        try {
            keyStore = KeyStore.getInstance(TYPE);
            keyStore.load(new ByteArrayInputStream(content), null);
            aliases = Collections.list(keyStore.aliases());
            if (aliases.size() != 1 || !keyStore.isKeyEntry(aliases.getFirst())) {
                throw new PlatformKeyException("The keystore does not hold exactly one key");
            }
        } catch (IOException | GeneralSecurityException | RuntimeException e) {
            // the parser of Java can also throw runtime exceptions for damaged content
            throw new PlatformKeyException("The keystore is damaged", e);
        }
        alias = aliases.getFirst();
    }

    /**
     * Encrypts a secret.
     *
     * @param alias the name of the entry in lower case, which is readable without the password
     * @param password the password, which the caller clears
     * @return the content of the keystore
     */
    public static byte[] create(String alias, byte[] secret, char[] password) throws PlatformKeyException {
        byte[] salt = new byte[SALT_LENGTH];
        RANDOM.nextBytes(salt);
        KeyStore.PasswordProtection protection = new KeyStore.PasswordProtection(password, PROTECTION,
                new PBEParameterSpec(salt, ITERATIONS));
        try {
            KeyStore keyStore = KeyStore.getInstance(TYPE);
            keyStore.load(null, null);
            // The format needs the name of an algorithm, but it does not limit the length of the secret
            keyStore.setEntry(alias, new KeyStore.SecretKeyEntry(new SecretKeySpec(secret, "AES")), protection);
            ByteArrayOutputStream content = new ByteArrayOutputStream();
            // no password here means no outer checksum
            keyStore.store(content, null);
            return content.toByteArray();
        } catch (IOException | GeneralSecurityException e) {
            throw new PlatformKeyException("Cannot write the keystore", e);
        } finally {
            try {
                protection.destroy();
            } catch (DestroyFailedException e) {
                // only a copy in memory remains
            }
        }
    }

    public String getAlias() {
        return alias;
    }

    /**
     * Decrypts the secret. A wrong password can, in rare cases, give a wrong secret instead of an exception.
     *
     * @param password the password, which the caller clears
     * @return the secret, which the caller clears
     * @throws PlatformKeyException if the password is wrong or the keystore is damaged
     */
    public byte[] open(char[] password) throws PlatformKeyException {
        @Nullable
        Key key;
        try {
            key = keyStore.getKey(alias, password);
        } catch (GeneralSecurityException | RuntimeException e) {
            throw new PlatformKeyException("The password does not open the keystore, or the keystore is damaged", e);
        }
        byte[] secret = key == null ? null : key.getEncoded();
        if (secret == null) {
            throw new PlatformKeyException("The keystore is damaged");
        }
        return secret;
    }
}
