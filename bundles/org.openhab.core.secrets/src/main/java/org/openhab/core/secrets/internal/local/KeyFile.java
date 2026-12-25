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

import java.util.Arrays;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.openhab.core.secrets.PlatformKeyException;
import org.openhab.core.secrets.internal.platform.KeyStoreFile;

/**
 * A Java keystore with a {@link LocalKey}, encrypted with a master password.
 * <p>
 * The alias of the entry is <code>openhab-&lt;source of the master password&gt;-&lt;key id&gt;</code>, so both are
 * known without the password. The key id also proves that the password opened the right key.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
final class KeyFile {

    private static final Pattern ALIAS_PATTERN = Pattern.compile("openhab-([a-z]+)-([0-9a-f]{8})");

    private final byte[] content;
    private final KeyStoreFile keyStore;
    private final MasterPasswordSource source;
    private final String keyId;

    /**
     * Reads the source and the key id. This does not need the master password.
     *
     * @throws PlatformKeyException if the content is not a keystore of the built-in encryption
     */
    KeyFile(byte[] content) throws PlatformKeyException {
        this.content = content.clone();
        keyStore = new KeyStoreFile(content);
        Matcher matcher = ALIAS_PATTERN.matcher(keyStore.getAlias());
        if (!matcher.matches()) {
            throw new PlatformKeyException("The keystore does not hold a key of the built-in encryption");
        }
        MasterPasswordSource source = MasterPasswordSource.ofId(matcher.group(1));
        if (source == null) {
            throw new PlatformKeyException(
                    "The keystore needs a source for the master password that this version of openHAB does not know");
        }
        this.source = source;
        keyId = matcher.group(2);
    }

    /**
     * Encrypts a key.
     */
    static KeyFile encrypt(LocalKey key, char[] masterPassword, MasterPasswordSource source)
            throws PlatformKeyException {
        byte[] plaintext = key.toBytes();
        try {
            return new KeyFile(
                    KeyStoreFile.create("openhab-" + source.getId() + "-" + key.id(), plaintext, masterPassword));
        } finally {
            Arrays.fill(plaintext, (byte) 0);
        }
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
     * @throws PlatformKeyException if the master password is wrong or the keystore is damaged
     */
    LocalKey decrypt(char[] masterPassword) throws PlatformKeyException {
        byte[] plaintext = {};
        try {
            plaintext = keyStore.open(masterPassword);
            if (plaintext.length == LocalKey.KEY_LENGTH) {
                LocalKey key = new LocalKey(plaintext);
                if (key.id().equals(keyId)) {
                    return key;
                }
            }
            throw new PlatformKeyException("The keystore is damaged");
        } catch (PlatformKeyException e) {
            throw new PlatformKeyException(
                    "The master password does not open the key " + keyId + ", or the keystore is damaged", e);
        } finally {
            Arrays.fill(plaintext, (byte) 0);
        }
    }
}
