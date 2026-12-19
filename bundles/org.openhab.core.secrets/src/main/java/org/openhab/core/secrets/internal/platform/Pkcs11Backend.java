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

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.Optional;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.openhab.core.secrets.PlatformKeyException;

/**
 * Seals values with an EC key on a PKCS#11 token, such as a YubiKey PIV slot or an HSM, and stores the blobs in a
 * directory.
 * <p>
 * The token needs a PIN, which {@link Pkcs11Pin} reads. The PIN is useless without the token, and the private key
 * never leaves the token. The backend logs in once, when the manager checks whether it is available, and never retries
 * a refused PIN, because each failed login uses one of the token's PIN attempts.
 * <p>
 * The backend does not keep the PIN, so it cannot log in again after the token was removed. It recovers when openHAB
 * restarts or the configuration changes.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
class Pkcs11Backend implements PlatformBackend {

    static final String ID = "pkcs11";
    private static final String SELF_TEST_NAME = "pkcs11-self-test";
    static final int MAX_PLAINTEXT_SIZE = 1024 * 1024;

    // The header of a blob is far below 4 KiB for every supported curve
    private static final int MAX_BLOB_SIZE = MAX_PLAINTEXT_SIZE + 4096;

    /**
     * Opens a token key. The default is {@link Pkcs11Token#open}.
     */
    @FunctionalInterface
    interface TokenOpener {
        TokenKey open(Path library, int slotListIndex, String keyAlias, char[] pin) throws PlatformKeyException;
    }

    /**
     * Reads the PIN. The backend clears it after the login.
     */
    @FunctionalInterface
    interface PinReader {
        char[] read() throws PlatformKeyException;
    }

    private final @Nullable String library;
    private final @Nullable String slotListIndex;
    private final @Nullable String keyAlias;
    private final PinReader pinReader;
    private final Path directory;
    private final TokenOpener opener;

    private boolean checked;
    private @Nullable String unavailableReason;
    private @Nullable TokenKey token;

    /**
     * @param library the path of the PKCS#11 library
     * @param slotListIndex the index of the token's slot, or <code>null</code> for the first slot
     * @param keyAlias the alias of the EC key and its certificate on the token
     * @param pinReader reads the PIN
     * @param directory the directory for the sealed blobs
     * @param opener opens the token
     */
    Pkcs11Backend(@Nullable String library, @Nullable String slotListIndex, @Nullable String keyAlias,
            PinReader pinReader, Path directory, TokenOpener opener) {
        this.library = library;
        this.slotListIndex = slotListIndex;
        this.keyAlias = keyAlias;
        this.pinReader = pinReader;
        this.directory = directory;
        this.opener = opener;
    }

    @Override
    public String getBackendId() {
        return ID;
    }

    @Override
    public boolean isWritable() {
        return true;
    }

    /**
     * Logs in to the token on the first call. Later calls return the first result, so a refused PIN is not tried again.
     */
    @Override
    public synchronized @Nullable String getUnavailableReason() {
        if (!checked) {
            checked = true;
            unavailableReason = connect();
        }
        return unavailableReason;
    }

    private @Nullable String connect() {
        String library = this.library;
        String keyAlias = this.keyAlias;
        String slotListIndex = this.slotListIndex;
        if (library == null) {
            return "No PKCS#11 library is configured";
        }
        Path libraryPath = Path.of(library);
        if (!libraryPath.isAbsolute()) {
            return "The PKCS#11 library '" + library + "' is not an absolute path";
        }
        if (!Files.isRegularFile(libraryPath)) {
            return "The PKCS#11 library '" + library + "' does not exist";
        }
        int index;
        try {
            index = slotListIndex == null ? 0 : Integer.parseInt(slotListIndex);
        } catch (NumberFormatException e) {
            index = -1;
        }
        if (index < 0) {
            return "The slot list index '" + slotListIndex + "' is not a number of 0 or more";
        }
        if (keyAlias == null) {
            return "No key alias is configured";
        }
        char[] pin;
        try {
            pin = pinReader.read();
        } catch (PlatformKeyException e) {
            return describe(e);
        }
        TokenKey opened;
        try {
            opened = opener.open(libraryPath, index, keyAlias, pin);
        } catch (PlatformKeyException e) {
            return describe(e);
        } finally {
            Arrays.fill(pin, '\0');
        }
        try {
            selfTest(opened);
        } catch (GeneralSecurityException | PlatformKeyException e) {
            opened.close();
            return "The key '" + keyAlias + "' failed the ECDH self-test: " + describe(e)
                    + ". A key without the CKA_DERIVE attribute fails this test. Create such a key again with that attribute.";
        }
        token = opened;
        return null;
    }

    /**
     * Seals and opens a test value. Logging in and reading the key does not show that the token runs ECDH with the
     * key: a key without the CKA_DERIVE attribute fails only here. Without this test, values would seal but never open.
     */
    private static void selfTest(TokenKey token) throws GeneralSecurityException, PlatformKeyException {
        byte[] value = SELF_TEST_NAME.getBytes(StandardCharsets.UTF_8);
        byte[] opened = EcdhEnvelope.open(token, SELF_TEST_NAME,
                EcdhEnvelope.seal(token.getPublicKey(), SELF_TEST_NAME, value));
        if (!Arrays.equals(value, opened)) {
            throw new PlatformKeyException("The test value changed");
        }
    }

    /**
     * Joins the messages of an exception and its causes, so that a reason such as a locked PIN reaches the log. A
     * message that ends a sentence is followed by "Cause:", so that the next message does not continue the sentence.
     */
    static String describe(Throwable throwable) {
        StringBuilder description = new StringBuilder();
        for (@Nullable
        Throwable cause = throwable; cause != null; cause = cause.getCause()) {
            String message = cause.getMessage();
            if (message == null || message.isBlank() || description.indexOf(message) >= 0) {
                continue;
            }
            if (!description.isEmpty()) {
                description.append(description.charAt(description.length() - 1) == '.' ? " Cause: " : ": ");
            }
            description.append(message);
        }
        return description.isEmpty() ? throwable.getClass().getSimpleName() : description.toString();
    }

    @Override
    public Optional<byte[]> load(String name) throws PlatformKeyException {
        PlatformFiles.checkName(name);
        TokenKey token = requireToken();
        Path path = directory.resolve(name);
        if (!Files.exists(path, LinkOption.NOFOLLOW_LINKS)) {
            return Optional.empty();
        }
        byte[] blob = PlatformFiles.read(path, MAX_BLOB_SIZE);
        return Optional.of(EcdhEnvelope.open(token, name, blob));
    }

    @Override
    public synchronized void store(String name, byte[] plaintext) throws PlatformKeyException {
        PlatformFiles.checkName(name);
        if (plaintext.length > MAX_PLAINTEXT_SIZE) {
            throw new PlatformKeyException("The value '" + name + "' is larger than " + MAX_PLAINTEXT_SIZE + " bytes");
        }
        TokenKey token = requireToken();
        byte[] blob;
        try {
            blob = EcdhEnvelope.seal(token.getPublicKey(), name, plaintext);
        } catch (GeneralSecurityException e) {
            throw new PlatformKeyException("Cannot seal the value '" + name + "'", e);
        }
        PlatformFiles.write(directory, name, blob);
    }

    private synchronized TokenKey requireToken() throws PlatformKeyException {
        TokenKey token = this.token;
        if (token == null) {
            throw new PlatformKeyException("The PKCS#11 token is not available");
        }
        return token;
    }

    @Override
    public synchronized void close() {
        TokenKey token = this.token;
        this.token = null;
        if (token != null) {
            token.close();
        }
    }
}
