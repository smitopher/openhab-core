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

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.AccessDeniedException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Locale;
import java.util.Optional;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.openhab.core.secrets.PlatformKeyException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Seals values with a P-256 key in the Secure Enclave of a Mac, and stores the blobs in a directory.
 * <p>
 * The key is not a keychain item. The backend keeps the token object ID of the key, which only the Secure Enclave of
 * this Mac can use, and the expected public key in a key file. It creates the key on the first start. It does not
 * create a key while the directory holds sealed values, because a new key cannot open them. The blobs have the
 * {@link EcdhEnvelope} format of the <code>pkcs11</code> backend.
 * <p>
 * The backend refuses a key that is not in the Secure Enclave, a key whose private key can be exported, and a loaded
 * key whose public key differs from the expected one.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
class SecureEnclaveBackend implements PlatformBackend {

    static final String ID = "secure-enclave";
    static final String KEY_FILE_NAME = "key";
    static final int MAX_PLAINTEXT_SIZE = 1024 * 1024;

    /** "OHSE" */
    private static final byte[] KEY_FILE_MAGIC = "OHSE".getBytes(StandardCharsets.US_ASCII);
    private static final int KEY_FILE_VERSION = 1;
    private static final int MAX_TOKEN_OBJECT_ID_SIZE = 4096;
    private static final int MAX_KEY_FILE_SIZE = 8192;
    // The header of a P-256 blob is below 128 bytes
    private static final int MAX_BLOB_SIZE = MAX_PLAINTEXT_SIZE + 4096;
    private static final String SELF_TEST_NAME = "secure-enclave-self-test";
    private static final SecureRandom RANDOM = new SecureRandom();

    private final Logger logger = LoggerFactory.getLogger(SecureEnclaveBackend.class);

    private final Path directory;
    private final Path keyDirectory;
    private final SecureEnclaveProvider.Opener opener;

    private boolean checked;
    private @Nullable String unavailableReason;
    private @Nullable TokenKey token;

    /**
     * @param directory the directory for the sealed blobs
     * @param keyDirectory the directory for the key file. It must differ from <code>directory</code>.
     * @param opener opens the Security framework
     */
    SecureEnclaveBackend(Path directory, Path keyDirectory, SecureEnclaveProvider.Opener opener) {
        this.directory = directory;
        this.keyDirectory = keyDirectory;
        this.opener = opener;
    }

    /**
     * Opens the Security framework on macOS. This class refers to JNA only through {@link SecurityFrameworkProvider},
     * so the manager can load it on hosts without JNA.
     *
     * @throws GeneralSecurityException if the host is not macOS, or JNA or the Security framework is not available
     */
    static SecureEnclaveProvider openPlatformProvider() throws GeneralSecurityException {
        String os = System.getProperty("os.name");
        if (os == null || !os.toLowerCase(Locale.ROOT).startsWith("mac")) {
            throw new GeneralSecurityException("The secure-enclave backend needs macOS, but this host runs " + os);
        }
        try {
            return SecurityFrameworkProvider.open();
        } catch (LinkageError e) {
            throw new GeneralSecurityException("Cannot call the Security framework through JNA", e);
        }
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
     * Loads or creates the key on the first call. Later calls return the first result.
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
        SecureEnclaveProvider provider;
        try {
            provider = opener.open();
        } catch (GeneralSecurityException e) {
            return Pkcs11Backend.describe(e);
        }
        Path keyFile = keyDirectory.resolve(KEY_FILE_NAME);
        SecureEnclaveProvider.Key key = null;
        boolean connected = false;
        try {
            boolean created = false;
            if (Files.exists(keyFile, LinkOption.NOFOLLOW_LINKS)) {
                StoredKey stored = StoredKey.decode(PlatformFiles.read(keyFile, MAX_KEY_FILE_SIZE));
                key = provider.loadKey(stored.tokenObjectId());
                // Without a valid token object ID the framework can create a new key instead of loading one
                if (!Arrays.equals(key.exportPublicKey(), stored.publicKey())) {
                    return "The Secure Enclave key does not match the public key in " + keyFile
                            + ". The key file was changed or damaged.";
                }
            } else {
                String reason = checkNoSealedValues(keyFile);
                if (reason != null) {
                    return reason;
                }
                key = provider.createKey();
                created = true;
            }
            String tokenId = key.getTokenId();
            if (!SecureEnclaveProvider.SECURE_ENCLAVE_TOKEN_ID.equals(tokenId)) {
                return "The key is not in the Secure Enclave, but in the token '" + tokenId + "'";
            }
            if (key.canExportPrivateKey()) {
                return "The private key of the Secure Enclave key can be exported";
            }
            SecureEnclaveTokenKey token = new SecureEnclaveTokenKey(key);
            selfTest(token);
            if (created) {
                PlatformFiles.write(keyDirectory, KEY_FILE_NAME,
                        new StoredKey(key.getTokenObjectId(), key.exportPublicKey()).encode());
                logger.info("Created the Secure Enclave key for the platform secure storage in {}", keyFile);
            }
            this.token = token;
            connected = true;
            return null;
        } catch (GeneralSecurityException | PlatformKeyException e) {
            return "Cannot use the Secure Enclave key in " + keyFile + ": " + Pkcs11Backend.describe(e);
        } finally {
            if (!connected && key != null) {
                key.close();
            }
        }
    }

    /**
     * A token object ID that the Secure Enclave loads but cannot use fails only when the key runs ECDH, so the backend
     * seals and opens a test value before it accepts the key.
     */
    private static void selfTest(TokenKey token) throws GeneralSecurityException, PlatformKeyException {
        byte[] value = new byte[16];
        RANDOM.nextBytes(value);
        byte[] opened = EcdhEnvelope.open(token, SELF_TEST_NAME,
                EcdhEnvelope.seal(token.getPublicKey(), SELF_TEST_NAME, value));
        if (!Arrays.equals(value, opened)) {
            throw new GeneralSecurityException("The Secure Enclave key failed its self-test");
        }
    }

    /**
     * A new key cannot open values that an earlier key sealed. If the key file is lost, the backend reports it instead
     * of creating a new key.
     *
     * @return <code>null</code> if the directory holds no sealed values, otherwise the reason why no key is created
     */
    private @Nullable String checkNoSealedValues(Path keyFile) {
        long count;
        try {
            count = PlatformFiles.countSealedValues(directory);
        } catch (AccessDeniedException e) {
            return "The Secure Enclave key file " + keyFile + " does not exist, and the user that runs openHAB cannot"
                    + " read the directory " + directory + ". Another user probably sealed the values in it, because"
                    + " the directory belongs to the user that created it. Run openHAB as that user again.";
        } catch (IOException e) {
            return "Cannot read the directory " + directory + ": " + Pkcs11Backend.describe(e);
        }
        if (count == 0) {
            return null;
        }
        return "The Secure Enclave key file " + keyFile + " does not exist, but " + count + " sealed values in "
                + directory + " need it. Restore the key file, or delete the sealed values and store the credentials"
                + " again.";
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
            throw new PlatformKeyException("The Secure Enclave key is not available");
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

    /**
     * The key file: "OHSE", version 1, the length of the token object ID (2 bytes), the token object ID, the length of
     * the public key (1 byte) and the public key in the uncompressed X9.63 format.
     */
    record StoredKey(byte[] tokenObjectId, byte[] publicKey) {

        byte[] encode() {
            return ByteBuffer.allocate(KEY_FILE_MAGIC.length + 4 + tokenObjectId.length + publicKey.length)
                    .put(KEY_FILE_MAGIC).put((byte) KEY_FILE_VERSION).putShort((short) tokenObjectId.length)
                    .put(tokenObjectId).put((byte) publicKey.length).put(publicKey).array();
        }

        static StoredKey decode(byte[] file) throws GeneralSecurityException {
            ByteBuffer buffer = ByteBuffer.wrap(file);
            byte[] magic = new byte[KEY_FILE_MAGIC.length];
            if (buffer.remaining() < magic.length + 3) {
                throw new GeneralSecurityException("The key file is too short");
            }
            buffer.get(magic);
            if (!Arrays.equals(magic, KEY_FILE_MAGIC)) {
                throw new GeneralSecurityException("The file is not a Secure Enclave key file");
            }
            int version = Byte.toUnsignedInt(buffer.get());
            if (version != KEY_FILE_VERSION) {
                throw new GeneralSecurityException("The key file has the unknown version " + version);
            }
            int idLength = Short.toUnsignedInt(buffer.getShort());
            if (idLength == 0 || idLength > MAX_TOKEN_OBJECT_ID_SIZE || buffer.remaining() < idLength + 1) {
                throw new GeneralSecurityException("The key file has an invalid token object ID");
            }
            byte[] tokenObjectId = new byte[idLength];
            buffer.get(tokenObjectId);
            int keyLength = Byte.toUnsignedInt(buffer.get());
            if (keyLength != SecureEnclaveTokenKey.X963_SIZE || buffer.remaining() != keyLength) {
                throw new GeneralSecurityException("The key file has an invalid public key");
            }
            byte[] publicKey = new byte[keyLength];
            buffer.get(publicKey);
            return new StoredKey(tokenObjectId, publicKey);
        }
    }
}
