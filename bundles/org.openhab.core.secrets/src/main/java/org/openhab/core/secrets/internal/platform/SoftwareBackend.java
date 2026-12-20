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
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.interfaces.ECPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Optional;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.openhab.core.secrets.PlatformKeyException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Seals values with a P-256 key that a file holds, for a host without supported hardware.
 * <p>
 * <b>No hardware protects the key.</b> Anyone who can read the key file and the sealed values, for example from a
 * backup of the user data, can open every sealed value. The backend breaks rules 1 and 2 of the Secrets API RFC, and
 * it exists because users without supported hardware asked for a way to try the Secrets API. So it starts only when
 * the configuration holds the confirmation word {@value #CONFIRMATION_WORD}, and it logs a warning at every start.
 * <p>
 * The backend uses the blob format of the hardware backends, {@link EcdhEnvelope}. Like the Secure Enclave backend,
 * it keeps the key file in a directory next to the sealed values, it creates the key on the first start, and it does
 * not create a key while the directory holds sealed values.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
class SoftwareBackend implements PlatformBackend {

    static final String ID = "software";
    static final String CONFIRMATION_WORD = "INSECURE";
    static final String KEY_FILE_NAME = "key";
    static final int MAX_PLAINTEXT_SIZE = 1024 * 1024;

    /** "OHSW" */
    private static final byte[] KEY_FILE_MAGIC = "OHSW".getBytes(StandardCharsets.US_ASCII);
    private static final int KEY_FILE_VERSION = 1;
    private static final int MAX_KEY_FILE_SIZE = 8192;
    private static final int MAX_BLOB_SIZE = MAX_PLAINTEXT_SIZE + 4096;
    private static final String CURVE = "secp256r1";
    private static final String SELF_TEST_NAME = "software-self-test";
    private static final SecureRandom RANDOM = new SecureRandom();

    private final Logger logger = LoggerFactory.getLogger(SoftwareBackend.class);

    private final @Nullable String confirmation;
    private final Path directory;
    private final Path keyDirectory;
    private final boolean warn;

    private boolean checked;
    private @Nullable String unavailableReason;
    private @Nullable SoftwareTokenKey token;

    /**
     * @param confirmation the confirmation word from the configuration
     * @param directory the directory for the sealed blobs
     * @param keyDirectory the directory for the key file. It must differ from <code>directory</code>.
     */
    SoftwareBackend(@Nullable String confirmation, Path directory, Path keyDirectory) {
        this(confirmation, directory, keyDirectory, true);
    }

    /**
     * @param warn <code>false</code> for a backend that only reads the values to move them to hardware, so the
     *            warning about the software backend does not appear
     */
    SoftwareBackend(@Nullable String confirmation, Path directory, Path keyDirectory, boolean warn) {
        this.confirmation = confirmation;
        this.directory = directory;
        this.keyDirectory = keyDirectory;
        this.warn = warn;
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
     * Checks the confirmation word, and loads or creates the key on the first call. Later calls return the first
     * result.
     */
    @Override
    public synchronized @Nullable String getUnavailableReason() {
        if (!checked) {
            checked = true;
            unavailableReason = connect();
            if (unavailableReason == null && warn) {
                logger.warn("The platform secure storage uses the software backend, which is NOT SECURE. No hardware"
                        + " protects its key in {}. Anyone who can read the user data of openHAB, a backup included,"
                        + " can open every secret that it protects. Use a TPM, a Secure Enclave or a USB token for"
                        + " real secrets.", keyDirectory.resolve(KEY_FILE_NAME));
            }
        }
        return unavailableReason;
    }

    private @Nullable String connect() {
        if (!CONFIRMATION_WORD.equals(confirmation)) {
            return "The software backend is NOT SECURE: no hardware protects its key, so anyone who can read the user"
                    + " data of openHAB can open every sealed value. To use it anyway, enter " + CONFIRMATION_WORD
                    + " as the software confirmation.";
        }
        Path keyFile = keyDirectory.resolve(KEY_FILE_NAME);
        try {
            SoftwareTokenKey key;
            boolean created = false;
            if (Files.exists(keyFile, LinkOption.NOFOLLOW_LINKS)) {
                byte[] file = PlatformFiles.read(keyFile, MAX_KEY_FILE_SIZE);
                try {
                    key = new SoftwareTokenKey(decode(file));
                } finally {
                    Arrays.fill(file, (byte) 0);
                }
            } else {
                String reason = checkNoSealedValues(keyFile);
                if (reason != null) {
                    return reason;
                }
                key = new SoftwareTokenKey(CURVE);
                created = true;
            }
            selfTest(key);
            if (created) {
                byte[] file = encode(key.getKeyPair());
                try {
                    PlatformFiles.write(keyDirectory, KEY_FILE_NAME, file);
                } finally {
                    Arrays.fill(file, (byte) 0);
                }
                logger.info("Created the software key for the platform secure storage in {}", keyFile);
            }
            this.token = key;
            return null;
        } catch (GeneralSecurityException | PlatformKeyException e) {
            return "Cannot use the software key in " + keyFile + ": " + Pkcs11Backend.describe(e);
        }
    }

    /**
     * A damaged key file can hold a private key that does not match its public key, so the backend seals and opens a
     * test value before it accepts the key.
     */
    private static void selfTest(TokenKey token) throws GeneralSecurityException, PlatformKeyException {
        byte[] value = new byte[16];
        RANDOM.nextBytes(value);
        byte[] opened = EcdhEnvelope.open(token, SELF_TEST_NAME,
                EcdhEnvelope.seal(token.getPublicKey(), SELF_TEST_NAME, value));
        if (!Arrays.equals(value, opened)) {
            throw new GeneralSecurityException("The software key failed its self-test");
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
            return "The software key file " + keyFile + " does not exist, and the user that runs openHAB cannot read"
                    + " the directory " + directory + ". Another user probably sealed the values in it.";
        } catch (IOException e) {
            return "Cannot read the directory " + directory + ": " + Pkcs11Backend.describe(e);
        }
        if (count == 0) {
            return null;
        }
        return "The software key file " + keyFile + " does not exist, but " + count + " sealed values in " + directory
                + " need it. Restore the key file, or delete the sealed values and store the credentials again.";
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
            throw new PlatformKeyException("The software key is not available");
        }
        return token;
    }

    @Override
    public synchronized void close() {
        SoftwareTokenKey token = this.token;
        this.token = null;
        if (token != null) {
            token.close();
        }
    }

    /**
     * The key file: "OHSW", version 1, the length of the private key (2 bytes), the private key in PKCS#8, the length
     * of the public key (2 bytes) and the public key in X.509.
     */
    static byte[] encode(KeyPair keyPair) {
        byte[] privateKey = keyPair.getPrivate().getEncoded();
        byte[] publicKey = keyPair.getPublic().getEncoded();
        try {
            return ByteBuffer.allocate(KEY_FILE_MAGIC.length + 5 + privateKey.length + publicKey.length)
                    .put(KEY_FILE_MAGIC).put((byte) KEY_FILE_VERSION).putShort((short) privateKey.length)
                    .put(privateKey).putShort((short) publicKey.length).put(publicKey).array();
        } finally {
            Arrays.fill(privateKey, (byte) 0);
        }
    }

    static KeyPair decode(byte[] file) throws GeneralSecurityException {
        ByteBuffer buffer = ByteBuffer.wrap(file);
        byte[] magic = new byte[KEY_FILE_MAGIC.length];
        if (buffer.remaining() < magic.length + 3) {
            throw new GeneralSecurityException("The key file is too short");
        }
        buffer.get(magic);
        if (!Arrays.equals(magic, KEY_FILE_MAGIC)) {
            throw new GeneralSecurityException("The file is not a software key file");
        }
        int version = Byte.toUnsignedInt(buffer.get());
        if (version != KEY_FILE_VERSION) {
            throw new GeneralSecurityException("The key file has the unknown version " + version);
        }
        byte[] privateKey = readField(buffer, "private key");
        byte[] publicKey = readField(buffer, "public key");
        if (buffer.hasRemaining()) {
            throw new GeneralSecurityException("The key file has extra bytes");
        }
        try {
            KeyFactory factory = KeyFactory.getInstance("EC");
            PrivateKey privateKeyObject = factory.generatePrivate(new PKCS8EncodedKeySpec(privateKey));
            PublicKey publicKeyObject = factory.generatePublic(new X509EncodedKeySpec(publicKey));
            if (!(publicKeyObject instanceof ECPublicKey)) {
                throw new GeneralSecurityException("The key file does not hold an EC key");
            }
            return new KeyPair(publicKeyObject, privateKeyObject);
        } finally {
            Arrays.fill(privateKey, (byte) 0);
        }
    }

    private static byte[] readField(ByteBuffer buffer, String what) throws GeneralSecurityException {
        if (buffer.remaining() < 2) {
            throw new GeneralSecurityException("The key file has no " + what);
        }
        int length = Short.toUnsignedInt(buffer.getShort());
        if (length == 0 || length > buffer.remaining()) {
            throw new GeneralSecurityException("The key file has an invalid " + what);
        }
        byte[] field = new byte[length];
        buffer.get(field);
        return field;
    }
}
