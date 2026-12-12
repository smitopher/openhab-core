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
import java.nio.channels.SeekableByteChannel;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.openhab.core.secrets.PlatformKeyException;

/**
 * Loads credentials that systemd decrypted with the TPM for the openHAB service.
 * <p>
 * The service loads each credential with <code>LoadCredentialEncrypted=</code>, and systemd puts the plaintext into
 * <code>$CREDENTIALS_DIRECTORY</code>. The plaintext does not show how the credential was sealed, so this backend also
 * reads the encrypted copy and checks its seal type. A credential that is not sealed by the TPM alone is refused.
 * <p>
 * systemd's own <code>/etc/credstore.encrypted</code> is readable only by root, so the encrypted copies go into a
 * directory that root owns and the openHAB user can read, by default {@value #DEFAULT_ENCRYPTED_DIRECTORY_NAME}. The
 * service names the path: <code>LoadCredentialEncrypted=&lt;name&gt;:/etc/credstore.openhab/&lt;name&gt;</code>.
 * <p>
 * The check catches configuration mistakes. It cannot prove that the service loaded this encrypted copy.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
class SystemdCredsBackend implements PlatformBackend {

    static final String ID = "systemd-creds";
    static final String CREDENTIALS_DIRECTORY_VARIABLE = "CREDENTIALS_DIRECTORY";
    static final String DEFAULT_ENCRYPTED_DIRECTORY_NAME = "/etc/credstore.openhab";
    static final Path DEFAULT_ENCRYPTED_DIRECTORY = Path.of(DEFAULT_ENCRYPTED_DIRECTORY_NAME);

    private static final Pattern NAME_PATTERN = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._-]{0,254}");

    // CREDENTIAL_SIZE_MAX in systemd's creds-util.h
    private static final int MAX_PLAINTEXT_SIZE = 1024 * 1024;
    // CREDENTIAL_ENCRYPTED_SIZE_MAX, base64 encoded with line breaks
    private static final int MAX_ENCRYPTED_FILE_SIZE = 2 * 1024 * 1024;
    private static final int SEAL_TYPE_SIZE = 16;
    // The fixed part of struct encrypted_credential_header: the seal type and four 32-bit sizes
    private static final int MIN_HEADER_SIZE = SEAL_TYPE_SIZE + 4 * Integer.BYTES;

    /**
     * The seal types that use the TPM alone, from the CRED_AES256_GCM_BY_TPM2_* ids in systemd's creds-util.h. The
     * RFC requires <code>--with-key=tpm2</code>, so the BY_HOST_AND_TPM2_* types are refused too: their key also
     * depends on <code>/var/lib/systemd/credential.secret</code> and does not match the RFC rule.
     */
    static final Set<String> TPM_SEAL_TYPES = Set.of( //
            "0c7cc07b117645919c4b0bea08bc20fe", // BY_TPM2_HMAC
            "faf7eb9341e3412ca1a436f95a29362f", // BY_TPM2_HMAC_WITH_PK
            "d4062dfb71ad4c86804b40ef1180f1fc", // BY_TPM2_HMAC_PINNED_SRK
            "5e2d5c7603724eaf843c6fb5f64098f5"); // BY_TPM2_HMAC_WITH_PK_PINNED_SRK

    private final @Nullable String credentialsDirectory;
    private final Path encryptedDirectory;

    /**
     * @param credentialsDirectory the value of <code>$CREDENTIALS_DIRECTORY</code>, or <code>null</code> if it is not
     *            set
     * @param encryptedDirectory the directory with the encrypted copies of the credentials
     */
    SystemdCredsBackend(@Nullable String credentialsDirectory, Path encryptedDirectory) {
        this.credentialsDirectory = credentialsDirectory;
        this.encryptedDirectory = encryptedDirectory;
    }

    @Override
    public String getBackendId() {
        return ID;
    }

    @Override
    public boolean isWritable() {
        return false;
    }

    @Override
    public @Nullable String getUnavailableReason() {
        String directory = credentialsDirectory;
        if (directory == null || directory.isBlank()) {
            return CREDENTIALS_DIRECTORY_VARIABLE
                    + " is not set. Start openHAB as a systemd service that loads its credentials with LoadCredentialEncrypted=.";
        }
        if (!Files.isDirectory(Path.of(directory))) {
            return CREDENTIALS_DIRECTORY_VARIABLE + " is not a directory: " + directory;
        }
        return null;
    }

    @Override
    public Optional<byte[]> load(String name) throws PlatformKeyException {
        checkName(name);
        String directory = credentialsDirectory;
        if (directory == null) {
            throw new PlatformKeyException(CREDENTIALS_DIRECTORY_VARIABLE + " is not set");
        }
        Path plaintextPath = Path.of(directory).resolve(name);
        Path encryptedPath = encryptedDirectory.resolve(name);
        if (!Files.exists(plaintextPath, LinkOption.NOFOLLOW_LINKS)) {
            if (Files.exists(encryptedPath, LinkOption.NOFOLLOW_LINKS)) {
                throw new PlatformKeyException("The openHAB service did not load the credential '" + name
                        + "'. Add LoadCredentialEncrypted=" + name + ":" + encryptedPath + " to the service.");
            }
            return Optional.empty();
        }
        checkSealedByTpm(name, encryptedPath);
        return Optional.of(read(plaintextPath, MAX_PLAINTEXT_SIZE));
    }

    @Override
    public void store(String name, byte[] plaintext) throws PlatformKeyException {
        checkName(name);
        throw new UnsupportedOperationException(
                "The systemd-creds backend is read-only. An administrator encrypts credentials with systemd-creds.");
    }

    private static void checkName(String name) {
        if (!NAME_PATTERN.matcher(name).matches()) {
            throw new IllegalArgumentException("Invalid credential name '" + name + "'");
        }
    }

    private void checkSealedByTpm(String name, Path encryptedPath) throws PlatformKeyException {
        byte[] encoded;
        try {
            encoded = read(encryptedPath, MAX_ENCRYPTED_FILE_SIZE);
        } catch (PlatformKeyException e) {
            if (e.getCause() instanceof NoSuchFileException) {
                throw new PlatformKeyException("No encrypted copy of the credential '" + name + "' in "
                        + encryptedDirectory + ". openHAB reads it to check that the TPM protects the credential.");
            }
            throw e;
        }
        byte[] decoded;
        try {
            // systemd-creds writes base64 with line breaks
            decoded = Base64.getMimeDecoder().decode(encoded);
        } catch (IllegalArgumentException e) {
            throw new PlatformKeyException(
                    "The encrypted copy of the credential '" + name + "' is not a systemd credential");
        }
        if (decoded.length < MIN_HEADER_SIZE) {
            throw new PlatformKeyException(
                    "The encrypted copy of the credential '" + name + "' is not a systemd credential");
        }
        String sealType = HexFormat.of().formatHex(decoded, 0, SEAL_TYPE_SIZE);
        if (!TPM_SEAL_TYPES.contains(sealType)) {
            throw new PlatformKeyException("The TPM alone does not protect the credential '" + name
                    + "'. Encrypt it with: systemd-creds encrypt --with-key=tpm2 --name=" + name);
        }
    }

    private static byte[] read(Path path, int maxSize) throws PlatformKeyException {
        try {
            BasicFileAttributes attributes = Files.readAttributes(path, BasicFileAttributes.class,
                    LinkOption.NOFOLLOW_LINKS);
            if (!attributes.isRegularFile()) {
                throw new PlatformKeyException("'" + path + "' is not a regular file");
            }
            try (SeekableByteChannel channel = Files.newByteChannel(path, StandardOpenOption.READ,
                    LinkOption.NOFOLLOW_LINKS)) {
                long size = channel.size();
                if (size > maxSize) {
                    throw new PlatformKeyException("'" + path + "' is larger than " + maxSize + " bytes");
                }
                byte[] content = new byte[(int) size];
                ByteBuffer buffer = ByteBuffer.wrap(content);
                int count;
                do {
                    count = channel.read(buffer);
                } while (count >= 0 && buffer.hasRemaining());
                if (buffer.hasRemaining()) {
                    byte[] shorter = Arrays.copyOf(content, buffer.position());
                    Arrays.fill(content, (byte) 0);
                    return shorter;
                }
                return content;
            }
        } catch (IOException e) {
            throw new PlatformKeyException("Cannot read '" + path + "'", e);
        }
    }
}
