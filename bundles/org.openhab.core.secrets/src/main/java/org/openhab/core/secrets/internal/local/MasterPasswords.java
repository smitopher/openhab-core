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

import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.Optional;
import java.util.function.Function;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.openhab.core.secrets.PlatformKeyException;
import org.openhab.core.secrets.PlatformSecureStorage;
import org.openhab.core.secrets.SystemdCredentialSetup;
import org.openhab.core.secrets.internal.platform.PlatformFiles;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Reads the master password from each {@link MasterPasswordSource}, and creates it for the sources where openHAB can do
 * that. No exception or log message contains a master password.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
class MasterPasswords {

    static final String FILE_NAME = "master-password";
    static final String VARIABLE = "OPENHAB_SECRETS_PASSWORD";
    static final String STORAGE_NAME = "org.openhab.secrets.master";
    static final int MIN_LENGTH = 12;
    private static final String DROP_IN = "secrets-master";
    private static final String SOFTWARE_BACKEND = "software";
    private static final int MAX_SIZE = 4096;
    private static final int RANDOM_LENGTH = 32;
    private static final SecureRandom RANDOM = new SecureRandom();

    private final Logger logger = LoggerFactory.getLogger(MasterPasswords.class);
    private final Path folder;
    private final Function<String, @Nullable String> environment;

    private volatile @Nullable String userFile;
    private volatile @Nullable PlatformSecureStorage storage;
    private volatile @Nullable String reportedFile;

    /**
     * @param folder the folder for the generated password
     */
    MasterPasswords(Path folder, Function<String, @Nullable String> environment) {
        this.folder = folder;
        this.environment = environment;
    }

    /**
     * @param userFile the path in the settings, for {@link MasterPasswordSource#FILE}
     */
    void setUserFile(@Nullable String userFile) {
        this.userFile = userFile;
    }

    void setStorage(@Nullable PlatformSecureStorage storage) {
        this.storage = storage;
    }

    @Nullable
    PlatformSecureStorage getStorage() {
        return storage;
    }

    /**
     * Reads the master password. It never creates one.
     *
     * @return the password, which the caller clears
     * @throws PlatformKeyException if the source has no usable password. The message says what to do.
     */
    char[] read(MasterPasswordSource source) throws PlatformKeyException {
        return switch (source) {
            case GENERATED -> readGenerated().orElseThrow(() -> new PlatformKeyException("The file "
                    + folder.resolve(FILE_NAME) + " with the master password is missing. A backup leaves it out, so"
                    + " after a restore on a new host, restore your recovery key"));
            case FILE -> readUserFile();
            case ENVIRONMENT -> readVariable();
            case HARDWARE -> readHardware().orElseThrow(
                    () -> new PlatformKeyException("The hardware of this host does not hold the master password"));
        };
    }

    /**
     * Reads the master password, or creates it if the source has none and openHAB can create it.
     *
     * @return the password, which the caller clears
     */
    char[] readOrCreate(MasterPasswordSource source) throws PlatformKeyException {
        Optional<char[]> existing = switch (source) {
            case GENERATED -> readUsableGenerated();
            case HARDWARE -> readHardware();
            default -> Optional.of(read(source));
        };
        if (existing.isPresent()) {
            return existing.get();
        }
        byte[] random = new byte[RANDOM_LENGTH];
        RANDOM.nextBytes(random);
        try {
            if (source == MasterPasswordSource.HARDWARE) {
                PlatformSecureStorage storage = requireHardware();
                if (!storage.isWritable()) {
                    throw new PlatformKeyException("openHAB cannot write to the backend '" + storage.getBackendId()
                            + "'. An administrator of this host must run the setup commands");
                }
                storage.store(STORAGE_NAME, random);
            } else {
                byte[] encoded = Base64.getEncoder().encode(random);
                try {
                    PlatformFiles.write(folder, FILE_NAME, encoded);
                } finally {
                    Arrays.fill(encoded, (byte) 0);
                }
            }
            return encode(random);
        } finally {
            Arrays.fill(random, (byte) 0);
        }
    }

    /**
     * Deletes the generated password, after another source took over.
     */
    void deleteGenerated() {
        try {
            Files.deleteIfExists(folder.resolve(FILE_NAME));
        } catch (IOException e) {
            logger.warn("Cannot delete the unused master password in {}: {}", folder.resolve(FILE_NAME),
                    e.getMessage());
        }
    }

    /**
     * @return the commands with which root creates the master password, or <code>null</code> if they are not necessary
     */
    @Nullable
    String getSetupCommands() {
        PlatformSecureStorage storage = this.storage;
        try {
            return storage == null || storage.load(STORAGE_NAME).map(MasterPasswords::clear).isPresent() ? null
                    : SystemdCredentialSetup.getCommands(storage, STORAGE_NAME, DROP_IN);
        } catch (PlatformKeyException e) {
            return null;
        }
    }

    private static boolean clear(byte[] value) {
        Arrays.fill(value, (byte) 0);
        return true;
    }

    private Optional<char[]> readGenerated() throws PlatformKeyException {
        Path file = folder.resolve(FILE_NAME);
        if (!Files.exists(file, LinkOption.NOFOLLOW_LINKS)) {
            return Optional.empty();
        }
        byte[] content = PlatformFiles.read(file, MAX_SIZE);
        try {
            // for example after a copy from another host
            if (!PlatformFiles.isOwnerOnly(file)) {
                logger.info("Other accounts could read the master password in {}, so openHAB restricts the file", file);
                try {
                    PlatformFiles.write(folder, FILE_NAME, content);
                } catch (PlatformKeyException e) {
                    // the password still works, and without it no Thing with an encrypted password starts
                    logger.warn("Cannot restrict the master password file: {}", e.getMessage());
                }
            }
            return Optional.of(decode(content, file.toString()));
        } finally {
            Arrays.fill(content, (byte) 0);
        }
    }

    /**
     * A damaged generated password opens nothing, so a new one can replace it.
     */
    private Optional<char[]> readUsableGenerated() {
        try {
            return readGenerated();
        } catch (PlatformKeyException e) {
            logger.warn("Cannot use the generated master password, so openHAB makes a new one: {}", e.getMessage());
            return Optional.empty();
        }
    }

    private char[] readUserFile() throws PlatformKeyException {
        String userFile = this.userFile;
        if (userFile == null) {
            throw new PlatformKeyException("The settings name no file for the master password");
        }
        Path file;
        try {
            file = Path.of(userFile);
        } catch (InvalidPathException e) {
            throw new PlatformKeyException("The path of the master password file is not valid");
        }
        if (!file.isAbsolute()) {
            throw new PlatformKeyException("The path of the master password file must be absolute: " + file);
        }
        byte[] content;
        // follows links, because Docker and Kubernetes give secrets as links
        try (InputStream stream = Files.newInputStream(file)) {
            content = stream.readNBytes(MAX_SIZE + 1);
        } catch (IOException e) {
            throw new PlatformKeyException("Cannot read the master password file " + file, e);
        }
        try {
            warnIfReadable(file);
            return decode(content, file.toString());
        } finally {
            Arrays.fill(content, (byte) 0);
        }
    }

    private void warnIfReadable(Path file) {
        if (file.toString().equals(reportedFile)
                || !file.getFileSystem().supportedFileAttributeViews().contains("posix")) {
            return;
        }
        try {
            if (Files.getPosixFilePermissions(file).contains(PosixFilePermission.OTHERS_READ)) {
                reportedFile = file.toString();
                logger.warn("Every account of this host can read the master password in {}", file);
            }
        } catch (IOException e) {
            logger.debug("Cannot read the permissions of {}: {}", file, e.getMessage());
        }
    }

    private char[] readVariable() throws PlatformKeyException {
        String value = environment.apply(VARIABLE);
        if (value == null || value.isEmpty()) {
            throw new PlatformKeyException("The environment variable " + VARIABLE + " is not set");
        }
        return checkPassword(value.toCharArray(), "The environment variable " + VARIABLE);
    }

    private Optional<char[]> readHardware() throws PlatformKeyException {
        Optional<byte[]> value = requireHardware().load(STORAGE_NAME);
        return value.map(bytes -> {
            try {
                return encode(bytes);
            } finally {
                Arrays.fill(bytes, (byte) 0);
            }
        });
    }

    private PlatformSecureStorage requireHardware() throws PlatformKeyException {
        PlatformSecureStorage storage = this.storage;
        if (storage == null) {
            throw new PlatformKeyException("openHAB found no TPM, Secure Enclave or USB token that it can use");
        }
        if (SOFTWARE_BACKEND.equals(storage.getBackendId())) {
            throw new PlatformKeyException("The platform storage uses the backend 'software', which is no hardware");
        }
        return storage;
    }

    private static char[] encode(byte[] value) {
        byte[] encoded = Base64.getEncoder().encode(value);
        char[] password = new char[encoded.length];
        for (int i = 0; i < encoded.length; i++) {
            password[i] = (char) encoded[i];
        }
        Arrays.fill(encoded, (byte) 0);
        return password;
    }

    private static char[] decode(byte[] content, String name) throws PlatformKeyException {
        if (content.length > MAX_SIZE) {
            throw new PlatformKeyException("The master password file " + name + " is too large");
        }
        int length = content.length;
        // an editor or echo adds a line break
        if (length > 0 && content[length - 1] == '\n') {
            length--;
            if (length > 0 && content[length - 1] == '\r') {
                length--;
            }
        }
        try {
            CharBuffer decoded = StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(content, 0, length));
            char[] password = new char[decoded.remaining()];
            decoded.get(password);
            Arrays.fill(decoded.array(), '\0');
            return checkPassword(password, "The master password in " + name);
        } catch (CharacterCodingException e) {
            throw new PlatformKeyException("The master password file " + name + " is not UTF-8 text");
        }
    }

    private static char[] checkPassword(char[] password, String what) throws PlatformKeyException {
        if (password.length < MIN_LENGTH) {
            Arrays.fill(password, '\0');
            throw new PlatformKeyException(what + " has fewer than " + MIN_LENGTH + " characters");
        }
        for (char character : password) {
            // the encryption of a Java keystore takes no other characters
            if (character < ' ' || character > '~') {
                Arrays.fill(password, '\0');
                throw new PlatformKeyException(what + " has characters that a Java keystore does not accept. Use only"
                        + " English letters, digits, spaces and the usual punctuation");
            }
        }
        return password;
    }
}
