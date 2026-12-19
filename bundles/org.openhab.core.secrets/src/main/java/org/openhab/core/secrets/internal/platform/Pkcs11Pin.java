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
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.AccessDeniedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermission;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.openhab.core.secrets.PlatformKeyException;

/**
 * Reads the PIN of a PKCS#11 token.
 * <p>
 * When systemd can seal the PIN with a TPM, the PIN is a systemd credential, and the systemd-creds backend checks that
 * the TPM alone protects it. A PIN file is refused on such a host, because rule 1 of the Secrets RFC permits a
 * plaintext PIN file only where no TPM can seal it. Other hosts, such as a container without systemd, use a PIN file.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
final class Pkcs11Pin {

    static final int MAX_PIN_SIZE = 256;

    /**
     * The sysfs entry and the device nodes of the Linux TPM driver, relative to the file system root. Service hardening
     * such as <code>PrivateDevices=yes</code> hides the device nodes but not the sysfs entry.
     */
    private static final List<String> TPM_PATHS = List.of("sys/class/tpm/tpm0", "dev/tpmrm0", "dev/tpm0");

    /**
     * Exists when systemd is the init system, as sd_booted() checks. A container without systemd does not have it.
     */
    private static final String SYSTEMD_RUNTIME_DIRECTORY = "run/systemd/system";

    private Pkcs11Pin() {
    }

    /**
     * Reads the PIN from the configured source.
     *
     * @param pinFile the path of a PIN file, or <code>null</code>
     * @param pinCredential the name of a systemd credential that holds the PIN, or <code>null</code>
     * @param credentials the systemd-creds backend that loads the credential
     * @param tpmCanSealPin whether systemd can seal the PIN with a TPM on this host, see {@link #tpmCanSealPin(Path)}
     * @return the PIN, which the caller clears after use
     * @throws PlatformKeyException if the configuration is invalid or the PIN cannot be read
     */
    static char[] read(@Nullable String pinFile, @Nullable String pinCredential, PlatformBackend credentials,
            boolean tpmCanSealPin) throws PlatformKeyException {
        if (pinFile != null && pinCredential != null) {
            throw new PlatformKeyException("Configure either a PIN credential or a PIN file, not both");
        }
        if (pinCredential != null) {
            return readCredential(pinCredential, credentials);
        }
        if (pinFile == null) {
            throw new PlatformKeyException(
                    tpmCanSealPin ? "No PIN credential is configured" : "No PIN file is configured");
        }
        if (tpmCanSealPin) {
            throw new PlatformKeyException(
                    "This host has a TPM and systemd, so the PIN must be a systemd credential that the TPM protects, not a file. "
                            + "Encrypt the PIN with systemd-creds encrypt --with-key=tpm2 and configure the PIN credential.");
        }
        Path pinPath = Path.of(pinFile);
        if (!pinPath.isAbsolute()) {
            throw new PlatformKeyException("The PIN file '" + pinFile + "' is not an absolute path");
        }
        return readFile(pinPath);
    }

    /**
     * Checks whether systemd can seal the PIN with a TPM: the host has a TPM, and systemd is the init system.
     * <p>
     * The check fails closed under service hardening, because the sysfs entry stays visible when the device nodes are
     * hidden. A container usually sees the sysfs entry of its host but has no systemd, so it keeps its PIN file. A
     * container that runs systemd counts as a host with a TPM.
     *
     * @param root the file system root, which tests replace
     */
    static boolean tpmCanSealPin(Path root) {
        return TPM_PATHS.stream().anyMatch(path -> Files.exists(root.resolve(path)))
                && Files.isDirectory(root.resolve(SYSTEMD_RUNTIME_DIRECTORY));
    }

    private static char[] readCredential(String name, PlatformBackend credentials) throws PlatformKeyException {
        try {
            PlatformFiles.checkName(name);
        } catch (IllegalArgumentException e) {
            throw new PlatformKeyException("The PIN credential name '" + name + "' is not valid");
        }
        String unavailableReason = credentials.getUnavailableReason();
        if (unavailableReason != null) {
            throw new PlatformKeyException("Cannot load the PIN credential: " + unavailableReason);
        }
        Optional<byte[]> content = credentials.load(name);
        if (content.isEmpty()) {
            throw new PlatformKeyException("The openHAB service has no PIN credential '" + name + "'");
        }
        byte[] bytes = content.get();
        if (bytes.length > MAX_PIN_SIZE) {
            Arrays.fill(bytes, (byte) 0);
            throw new PlatformKeyException(
                    "The PIN credential '" + name + "' is larger than " + MAX_PIN_SIZE + " bytes");
        }
        return decode(bytes, "The PIN credential '" + name + "'");
    }

    private static void checkFilePermissions(Path pinFile) throws IOException, PlatformKeyException {
        if (!Files.getFileStore(pinFile).supportsFileAttributeView(PosixFileAttributeView.class)) {
            return;
        }
        Set<PosixFilePermission> permissions = Files.getPosixFilePermissions(pinFile);
        if (permissions.contains(PosixFilePermission.OTHERS_READ)
                || permissions.contains(PosixFilePermission.OTHERS_WRITE)) {
            throw new PlatformKeyException("Every user can read or change the PIN file '" + pinFile
                    + "'. Remove the access for other users with chmod 600 or 640. Docker Compose mounts a file secret from the host and ignores its mode, so change the host file. "
                    + "For a Docker Swarm or Kubernetes secret, set its mode to 0400 or 0440.");
        }
    }

    /**
     * Reads a PIN file. Links are followed, because container runtimes provide secret files through links.
     * <p>
     * A PIN file that every user can read or change is refused. Read access for a group is allowed, because a container
     * platform such as Kubernetes can give the openHAB user access to a secret file through the file's group. On a file
     * system without POSIX permissions, such as NTFS, the check is skipped.
     */
    private static char[] readFile(Path pinFile) throws PlatformKeyException {
        byte[] content;
        try {
            if (!Files.isRegularFile(pinFile)) {
                throw new PlatformKeyException("The PIN file '" + pinFile + "' does not exist");
            }
            checkFilePermissions(pinFile);
            if (Files.size(pinFile) > MAX_PIN_SIZE) {
                throw new PlatformKeyException(
                        "The PIN file '" + pinFile + "' is larger than " + MAX_PIN_SIZE + " bytes");
            }
            try (InputStream in = Files.newInputStream(pinFile)) {
                content = in.readNBytes(MAX_PIN_SIZE);
            }
        } catch (AccessDeniedException e) {
            // The message of AccessDeniedException is only the path, so it does not say why the read failed
            throw new PlatformKeyException("The openHAB user cannot read the PIN file '" + pinFile
                    + "'. Give the file to the openHAB user, or give its group read access and make the openHAB group its group.",
                    e);
        } catch (IOException e) {
            throw new PlatformKeyException("Cannot read the PIN file '" + pinFile + "'", e);
        }
        return decode(content, "The PIN file '" + pinFile + "'");
    }

    /**
     * Decodes the PIN as UTF-8, removes line breaks at the end, and clears the content.
     */
    private static char[] decode(byte[] content, String source) throws PlatformKeyException {
        CharBuffer chars = null;
        try {
            chars = StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(content));
            int length = chars.remaining();
            while (length > 0 && (chars.get(length - 1) == '\n' || chars.get(length - 1) == '\r')) {
                length--;
            }
            if (length == 0) {
                throw new PlatformKeyException(source + " is empty");
            }
            char[] pin = new char[length];
            chars.get(pin);
            return pin;
        } catch (CharacterCodingException e) {
            throw new PlatformKeyException(source + " is not UTF-8 text", e);
        } finally {
            Arrays.fill(content, (byte) 0);
            if (chars != null && chars.hasArray()) {
                Arrays.fill(chars.array(), '\0');
            }
        }
    }
}
