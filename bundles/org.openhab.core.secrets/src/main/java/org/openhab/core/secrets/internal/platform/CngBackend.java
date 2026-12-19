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
import java.nio.file.AccessDeniedException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.Locale;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.openhab.core.secrets.PlatformKeyException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Seals values with an ECDH P-256 key in the TPM on Windows, through the Microsoft Platform Crypto Provider of CNG,
 * and stores the blobs in a directory.
 * <p>
 * The key belongs to the account that runs openHAB. The backend creates it on the first start, and it can only be used
 * by that account on this host. It does not create a key while the directory holds sealed values, because a new key
 * cannot open them. The blobs have the {@link EcdhEnvelope} format of the <code>pkcs11</code> backend.
 * <p>
 * The backend refuses the key if the provider does not report hardware or if the key can be exported. It never uses
 * another provider.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
class CngBackend implements PlatformBackend {

    static final String ID = "cng";
    static final String DEFAULT_KEY_NAME = "openHAB Platform Secure Storage";
    static final int MAX_PLAINTEXT_SIZE = 1024 * 1024;

    private static final Pattern TPM_VERSION = Pattern.compile("TPM-Version:(\\d{1,3})\\.(\\d{1,3})");

    // The header of a P-256 blob is below 128 bytes
    private static final int MAX_BLOB_SIZE = MAX_PLAINTEXT_SIZE + 4096;

    private final Logger logger = LoggerFactory.getLogger(CngBackend.class);

    private final String keyName;
    private final Path directory;
    private final CngProvider.Opener opener;

    private boolean checked;
    private @Nullable String unavailableReason;
    private @Nullable CngProvider provider;
    private @Nullable TokenKey token;

    /**
     * @param keyName the name of the key in the key store of the openHAB account, or <code>null</code> for
     *            {@link #DEFAULT_KEY_NAME}
     * @param directory the directory for the sealed blobs
     * @param opener opens the Platform Crypto Provider
     */
    CngBackend(@Nullable String keyName, Path directory, CngProvider.Opener opener) {
        this.keyName = keyName != null ? keyName : DEFAULT_KEY_NAME;
        this.directory = directory;
        this.opener = opener;
    }

    /**
     * Opens the Platform Crypto Provider on Windows. This class refers to JNA only through {@link NcryptProvider}, so
     * the manager can load it on hosts without JNA.
     *
     * @throws GeneralSecurityException if the host is not Windows, JNA is not available, or the provider cannot be
     *             opened
     */
    static CngProvider openPlatformProvider() throws GeneralSecurityException {
        String os = System.getProperty("os.name");
        if (os == null || !os.toLowerCase(Locale.ROOT).startsWith("windows")) {
            throw new GeneralSecurityException("The cng backend needs Windows, but this host runs " + os);
        }
        try {
            return NcryptProvider.open();
        } catch (LinkageError e) {
            throw new GeneralSecurityException("Cannot call ncrypt.dll through JNA", e);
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
     * Opens or creates the key on the first call. Later calls return the first result.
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
        CngProvider provider;
        try {
            provider = opener.open();
        } catch (GeneralSecurityException e) {
            return Pkcs11Backend.describe(e);
        }
        CngProvider.Key key = null;
        boolean connected = false;
        try {
            // The provider handle opens and creates the key, so the key is in the provider that this checks
            int implementationType = provider.getImplementationType();
            if ((implementationType & CngProvider.IMPL_HARDWARE_FLAG) == 0
                    || (implementationType & CngProvider.IMPL_SOFTWARE_FLAG) != 0) {
                return "The CNG provider does not keep keys in hardware (implementation type 0x"
                        + Integer.toHexString(implementationType) + ")";
            }
            String versionReason = checkTpmVersion(provider);
            if (versionReason != null) {
                return versionReason;
            }
            key = provider.openKey(keyName);
            if (key == null) {
                String reason = checkNoSealedValues();
                if (reason != null) {
                    return reason;
                }
                key = provider.createKey(keyName);
                logger.info("Created the TPM key '{}' for the platform secure storage", keyName);
            }
            int exportPolicy = key.getExportPolicy();
            if (exportPolicy != 0) {
                return "The CNG key '" + keyName + "' can be exported (export policy 0x"
                        + Integer.toHexString(exportPolicy) + ")";
            }
            token = new CngTokenKey(key);
            this.provider = provider;
            connected = true;
            return null;
        } catch (GeneralSecurityException e) {
            return "Cannot use the CNG key '" + keyName + "': " + Pkcs11Backend.describe(e);
        } finally {
            if (!connected) {
                if (key != null) {
                    key.close();
                }
                provider.close();
            }
        }
    }

    /**
     * The Platform Crypto Provider supports ECDH keys only on TPM 2.0. A TPM 1.2 would fail later with a CNG status
     * code,
     * so the backend names the cause first. If the provider does not report a version that the backend can read, the
     * backend continues, and key creation shows whether the TPM supports ECDH.
     *
     * @return <code>null</code> if the TPM is version 2 or later or the version is unknown, otherwise the reason
     */
    private @Nullable String checkTpmVersion(CngProvider provider) {
        String platformType;
        try {
            platformType = provider.getPlatformType();
        } catch (GeneralSecurityException e) {
            logger.debug("Cannot read the TPM version: {}", Pkcs11Backend.describe(e));
            return null;
        }
        logger.debug("The Platform Crypto Provider reports '{}'", platformType);
        Matcher matcher = TPM_VERSION.matcher(platformType);
        if (!matcher.find()) {
            return null;
        }
        if (Integer.parseInt(matcher.group(1)) >= 2) {
            return null;
        }
        String version = matcher.group(1) + "." + matcher.group(2);
        return "The cng backend needs TPM 2.0, but this host has TPM " + version + ", which cannot hold the ECDH key."
                + " If the firmware can switch the TPM to version 2.0, switch it.";
    }

    /**
     * A new key cannot open values that an earlier key sealed. If the key is lost, for example because the profile of
     * the openHAB account or the TPM was reset, the backend reports the lost key instead of creating a new key.
     *
     * @return <code>null</code> if the directory holds no sealed values, otherwise the reason why no key is created
     */
    private @Nullable String checkNoSealedValues() {
        long count;
        try {
            count = PlatformFiles.countSealedValues(directory);
        } catch (AccessDeniedException e) {
            return "The CNG key '" + keyName + "' does not exist in the key store of the account that runs openHAB,"
                    + " and that account cannot read the directory " + directory + ". Another account probably sealed"
                    + " the values in it, because the key and the directory belong to the account that created them."
                    + " Run the openHAB service as that account again, for example NT SERVICE\\openHAB.";
        } catch (IOException e) {
            return "Cannot read the directory " + directory + ": " + Pkcs11Backend.describe(e);
        }
        if (count == 0) {
            return null;
        }
        return "The CNG key '" + keyName + "' does not exist in the key store of the openHAB account, but " + count
                + " sealed values in " + directory + " need it. Restore the key, or delete the sealed values and"
                + " store the credentials again.";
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
            throw new PlatformKeyException("The CNG key is not available");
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
        CngProvider provider = this.provider;
        this.provider = null;
        if (provider != null) {
            provider.close();
        }
    }
}
