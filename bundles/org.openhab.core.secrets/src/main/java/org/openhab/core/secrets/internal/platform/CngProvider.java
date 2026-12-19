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

import java.security.GeneralSecurityException;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;

/**
 * The Windows CNG calls that {@link CngBackend} needs, on an open handle of the Microsoft Platform Crypto Provider.
 * {@link NcryptProvider} makes the calls; tests use a stand-in.
 * <p>
 * The provider only makes the calls. {@link CngBackend} decides whether a key is good enough.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
interface CngProvider extends AutoCloseable {

    /** <code>NCRYPT_IMPL_HARDWARE_FLAG</code> of the <code>Impl Type</code> property */
    int IMPL_HARDWARE_FLAG = 0x1;
    /** <code>NCRYPT_IMPL_SOFTWARE_FLAG</code> of the <code>Impl Type</code> property */
    int IMPL_SOFTWARE_FLAG = 0x2;

    /**
     * Opens the provider. The default is {@link NcryptProvider#open}.
     */
    @FunctionalInterface
    interface Opener {
        CngProvider open() throws GeneralSecurityException;
    }

    /**
     * @return the <code>Impl Type</code> property of the provider, a combination of the <code>NCRYPT_IMPL_*</code>
     *         flags. The Platform Crypto Provider gives this property only for the provider, not for each key.
     */
    int getImplementationType() throws GeneralSecurityException;

    /**
     * @return the <code>PCP_PLATFORM_TYPE</code> property of the provider, for example
     *         <code>TPM-Version:2.0 -Level:0-Revision:1.16-VendorID:'IFX '-Firmware:458815.858368</code>
     */
    String getPlatformType() throws GeneralSecurityException;

    /**
     * Opens a key of the current user.
     *
     * @param name the name of the key
     * @return the key, or <code>null</code> if the user has no key with this name
     * @throws GeneralSecurityException if the key exists but cannot be opened
     */
    @Nullable
    Key openKey(String name) throws GeneralSecurityException;

    /**
     * Creates an ECDH P-256 key of the current user. The key can only be used for key agreement, and its export policy
     * allows no export.
     *
     * @param name the name of the key
     * @return the key
     * @throws GeneralSecurityException if the key cannot be created, for example because a key with this name exists
     */
    Key createKey(String name) throws GeneralSecurityException;

    /**
     * Frees the provider handle. Close the keys that were opened with it first, because they use it.
     */
    @Override
    void close();

    /**
     * A persisted key.
     */
    interface Key extends AutoCloseable {

        /**
         * @return the <code>Export Policy</code> property. 0 means that the key cannot be exported.
         */
        int getExportPolicy() throws GeneralSecurityException;

        /**
         * @return the public key as a <code>BCRYPT_ECCPUBLIC_BLOB</code>
         */
        byte[] exportPublicBlob() throws GeneralSecurityException;

        /**
         * Runs ECDH with the private key and returns the shared secret in the byte order that
         * <code>BCRYPT_KDF_RAW_SECRET</code> uses, which is little-endian.
         *
         * @param publicBlob the other public key as a <code>BCRYPT_ECCPUBLIC_BLOB</code>
         * @return the shared secret. The caller clears the array.
         */
        byte[] agreeRawSecret(byte[] publicBlob) throws GeneralSecurityException;

        /**
         * Frees the key handle. The key stays in the key store.
         */
        @Override
        void close();
    }
}
