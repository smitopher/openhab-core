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

/**
 * Creates and loads P-256 keys in the Secure Enclave of a Mac. The tests use a software stand-in.
 * <p>
 * A key is not a keychain item, because a keychain item in the Secure Enclave needs a keychain entitlement that
 * <code>java</code> does not have. Instead the caller stores the token object ID of the key, an opaque blob that only
 * the Secure Enclave of the same Mac can use, and loads the key from it.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
interface SecureEnclaveProvider {

    /** The token ID of the Secure Enclave, <code>kSecAttrTokenIDSecureEnclave</code> */
    String SECURE_ENCLAVE_TOKEN_ID = "com.apple.setoken";

    /**
     * Opens the provider. The manager uses this to create the provider only when the backend is configured.
     */
    @FunctionalInterface
    interface Opener {
        SecureEnclaveProvider open() throws GeneralSecurityException;
    }

    /**
     * Creates a P-256 key in the Secure Enclave with no access control flags, so it needs no user presence.
     *
     * @throws GeneralSecurityException if the Secure Enclave cannot create the key
     */
    Key createKey() throws GeneralSecurityException;

    /**
     * Loads a key from its token object ID.
     *
     * @param tokenObjectId the ID that {@link Key#getTokenObjectId()} returned
     * @throws GeneralSecurityException if the Secure Enclave cannot load the key
     */
    Key loadKey(byte[] tokenObjectId) throws GeneralSecurityException;

    /**
     * A P-256 key. The private key stays in the Secure Enclave.
     */
    interface Key extends AutoCloseable {

        /**
         * @return the token that holds the key, {@link #SECURE_ENCLAVE_TOKEN_ID} for a key in the Secure Enclave
         */
        String getTokenId() throws GeneralSecurityException;

        /**
         * @return the opaque ID that {@link SecureEnclaveProvider#loadKey(byte[])} accepts
         */
        byte[] getTokenObjectId() throws GeneralSecurityException;

        /**
         * @return the public key in the uncompressed X9.63 format, <code>04 || X || Y</code>
         */
        byte[] exportPublicKey() throws GeneralSecurityException;

        /**
         * @return <code>true</code> if the private key can be exported, which a key in the Secure Enclave never allows
         */
        boolean canExportPrivateKey();

        /**
         * Runs ECDH in the Secure Enclave.
         *
         * @param otherPublicKey a P-256 public key in the uncompressed X9.63 format
         * @return the X coordinate of the shared point, big-endian
         * @throws GeneralSecurityException if the Secure Enclave cannot run ECDH
         */
        byte[] agreeRawSecret(byte[] otherPublicKey) throws GeneralSecurityException;

        @Override
        void close();
    }
}
