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
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import javax.crypto.KeyAgreement;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;

/**
 * A {@link SecureEnclaveProvider} with software keys, for tests without a Mac. A token object ID is a random handle
 * for a key pair in a map, so clearing the map models another Mac or a reset Secure Enclave.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
class FakeSecureEnclaveProvider implements SecureEnclaveProvider {

    private static final SecureRandom RANDOM = new SecureRandom();

    final Map<String, KeyPair> keys = new ConcurrentHashMap<>();
    final List<FakeKey> handedOut = new ArrayList<>();
    int createdKeys;
    int opens;
    String tokenId = SECURE_ENCLAVE_TOKEN_ID;
    boolean exportable;
    // Like SecKeyCreateWithData without a token object ID: loading creates a new key
    boolean loadCreatesNewKey;
    boolean agreementFails;
    @Nullable
    GeneralSecurityException openFailure;

    /**
     * The opener of the backend. Each call counts as one open of the provider.
     */
    SecureEnclaveProvider open() throws GeneralSecurityException {
        opens++;
        GeneralSecurityException failure = openFailure;
        if (failure != null) {
            throw failure;
        }
        return this;
    }

    @Override
    public Key createKey() throws GeneralSecurityException {
        createdKeys++;
        byte[] id = new byte[32];
        RANDOM.nextBytes(id);
        keys.put(HexFormat.of().formatHex(id), generate());
        return handOut(id);
    }

    @Override
    public Key loadKey(byte[] tokenObjectId) throws GeneralSecurityException {
        if (loadCreatesNewKey) {
            return createKey();
        }
        if (!keys.containsKey(HexFormat.of().formatHex(tokenObjectId))) {
            throw new GeneralSecurityException("CryptoTokenKit error -3");
        }
        return handOut(tokenObjectId);
    }

    private Key handOut(byte[] id) {
        FakeKey key = new FakeKey(id);
        handedOut.add(key);
        return key;
    }

    private static KeyPair generate() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        return generator.generateKeyPair();
    }

    class FakeKey implements Key {

        final byte[] id;
        boolean closed;

        FakeKey(byte[] id) {
            this.id = id;
        }

        private KeyPair pair() throws GeneralSecurityException {
            KeyPair pair = keys.get(HexFormat.of().formatHex(id));
            if (pair == null) {
                throw new GeneralSecurityException("CryptoTokenKit error -3");
            }
            return pair;
        }

        @Override
        public String getTokenId() {
            return tokenId;
        }

        @Override
        public byte[] getTokenObjectId() {
            return id.clone();
        }

        @Override
        public byte[] exportPublicKey() throws GeneralSecurityException {
            return SecureEnclaveTokenKey.encodeX963((ECPublicKey) pair().getPublic());
        }

        @Override
        public boolean canExportPrivateKey() {
            return exportable;
        }

        @Override
        public byte[] agreeRawSecret(byte[] otherPublicKey) throws GeneralSecurityException {
            if (agreementFails) {
                throw new GeneralSecurityException("CryptoTokenKit error -3");
            }
            KeyAgreement agreement = KeyAgreement.getInstance("ECDH");
            agreement.init(pair().getPrivate());
            agreement.doPhase(SecureEnclaveTokenKey.decodeX963(otherPublicKey), true);
            return agreement.generateSecret();
        }

        @Override
        public void close() {
            closed = true;
        }
    }
}
