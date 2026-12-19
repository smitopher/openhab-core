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
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import javax.crypto.KeyAgreement;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;

/**
 * A {@link CngProvider} with software keys, for tests without Windows. Like CNG, it gives the shared secret in
 * little-endian order.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
class FakeCngProvider implements CngProvider {

    final Map<String, KeyPair> keys = new HashMap<>();
    final List<FakeKey> openedKeys = new ArrayList<>();
    final List<String> createdKeys = new ArrayList<>();
    int implementationType = IMPL_HARDWARE_FLAG;
    // The value that an Infineon TPM 2.0 reported in the manual test
    String platformType = "TPM-Version:2.0 -Level:0-Revision:1.16-VendorID:'IFX '-Firmware:458815.858368";
    @Nullable
    GeneralSecurityException platformTypeFailure;
    int exportPolicy;
    byte @Nullable [] publicBlob;
    @Nullable
    GeneralSecurityException openFailure;
    boolean closed;
    int opens;

    /**
     * The opener of the backend. Each call counts as one open of the provider.
     */
    CngProvider open() throws GeneralSecurityException {
        opens++;
        GeneralSecurityException failure = openFailure;
        if (failure != null) {
            throw failure;
        }
        closed = false;
        return this;
    }

    @Override
    public int getImplementationType() {
        return implementationType;
    }

    @Override
    public String getPlatformType() throws GeneralSecurityException {
        GeneralSecurityException failure = platformTypeFailure;
        if (failure != null) {
            throw failure;
        }
        return platformType;
    }

    @Override
    public @Nullable Key openKey(String name) {
        KeyPair keyPair = keys.get(name);
        return keyPair == null ? null : track(keyPair);
    }

    @Override
    public Key createKey(String name) throws GeneralSecurityException {
        if (keys.containsKey(name)) {
            throw new GeneralSecurityException("NTE_EXISTS");
        }
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair keyPair = generator.generateKeyPair();
        keys.put(name, keyPair);
        createdKeys.add(name);
        return track(keyPair);
    }

    private FakeKey track(KeyPair keyPair) {
        FakeKey key = new FakeKey(keyPair);
        openedKeys.add(key);
        return key;
    }

    @Override
    public void close() {
        closed = true;
    }

    class FakeKey implements Key {

        private final KeyPair keyPair;
        boolean closed;

        FakeKey(KeyPair keyPair) {
            this.keyPair = keyPair;
        }

        @Override
        public int getExportPolicy() {
            return exportPolicy;
        }

        @Override
        public byte[] exportPublicBlob() throws GeneralSecurityException {
            byte[] blob = publicBlob;
            if (blob != null) {
                return blob;
            }
            return CngTokenKey.encodePublicBlob((ECPublicKey) keyPair.getPublic());
        }

        @Override
        public byte[] agreeRawSecret(byte[] publicBlob) throws GeneralSecurityException {
            if (closed || FakeCngProvider.this.closed) {
                throw new GeneralSecurityException("closed");
            }
            KeyAgreement agreement = KeyAgreement.getInstance("ECDH");
            agreement.init(keyPair.getPrivate());
            agreement.doPhase(CngTokenKey.decodePublicBlob(publicBlob), true);
            byte[] secret = agreement.generateSecret();
            byte[] littleEndian = new byte[secret.length];
            for (int i = 0; i < secret.length; i++) {
                littleEndian[i] = secret[secret.length - 1 - i];
            }
            return littleEndian;
        }

        @Override
        public void close() {
            closed = true;
        }
    }
}
