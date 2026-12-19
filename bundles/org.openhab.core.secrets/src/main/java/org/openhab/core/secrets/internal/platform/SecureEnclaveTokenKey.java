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

import java.math.BigInteger;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.util.Arrays;

import org.eclipse.jdt.annotation.NonNullByDefault;

/**
 * A P-256 key in the Secure Enclave, for the {@link EcdhEnvelope} format.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
final class SecureEnclaveTokenKey implements TokenKey {

    static final int P256_KEY_SIZE = 32;
    static final int X963_UNCOMPRESSED = 0x04;
    static final int X963_SIZE = 1 + 2 * P256_KEY_SIZE;

    private static final ECParameterSpec P256 = p256();

    private final SecureEnclaveProvider.Key key;
    private final ECPublicKey publicKey;

    /**
     * @param key a P-256 key. The token key closes it.
     * @throws GeneralSecurityException if the key is not a P-256 key
     */
    SecureEnclaveTokenKey(SecureEnclaveProvider.Key key) throws GeneralSecurityException {
        this.key = key;
        this.publicKey = decodeX963(key.exportPublicKey());
    }

    @Override
    public ECPublicKey getPublicKey() {
        return publicKey;
    }

    @Override
    public byte[] agree(ECPublicKey otherKey) throws GeneralSecurityException {
        byte[] secret = key.agreeRawSecret(encodeX963(otherKey));
        if (secret.length != P256_KEY_SIZE) {
            Arrays.fill(secret, (byte) 0);
            throw new GeneralSecurityException(
                    "The Secure Enclave returned a shared secret of " + secret.length + " bytes");
        }
        return secret;
    }

    @Override
    public void close() {
        key.close();
    }

    static ECPublicKey decodeX963(byte[] encoded) throws GeneralSecurityException {
        if (encoded.length != X963_SIZE || encoded[0] != X963_UNCOMPRESSED) {
            throw new GeneralSecurityException("The Secure Enclave key is not an uncompressed P-256 key");
        }
        BigInteger x = new BigInteger(1, Arrays.copyOfRange(encoded, 1, 1 + P256_KEY_SIZE));
        BigInteger y = new BigInteger(1, Arrays.copyOfRange(encoded, 1 + P256_KEY_SIZE, X963_SIZE));
        return (ECPublicKey) KeyFactory.getInstance("EC").generatePublic(new ECPublicKeySpec(new ECPoint(x, y), P256));
    }

    static byte[] encodeX963(ECPublicKey key) throws GeneralSecurityException {
        ECParameterSpec params = key.getParams();
        if (!params.getCurve().equals(P256.getCurve()) || !params.getGenerator().equals(P256.getGenerator())) {
            throw new GeneralSecurityException("The other key is not on the P-256 curve");
        }
        byte[] encoded = new byte[X963_SIZE];
        encoded[0] = X963_UNCOMPRESSED;
        copyUnsigned(key.getW().getAffineX(), encoded, 1);
        copyUnsigned(key.getW().getAffineY(), encoded, 1 + P256_KEY_SIZE);
        return encoded;
    }

    private static void copyUnsigned(BigInteger value, byte[] target, int offset) {
        byte[] bytes = value.toByteArray();
        int length = Math.min(bytes.length, P256_KEY_SIZE);
        System.arraycopy(bytes, bytes.length - length, target, offset + P256_KEY_SIZE - length, length);
    }

    private static ECParameterSpec p256() {
        try {
            AlgorithmParameters parameters = AlgorithmParameters.getInstance("EC");
            parameters.init(new ECGenParameterSpec("secp256r1"));
            return parameters.getParameterSpec(ECParameterSpec.class);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("The JDK does not support P-256", e);
        }
    }
}
