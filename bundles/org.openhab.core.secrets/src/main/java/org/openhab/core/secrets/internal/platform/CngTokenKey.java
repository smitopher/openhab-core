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
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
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
 * A {@link TokenKey} for an ECDH P-256 key in CNG, so that the <code>cng</code> backend seals values in the same
 * {@link EcdhEnvelope} format as the <code>pkcs11</code> backend.
 * <p>
 * CNG gives public keys as a <code>BCRYPT_ECCPUBLIC_BLOB</code>: a little-endian magic number and key length, then X
 * and Y as big-endian numbers of the key length. It gives the raw ECDH secret in little-endian order, the reverse of
 * the JDK.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
final class CngTokenKey implements TokenKey {

    /** <code>BCRYPT_ECDH_PUBLIC_P256_MAGIC</code>, "ECK1" */
    static final int ECDH_PUBLIC_P256_MAGIC = 0x314B4345;
    static final int P256_KEY_SIZE = 32;

    private static final ECParameterSpec P256 = p256();

    private final CngProvider.Key key;
    private final ECPublicKey publicKey;

    /**
     * @param key an ECDH P-256 key. The token key closes it.
     * @throws GeneralSecurityException if the key is not an ECDH P-256 key
     */
    CngTokenKey(CngProvider.Key key) throws GeneralSecurityException {
        this.key = key;
        this.publicKey = decodePublicBlob(key.exportPublicBlob());
    }

    @Override
    public ECPublicKey getPublicKey() {
        return publicKey;
    }

    @Override
    public byte[] agree(ECPublicKey otherKey) throws GeneralSecurityException {
        byte[] raw = key.agreeRawSecret(encodePublicBlob(otherKey));
        try {
            if (raw.length != P256_KEY_SIZE) {
                throw new GeneralSecurityException("CNG returned a shared secret of " + raw.length + " bytes");
            }
            byte[] secret = new byte[raw.length];
            for (int i = 0; i < raw.length; i++) {
                secret[i] = raw[raw.length - 1 - i];
            }
            return secret;
        } finally {
            Arrays.fill(raw, (byte) 0);
        }
    }

    @Override
    public void close() {
        key.close();
    }

    static ECPublicKey decodePublicBlob(byte[] blob) throws GeneralSecurityException {
        ByteBuffer buffer = ByteBuffer.wrap(blob).order(ByteOrder.LITTLE_ENDIAN);
        if (blob.length != 8 + 2 * P256_KEY_SIZE || buffer.getInt() != ECDH_PUBLIC_P256_MAGIC
                || buffer.getInt() != P256_KEY_SIZE) {
            throw new GeneralSecurityException("The CNG key is not an ECDH P-256 key");
        }
        BigInteger x = new BigInteger(1, Arrays.copyOfRange(blob, 8, 8 + P256_KEY_SIZE));
        BigInteger y = new BigInteger(1, Arrays.copyOfRange(blob, 8 + P256_KEY_SIZE, blob.length));
        return (ECPublicKey) KeyFactory.getInstance("EC").generatePublic(new ECPublicKeySpec(new ECPoint(x, y), P256));
    }

    static byte[] encodePublicBlob(ECPublicKey key) throws GeneralSecurityException {
        ECParameterSpec params = key.getParams();
        if (!params.getCurve().equals(P256.getCurve()) || !params.getGenerator().equals(P256.getGenerator())) {
            throw new GeneralSecurityException("The other key is not on the P-256 curve");
        }
        ByteBuffer buffer = ByteBuffer.allocate(8 + 2 * P256_KEY_SIZE).order(ByteOrder.LITTLE_ENDIAN);
        buffer.putInt(ECDH_PUBLIC_P256_MAGIC).putInt(P256_KEY_SIZE);
        buffer.put(unsigned(key.getW().getAffineX())).put(unsigned(key.getW().getAffineY()));
        return buffer.array();
    }

    private static byte[] unsigned(BigInteger value) {
        byte[] bytes = value.toByteArray();
        byte[] fixed = new byte[P256_KEY_SIZE];
        int length = Math.min(bytes.length, P256_KEY_SIZE);
        System.arraycopy(bytes, bytes.length - length, fixed, P256_KEY_SIZE - length, length);
        return fixed;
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
