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
import java.nio.BufferUnderflowException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECFieldFp;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.EllipticCurve;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.openhab.core.secrets.PlatformKeyException;

/**
 * Seals values with an EC key on a token, in a versioned format.
 * <p>
 * Each value gets a new ephemeral EC key pair. ECDH between the ephemeral private key and the token's public key gives
 * a shared secret, and HKDF-SHA256 turns it into an AES-256 key. AES-GCM encrypts the value, and its associated data
 * holds the header and the name, so a blob cannot be renamed or changed. Unsealing runs ECDH on the token with the
 * ephemeral public key from the header.
 * <p>
 * Format version 1:
 *
 * <pre>
 * "OHPK" | version (1 byte) | algorithm (1 byte) | key length (2 bytes) | ephemeral public key (X.509)
 *        | IV (12 bytes) | ciphertext and GCM tag
 * </pre>
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
final class EcdhEnvelope {

    static final byte VERSION = 1;
    static final byte ALGORITHM_ECDH_HKDF_SHA256_AES256_GCM = 1;

    private static final byte[] MAGIC = { 'O', 'H', 'P', 'K' };
    private static final int IV_SIZE = 12;
    private static final int TAG_SIZE_BITS = 128;
    private static final int KEY_SIZE = 32;
    private static final int HASH_SIZE = 32;
    private static final byte[] HKDF_INFO = "openHAB platform secure storage v1".getBytes(StandardCharsets.US_ASCII);
    private static final SecureRandom RANDOM = new SecureRandom();

    private EcdhEnvelope() {
    }

    /**
     * Seals a value for a token. Only the public key is needed, so this runs in software.
     *
     * @param tokenKey the public key of the token
     * @param name the name that the blob is bound to
     * @param plaintext the value
     * @return the blob
     * @throws GeneralSecurityException if the JDK cannot run the algorithms
     */
    static byte[] seal(ECPublicKey tokenKey, String name, byte[] plaintext) throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(tokenKey.getParams(), RANDOM);
        KeyPair ephemeral = generator.generateKeyPair();
        KeyAgreement agreement = KeyAgreement.getInstance("ECDH");
        agreement.init(ephemeral.getPrivate());
        agreement.doPhase(tokenKey, true);
        byte[] sharedSecret = agreement.generateSecret();

        byte[] ephemeralKey = ephemeral.getPublic().getEncoded();
        byte[] iv = new byte[IV_SIZE];
        RANDOM.nextBytes(iv);
        ByteBuffer header = ByteBuffer.allocate(MAGIC.length + 4 + ephemeralKey.length + IV_SIZE);
        header.put(MAGIC).put(VERSION).put(ALGORITHM_ECDH_HKDF_SHA256_AES256_GCM).putShort((short) ephemeralKey.length)
                .put(ephemeralKey).put(iv);

        Cipher cipher = createCipher(Cipher.ENCRYPT_MODE, sharedSecret, iv);
        cipher.updateAAD(header.array());
        cipher.updateAAD(name.getBytes(StandardCharsets.UTF_8));
        byte[] ciphertext = cipher.doFinal(plaintext);

        byte[] blob = Arrays.copyOf(header.array(), header.capacity() + ciphertext.length);
        System.arraycopy(ciphertext, 0, blob, header.capacity(), ciphertext.length);
        return blob;
    }

    /**
     * Unseals a blob with the token.
     *
     * @param token the token whose public key sealed the blob
     * @param name the name that the blob is bound to
     * @param blob the blob
     * @return the value. The caller clears the array.
     * @throws PlatformKeyException if the blob is malformed, was changed, or was sealed for another name or token
     */
    static byte[] open(TokenKey token, String name, byte[] blob) throws PlatformKeyException {
        ByteBuffer buffer = ByteBuffer.wrap(blob);
        byte[] ephemeralKey;
        byte[] iv = new byte[IV_SIZE];
        try {
            byte[] magic = new byte[MAGIC.length];
            buffer.get(magic);
            if (!Arrays.equals(MAGIC, magic)) {
                throw new PlatformKeyException("The sealed value '" + name + "' has an unknown format");
            }
            byte version = buffer.get();
            byte algorithm = buffer.get();
            if (version != VERSION || algorithm != ALGORITHM_ECDH_HKDF_SHA256_AES256_GCM) {
                throw new PlatformKeyException("The sealed value '" + name + "' has the unsupported format version "
                        + version + " with algorithm " + algorithm);
            }
            ephemeralKey = new byte[Short.toUnsignedInt(buffer.getShort())];
            buffer.get(ephemeralKey);
            buffer.get(iv);
        } catch (BufferUnderflowException e) {
            throw new PlatformKeyException("The sealed value '" + name + "' is truncated", e);
        }
        int headerSize = buffer.position();

        byte[] sharedSecret;
        try {
            ECPublicKey otherKey = decodeKey(ephemeralKey, token.getPublicKey().getParams());
            sharedSecret = token.agree(otherKey);
        } catch (GeneralSecurityException e) {
            throw new PlatformKeyException("The token cannot unseal the value '" + name + "'", e);
        }
        try {
            Cipher cipher = createCipher(Cipher.DECRYPT_MODE, sharedSecret, iv);
            cipher.updateAAD(blob, 0, headerSize);
            cipher.updateAAD(name.getBytes(StandardCharsets.UTF_8));
            return cipher.doFinal(blob, headerSize, blob.length - headerSize);
        } catch (AEADBadTagException e) {
            throw new PlatformKeyException("Cannot unseal the value '" + name
                    + "'. It was changed, renamed, or sealed with another token key.", e);
        } catch (GeneralSecurityException e) {
            throw new PlatformKeyException("Cannot unseal the value '" + name + "'", e);
        }
    }

    private static Cipher createCipher(int mode, byte[] sharedSecret, byte[] iv) throws GeneralSecurityException {
        byte[] key = hkdfSha256(new byte[0], sharedSecret, HKDF_INFO, KEY_SIZE);
        Arrays.fill(sharedSecret, (byte) 0);
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(mode, new SecretKeySpec(key, "AES"), new GCMParameterSpec(TAG_SIZE_BITS, iv));
            return cipher;
        } finally {
            Arrays.fill(key, (byte) 0);
        }
    }

    /**
     * Decodes the ephemeral public key and checks that it is a point on the token's curve. Without the check, a crafted
     * blob could make the token run ECDH with a point on a weaker curve.
     */
    private static ECPublicKey decodeKey(byte[] encoded, ECParameterSpec expected) throws GeneralSecurityException {
        PublicKey key = KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(encoded));
        if (!(key instanceof ECPublicKey ecKey) || !sameCurve(ecKey.getParams(), expected)
                || !isOnCurve(ecKey.getW(), expected.getCurve())) {
            throw new GeneralSecurityException("The ephemeral key is not a point on the curve of the token key");
        }
        return ecKey;
    }

    private static boolean sameCurve(ECParameterSpec a, ECParameterSpec b) {
        return a.getCurve().equals(b.getCurve()) && a.getGenerator().equals(b.getGenerator())
                && a.getOrder().equals(b.getOrder()) && a.getCofactor() == b.getCofactor();
    }

    private static boolean isOnCurve(ECPoint point, EllipticCurve curve) {
        if (ECPoint.POINT_INFINITY.equals(point) || !(curve.getField() instanceof ECFieldFp field)) {
            return false;
        }
        BigInteger p = field.getP();
        BigInteger x = point.getAffineX();
        BigInteger y = point.getAffineY();
        if (x.signum() < 0 || x.compareTo(p) >= 0 || y.signum() < 0 || y.compareTo(p) >= 0) {
            return false;
        }
        BigInteger left = y.multiply(y).mod(p);
        BigInteger right = x.pow(3).add(curve.getA().multiply(x)).add(curve.getB()).mod(p);
        return left.equals(right);
    }

    /**
     * HKDF with HMAC-SHA256 as defined in RFC 5869. Java 21 has no HKDF API.
     */
    static byte[] hkdfSha256(byte[] salt, byte[] inputKeyMaterial, byte[] info, int length)
            throws GeneralSecurityException {
        if (length > 255 * HASH_SIZE) {
            throw new IllegalArgumentException("HKDF output is limited to " + 255 * HASH_SIZE + " bytes");
        }
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(salt.length == 0 ? new byte[HASH_SIZE] : salt, "HmacSHA256"));
        byte[] pseudoRandomKey = mac.doFinal(inputKeyMaterial);
        mac.init(new SecretKeySpec(pseudoRandomKey, "HmacSHA256"));
        Arrays.fill(pseudoRandomKey, (byte) 0);

        byte[] output = new byte[length];
        byte[] block = new byte[0];
        int offset = 0;
        for (int counter = 1; offset < length; counter++) {
            mac.update(block);
            mac.update(info);
            mac.update((byte) counter);
            Arrays.fill(block, (byte) 0);
            block = mac.doFinal();
            int count = Math.min(block.length, length - offset);
            System.arraycopy(block, 0, output, offset, count);
            offset += count;
        }
        Arrays.fill(block, (byte) 0);
        return output;
    }
}
