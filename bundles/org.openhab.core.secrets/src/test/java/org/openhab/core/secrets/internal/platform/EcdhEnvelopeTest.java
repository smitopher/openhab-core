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

import static org.junit.jupiter.api.Assertions.*;

import java.math.BigInteger;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.HexFormat;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.openhab.core.secrets.PlatformKeyException;

/**
 * Tests for {@link EcdhEnvelope}.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
public class EcdhEnvelopeTest {

    private static final String NAME = "org.openhab.secrets.openbao";
    private static final byte[] VALUE = "s3cr3t-value".getBytes(StandardCharsets.UTF_8);
    // Magic, version, algorithm and key length
    private static final int KEY_OFFSET = 8;

    private final SoftwareTokenKey token = new SoftwareTokenKey("secp256r1");

    @ParameterizedTest
    @ValueSource(strings = { "secp256r1", "secp384r1", "secp521r1" })
    public void unsealsWhatItSeals(String curve) throws GeneralSecurityException, PlatformKeyException {
        SoftwareTokenKey token = new SoftwareTokenKey(curve);

        byte[] blob = EcdhEnvelope.seal(token.getPublicKey(), NAME, VALUE);

        assertArrayEquals(VALUE, EcdhEnvelope.open(token, NAME, blob));
    }

    @Test
    public void sealsEachValueWithNewKeys() throws GeneralSecurityException {
        byte[] first = EcdhEnvelope.seal(token.getPublicKey(), NAME, VALUE);
        byte[] second = EcdhEnvelope.seal(token.getPublicKey(), NAME, VALUE);

        assertFalse(Arrays.equals(first, second));
        assertEquals(-1, indexOf(first, VALUE));
    }

    @Test
    public void writesVersionedHeader() throws GeneralSecurityException {
        byte[] blob = EcdhEnvelope.seal(token.getPublicKey(), NAME, VALUE);

        assertArrayEquals("OHPK".getBytes(StandardCharsets.US_ASCII), Arrays.copyOf(blob, 4));
        assertEquals(EcdhEnvelope.VERSION, blob[4]);
        assertEquals(EcdhEnvelope.ALGORITHM_ECDH_HKDF_SHA256_AES256_GCM, blob[5]);
    }

    @Test
    public void refusesBlobUnderAnotherName() throws GeneralSecurityException {
        byte[] blob = EcdhEnvelope.seal(token.getPublicKey(), NAME, VALUE);

        PlatformKeyException e = assertThrows(PlatformKeyException.class,
                () -> EcdhEnvelope.open(token, "org.openhab.secrets.other", blob));
        assertTrue(String.valueOf(e.getMessage()).contains("renamed"));
    }

    @Test
    public void refusesBlobForAnotherToken() throws GeneralSecurityException {
        try (SoftwareTokenKey otherToken = new SoftwareTokenKey("secp256r1")) {
            byte[] blob = EcdhEnvelope.seal(otherToken.getPublicKey(), NAME, VALUE);

            assertThrows(PlatformKeyException.class, () -> EcdhEnvelope.open(token, NAME, blob));
        }
    }

    @Test
    public void refusesChangedBlob() throws GeneralSecurityException {
        byte[] blob = EcdhEnvelope.seal(token.getPublicKey(), NAME, VALUE);

        for (int i = 0; i < blob.length; i++) {
            byte[] changed = blob.clone();
            changed[i] ^= 1;
            assertThrows(PlatformKeyException.class, () -> EcdhEnvelope.open(token, NAME, changed), "byte " + i);
        }
    }

    @Test
    public void refusesTruncatedBlob() throws GeneralSecurityException {
        byte[] blob = EcdhEnvelope.seal(token.getPublicKey(), NAME, VALUE);

        for (int length : new int[] { 0, 3, 7, 40, blob.length - 1 }) {
            byte[] truncated = Arrays.copyOf(blob, length);
            assertThrows(PlatformKeyException.class, () -> EcdhEnvelope.open(token, NAME, truncated),
                    "length " + length);
        }
    }

    @Test
    public void reportsTokenFailureAsCheckedException() throws GeneralSecurityException {
        byte[] blob = EcdhEnvelope.seal(token.getPublicKey(), NAME, VALUE);
        TokenKey failingToken = new SoftwareTokenKey("secp256r1") {
            @Override
            public ECPublicKey getPublicKey() {
                return token.getPublicKey();
            }

            @Override
            public byte[] agree(ECPublicKey otherKey) throws GeneralSecurityException {
                throw new GeneralSecurityException("The PKCS#11 token cannot run ECDH");
            }
        };

        PlatformKeyException e = assertThrows(PlatformKeyException.class,
                () -> EcdhEnvelope.open(failingToken, NAME, blob));
        assertTrue(String.valueOf(e.getMessage()).contains("cannot unseal"));
        failingToken.close();
    }

    @Test
    public void refusesUnknownVersion() throws GeneralSecurityException {
        byte[] blob = EcdhEnvelope.seal(token.getPublicKey(), NAME, VALUE);
        blob[4] = 2;

        PlatformKeyException e = assertThrows(PlatformKeyException.class, () -> EcdhEnvelope.open(token, NAME, blob));
        assertTrue(String.valueOf(e.getMessage()).contains("version 2"));
    }

    @Test
    public void refusesEphemeralKeyOnAnotherCurve() throws GeneralSecurityException {
        try (SoftwareTokenKey otherToken = new SoftwareTokenKey("secp384r1")) {
            byte[] blob = EcdhEnvelope.seal(otherToken.getPublicKey(), NAME, VALUE);

            PlatformKeyException e = assertThrows(PlatformKeyException.class,
                    () -> EcdhEnvelope.open(token, NAME, blob));
            assertTrue(String.valueOf(e.getMessage()).contains("cannot unseal"));
        }
    }

    @Test
    public void refusesEphemeralKeyThatIsNotOnTheCurve() throws GeneralSecurityException {
        byte[] blob = EcdhEnvelope.seal(token.getPublicKey(), NAME, VALUE);
        int keyLength = Short.toUnsignedInt(ByteBuffer.wrap(blob, 6, 2).getShort());
        ECPublicKey key = (ECPublicKey) KeyFactory.getInstance("EC")
                .generatePublic(new X509EncodedKeySpec(Arrays.copyOfRange(blob, KEY_OFFSET, KEY_OFFSET + keyLength)));
        ECPoint point = key.getW();
        ECPoint offCurve = new ECPoint(point.getAffineX(), point.getAffineY().add(BigInteger.ONE));
        byte[] encoded = KeyFactory.getInstance("EC").generatePublic(new ECPublicKeySpec(offCurve, key.getParams()))
                .getEncoded();
        assertEquals(keyLength, encoded.length);
        System.arraycopy(encoded, 0, blob, KEY_OFFSET, keyLength);

        PlatformKeyException e = assertThrows(PlatformKeyException.class, () -> EcdhEnvelope.open(token, NAME, blob));
        assertTrue(String.valueOf(e.getCause()).contains("not a point on the curve"));
    }

    @Test
    public void derivesHkdfTestVectorFromRfc5869() throws GeneralSecurityException {
        HexFormat hex = HexFormat.of();
        byte[] okm = EcdhEnvelope.hkdfSha256(hex.parseHex("000102030405060708090a0b0c"),
                hex.parseHex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b"), hex.parseHex("f0f1f2f3f4f5f6f7f8f9"), 42);

        assertEquals("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
                hex.formatHex(okm));
    }

    @Test
    public void derivesHkdfTestVectorWithoutSaltFromRfc5869() throws GeneralSecurityException {
        HexFormat hex = HexFormat.of();
        byte[] okm = EcdhEnvelope.hkdfSha256(new byte[0], hex.parseHex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b"),
                new byte[0], 42);

        assertEquals("8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8",
                hex.formatHex(okm));
    }

    private static int indexOf(byte[] array, byte[] part) {
        for (int i = 0; i + part.length <= array.length; i++) {
            if (Arrays.equals(array, i, i + part.length, part, 0, part.length)) {
                return i;
            }
        }
        return -1;
    }
}
