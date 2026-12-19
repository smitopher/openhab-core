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

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;

import javax.crypto.KeyAgreement;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.junit.jupiter.api.Test;
import org.openhab.core.secrets.PlatformKeyException;

/**
 * Tests for {@link CngTokenKey}.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
public class CngTokenKeyTest {

    private static KeyPair keyPair(String curve) throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec(curve));
        return generator.generateKeyPair();
    }

    @Test
    public void encodesThePublicKeyAsAnEccPublicBlob() throws GeneralSecurityException {
        ECPublicKey key = (ECPublicKey) keyPair("secp256r1").getPublic();

        byte[] blob = CngTokenKey.encodePublicBlob(key);

        ByteBuffer buffer = ByteBuffer.wrap(blob).order(ByteOrder.LITTLE_ENDIAN);
        assertEquals(72, blob.length);
        assertEquals(CngTokenKey.ECDH_PUBLIC_P256_MAGIC, buffer.getInt());
        assertEquals(32, buffer.getInt());
        assertEquals(key.getW(), CngTokenKey.decodePublicBlob(blob).getW());
    }

    @Test
    public void padsShortCoordinates() throws GeneralSecurityException {
        // About one key in 128 has a coordinate below 2^248
        for (int i = 0; i < 4096; i++) {
            ECPublicKey key = (ECPublicKey) keyPair("secp256r1").getPublic();
            if (key.getW().getAffineX().bitLength() <= 248 || key.getW().getAffineY().bitLength() <= 248) {
                byte[] blob = CngTokenKey.encodePublicBlob(key);
                assertEquals(72, blob.length);
                assertEquals(key.getW(), CngTokenKey.decodePublicBlob(blob).getW());
                return;
            }
        }
        fail("No key with a short coordinate was generated");
    }

    @Test
    public void refusesOtherBlobs() {
        byte[] ecdsa = ByteBuffer.allocate(72).order(ByteOrder.LITTLE_ENDIAN).putInt(0x31534345).putInt(32).array();
        byte[] p384 = ByteBuffer.allocate(104).order(ByteOrder.LITTLE_ENDIAN).putInt(0x334B4345).putInt(48).array();

        assertThrows(GeneralSecurityException.class, () -> CngTokenKey.decodePublicBlob(ecdsa));
        assertThrows(GeneralSecurityException.class, () -> CngTokenKey.decodePublicBlob(p384));
        assertThrows(GeneralSecurityException.class, () -> CngTokenKey.decodePublicBlob(new byte[8]));
    }

    @Test
    public void refusesAnOtherKeyOnAnotherCurve() throws GeneralSecurityException {
        ECPublicKey p384 = (ECPublicKey) keyPair("secp384r1").getPublic();

        assertThrows(GeneralSecurityException.class, () -> CngTokenKey.encodePublicBlob(p384));
    }

    @Test
    public void returnsTheSharedSecretInJdkByteOrder() throws GeneralSecurityException {
        KeyPair other = keyPair("secp256r1");

        try (FakeCngProvider provider = new FakeCngProvider();
                CngTokenKey token = new CngTokenKey(provider.createKey("key"))) {
            KeyAgreement agreement = KeyAgreement.getInstance("ECDH");
            agreement.init(other.getPrivate());
            agreement.doPhase(token.getPublicKey(), true);
            byte[] expected = agreement.generateSecret();

            byte[] secret = token.agree((ECPublicKey) other.getPublic());

            assertArrayEquals(expected, secret);
            Arrays.fill(secret, (byte) 0);
        }
    }

    @Test
    public void sealsAndOpensAnEnvelope() throws GeneralSecurityException, PlatformKeyException {
        try (FakeCngProvider provider = new FakeCngProvider();
                CngTokenKey token = new CngTokenKey(provider.createKey("key"))) {
            byte[] blob = EcdhEnvelope.seal(token.getPublicKey(), "name", new byte[] { 1, 2, 3 });

            assertArrayEquals(new byte[] { 1, 2, 3 }, EcdhEnvelope.open(token, "name", blob));
        }
    }
}
