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

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;

import javax.crypto.KeyAgreement;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.junit.jupiter.api.Test;

/**
 * Tests for {@link SecureEnclaveTokenKey}.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
public class SecureEnclaveTokenKeyTest {

    private static KeyPair generate(String curve) throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec(curve));
        return generator.generateKeyPair();
    }

    @Test
    public void encodesAndDecodesX963PublicKeys() throws GeneralSecurityException {
        ECPublicKey key = (ECPublicKey) generate("secp256r1").getPublic();

        byte[] encoded = SecureEnclaveTokenKey.encodeX963(key);

        assertEquals(SecureEnclaveTokenKey.X963_SIZE, encoded.length);
        assertEquals(4, encoded[0]);
        assertEquals(key.getW(), SecureEnclaveTokenKey.decodeX963(encoded).getW());
    }

    @Test
    public void refusesOtherEncodingsAndCurves() throws GeneralSecurityException {
        byte[] compressed = new byte[33];
        compressed[0] = 2;
        assertThrows(GeneralSecurityException.class, () -> SecureEnclaveTokenKey.decodeX963(compressed));

        ECPublicKey p384 = (ECPublicKey) generate("secp384r1").getPublic();
        assertThrows(GeneralSecurityException.class, () -> SecureEnclaveTokenKey.encodeX963(p384));
    }

    @Test
    public void agreesLikeTheJdk() throws GeneralSecurityException {
        FakeSecureEnclaveProvider provider = new FakeSecureEnclaveProvider();
        KeyPair other = generate("secp256r1");
        try (SecureEnclaveTokenKey token = new SecureEnclaveTokenKey(provider.createKey())) {
            KeyAgreement agreement = KeyAgreement.getInstance("ECDH");
            agreement.init(other.getPrivate());
            agreement.doPhase(token.getPublicKey(), true);

            assertArrayEquals(agreement.generateSecret(), token.agree((ECPublicKey) other.getPublic()));
        }
        assertTrue(provider.handedOut.get(0).closed);
    }
}
