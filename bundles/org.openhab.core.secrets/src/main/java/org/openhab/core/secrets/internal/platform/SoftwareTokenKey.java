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

import javax.crypto.KeyAgreement;

import org.eclipse.jdt.annotation.NonNullByDefault;

/**
 * A {@link TokenKey} with a key pair in memory. The <code>software</code> backend uses it, and so do the tests of the
 * hardware backends. No hardware protects the private key.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
class SoftwareTokenKey implements TokenKey {

    private final KeyPair keyPair;
    boolean closed;

    /**
     * Creates a new key pair.
     *
     * @param curve the name of the curve, for example <code>secp256r1</code>
     */
    SoftwareTokenKey(String curve) {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
            generator.initialize(new ECGenParameterSpec(curve));
            keyPair = generator.generateKeyPair();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * Uses a stored key pair.
     */
    SoftwareTokenKey(KeyPair keyPair) {
        this.keyPair = keyPair;
    }

    KeyPair getKeyPair() {
        return keyPair;
    }

    @Override
    public ECPublicKey getPublicKey() {
        return (ECPublicKey) keyPair.getPublic();
    }

    @Override
    public byte[] agree(ECPublicKey otherKey) throws GeneralSecurityException {
        KeyAgreement agreement = KeyAgreement.getInstance("ECDH");
        agreement.init(keyPair.getPrivate());
        agreement.doPhase(otherKey, true);
        return agreement.generateSecret();
    }

    @Override
    public void close() {
        closed = true;
    }
}
