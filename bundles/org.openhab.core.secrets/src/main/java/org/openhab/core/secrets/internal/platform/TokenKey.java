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
import java.security.interfaces.ECPublicKey;

import org.eclipse.jdt.annotation.NonNullByDefault;

/**
 * An EC key pair whose private key stays on a hardware token.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
interface TokenKey extends AutoCloseable {

    /**
     * @return the public key of the pair
     */
    ECPublicKey getPublicKey();

    /**
     * Runs ECDH on the token with the private key of the pair.
     *
     * @param otherKey a public key on the same curve
     * @return the shared secret. The caller clears the array.
     * @throws GeneralSecurityException if the token cannot run ECDH
     */
    byte[] agree(ECPublicKey otherKey) throws GeneralSecurityException;

    /**
     * Logs out of the token.
     */
    @Override
    void close();
}
