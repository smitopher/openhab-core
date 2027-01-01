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
package org.openhab.core.secrets;

import java.time.Duration;

import org.eclipse.jdt.annotation.NonNullByDefault;

/**
 * The limited life of a {@link Secret}. The store ends the secret when the lease ends, for example because it created a
 * database login only for openHAB.
 *
 * @param id the id of the lease in the store, for {@link SecretProvider#renew(SecretLease)} and
 *            {@link SecretProvider#release(SecretLease)}. It is empty if the store has nothing to renew and nothing to
 *            release,
 *            for example because it changes the password of a permanent login at fixed times.
 * @param duration the remaining time at the moment when the provider returned the lease
 * @param renewable <code>true</code> if {@link SecretProvider#renew(SecretLease)} can extend the lease
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
public record SecretLease(String id, Duration duration, boolean renewable) {

    /**
     * @throws IllegalArgumentException if the duration is negative, or if a lease without an id is renewable
     */
    public SecretLease {
        if (duration.isNegative()) {
            throw new IllegalArgumentException("The duration of a lease must not be negative");
        }
        if (renewable && id.isEmpty()) {
            throw new IllegalArgumentException("A lease without an id cannot be renewed");
        }
    }
}
