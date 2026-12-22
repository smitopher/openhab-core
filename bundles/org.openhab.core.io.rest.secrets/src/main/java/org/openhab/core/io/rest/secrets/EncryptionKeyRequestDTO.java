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
package org.openhab.core.io.rest.secrets;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;

/**
 * Asks for an action on the key of an encryption provider.
 *
 * @param password the password of the user who asks, as a confirmation
 * @param recoveryKey the recovery key, only for a restore
 * @param replace <code>true</code> to replace another key of this host, only for a restore
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
public record EncryptionKeyRequestDTO(@Nullable String password, @Nullable String recoveryKey,
        @Nullable Boolean replace) {

    // the generated method would print the password and the recovery key
    @Override
    public String toString() {
        return "EncryptionKeyRequestDTO[replace=" + replace + "]";
    }
}
