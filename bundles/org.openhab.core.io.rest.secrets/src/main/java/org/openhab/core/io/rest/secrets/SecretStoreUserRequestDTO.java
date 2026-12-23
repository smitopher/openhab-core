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
 * Sets the password of a user of a secrets store.
 *
 * @param password the openHAB password of the user who asks, as a confirmation
 * @param newPassword the password for the user of the secrets store
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
public record SecretStoreUserRequestDTO(@Nullable String password, @Nullable String newPassword) {

    // the generated method would print both passwords
    @Override
    public String toString() {
        return "SecretStoreUserRequestDTO[]";
    }
}
