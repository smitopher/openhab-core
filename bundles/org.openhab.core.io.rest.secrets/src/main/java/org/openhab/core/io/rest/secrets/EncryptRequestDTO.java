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
 * A request to encrypt a value for one configuration parameter.
 *
 * @param uid the UID of the Thing or channel that uses the value. It does not have to exist yet.
 * @param parameter the name of the configuration parameter
 * @param value the value to encrypt
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
public record EncryptRequestDTO(@Nullable String uid, @Nullable String parameter, @Nullable String value) {

    /**
     * Leaves out the value, so that it cannot reach a log.
     */
    @Override
    public String toString() {
        return "EncryptRequestDTO[uid=" + uid + ", parameter=" + parameter + "]";
    }
}
