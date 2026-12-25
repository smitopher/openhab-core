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
package org.openhab.core.secrets.internal.local;

import java.util.Locale;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;

/**
 * Where the master password comes from.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
enum MasterPasswordSource {
    /** openHAB makes a random password and keeps it in a file that only its own account can read. */
    GENERATED,
    /** A file of the user, for example a Docker secret. */
    FILE,
    /** An environment variable. */
    ENVIRONMENT,
    /** The platform secure storage with a hardware backend. */
    HARDWARE;

    /**
     * @return the value of the setting. The alias in the keystore holds it too, so it must never change.
     */
    String getId() {
        return name().toLowerCase(Locale.ROOT);
    }

    /**
     * @return the source, or <code>null</code> if no source has this id
     */
    static @Nullable MasterPasswordSource ofId(String id) {
        for (MasterPasswordSource source : values()) {
            if (source.getId().equals(id)) {
                return source;
            }
        }
        return null;
    }
}
