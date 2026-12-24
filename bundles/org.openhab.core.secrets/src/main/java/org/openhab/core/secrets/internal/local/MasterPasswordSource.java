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
import org.openhab.core.secrets.PlatformKeyException;

/**
 * Where the master password comes from.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
enum MasterPasswordSource {
    /** openHAB makes a random password and keeps it in a file that only its own account can read. */
    GENERATED(1),
    /** A file of the user, for example a Docker secret. */
    FILE(2),
    /** An environment variable. */
    ENVIRONMENT(3),
    /** The platform secure storage with a hardware backend. */
    HARDWARE(4);

    // The key file holds this number, so it must never change
    private final byte code;

    MasterPasswordSource(int code) {
        this.code = (byte) code;
    }

    byte getCode() {
        return code;
    }

    /**
     * @return the value of the setting
     */
    String getId() {
        return name().toLowerCase(Locale.ROOT);
    }

    static MasterPasswordSource ofCode(byte code) throws PlatformKeyException {
        for (MasterPasswordSource source : values()) {
            if (source.code == code) {
                return source;
            }
        }
        throw new PlatformKeyException(
                "The key file needs a source for the master password that this version of openHAB" + " does not know");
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
