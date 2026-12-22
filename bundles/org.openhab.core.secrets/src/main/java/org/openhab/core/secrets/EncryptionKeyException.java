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

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;

/**
 * Reports that an action of an {@link EncryptionKeyManager} was not possible. The message is for the user and must not
 * contain a key.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
public class EncryptionKeyException extends Exception {

    private static final long serialVersionUID = 1L;

    /**
     * Why the action was not possible.
     */
    public enum Reason {
        /** The host has no key yet. */
        NO_KEY,
        /** The recovery key was already returned once. */
        ALREADY_SHOWN,
        /** The text is not a valid recovery key. */
        INVALID_RECOVERY_KEY,
        /** The host has a key already, and the caller did not agree to replace it. */
        OTHER_KEY_EXISTS,
        /** openHAB cannot write the key, so an administrator of the host must do it. */
        READ_ONLY,
        /** The key cannot be opened or stored at the moment. */
        UNAVAILABLE
    }

    private final Reason reason;

    public EncryptionKeyException(Reason reason, String message) {
        this(reason, message, null);
    }

    public EncryptionKeyException(Reason reason, String message, @Nullable Throwable cause) {
        super(message, cause);
        this.reason = reason;
    }

    public Reason getReason() {
        return reason;
    }
}
