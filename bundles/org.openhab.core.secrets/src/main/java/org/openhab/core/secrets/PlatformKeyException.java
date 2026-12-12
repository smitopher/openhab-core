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
 * Thrown when the {@link PlatformSecureStorage} cannot load or store a value, for example because the value is not
 * protected by hardware.
 * <p>
 * The message never contains a stored value.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
public class PlatformKeyException extends Exception {

    private static final long serialVersionUID = 1L;

    public PlatformKeyException(String message) {
        super(message);
    }

    public PlatformKeyException(String message, @Nullable Throwable cause) {
        super(message, cause);
    }
}
