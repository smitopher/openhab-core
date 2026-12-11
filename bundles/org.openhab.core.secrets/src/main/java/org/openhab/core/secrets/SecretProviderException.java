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
 * Thrown when a secrets store cannot complete an operation, for example because it is sealed or unreachable.
 * <p>
 * The message must never contain a secret value or a plaintext.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
public class SecretProviderException extends Exception {

    private static final long serialVersionUID = 1L;

    public SecretProviderException(String message) {
        super(message);
    }

    public SecretProviderException(String message, @Nullable Throwable cause) {
        super(message, cause);
    }
}
