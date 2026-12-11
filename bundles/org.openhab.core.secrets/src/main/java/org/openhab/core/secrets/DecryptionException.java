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
 * Thrown when an {@link EncryptionProvider} cannot decrypt a ciphertext, for example because the ciphertext was
 * encrypted for another context or was changed. A later attempt with the same input cannot succeed.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
public class DecryptionException extends SecretProviderException {

    private static final long serialVersionUID = 1L;

    public DecryptionException(String message) {
        super(message);
    }

    public DecryptionException(String message, @Nullable Throwable cause) {
        super(message, cause);
    }
}
