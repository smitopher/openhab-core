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

/**
 * A value that an {@link EncryptionProvider} encrypted.
 * <p>
 * Unlike a {@link Secret}, a ciphertext has no fields and no shape. Only its provider can read it, and only for the
 * context that it was encrypted for. It is stored in the configuration, as <code>${ENCRYPTED:provider/text}</code>.
 *
 * @param text the text, without the provider id. Only the provider knows its format.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
public record Ciphertext(String text) {

    private static final int SHOWN_LENGTH = 8;

    /**
     * @throws IllegalArgumentException if the text cannot be part of a reference, because it is empty or contains
     *             <code>}</code> or <code>${</code>
     */
    public Ciphertext {
        if (text.isEmpty() || text.indexOf('}') >= 0 || text.contains("${")) {
            throw new IllegalArgumentException("A ciphertext must not be empty and must not contain '}' or '${'");
        }
    }

    /**
     * @return the start of the text, enough to recognize the ciphertext in a log
     */
    @Override
    public String toString() {
        return text.length() <= SHOWN_LENGTH ? text : text.substring(0, SHOWN_LENGTH) + "...";
    }
}
