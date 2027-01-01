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

import java.util.Set;

import org.eclipse.jdt.annotation.NonNullByDefault;

/**
 * The shape of a {@link Secret}: the fields that a consumer can rely on.
 * <p>
 * Core derives the shape from the names of the fields, so every store gives the same shape to the same secret. A
 * secret can have more fields than its shape names. Later versions can add shapes, so a <code>switch</code> needs a
 * default branch.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
public enum SecretShape {

    /**
     * One value, for example an API token or a password. It is in the field <code>value</code> or in the only field.
     */
    VALUE("value", Set.of(Secret.FIELD_VALUE), Set.of()),
    /** A user name and its password. */
    LOGIN("login", Set.of(Secret.FIELD_USERNAME, Secret.FIELD_PASSWORD), Set.of()),
    /** A certificate and its private key, both in PEM format, and optionally the certificates of the issuers. */
    KEY_PAIR("key-pair", Set.of(Secret.FIELD_CERTIFICATE, Secret.FIELD_PRIVATE_KEY), Set.of(Secret.FIELD_CA_CHAIN)),
    /** Fields that form no other shape. */
    FIELDS("fields", Set.of(), Set.of());

    private final String id;
    private final Set<String> requiredFields;
    private final Set<String> optionalFields;

    SecretShape(String id, Set<String> requiredFields, Set<String> optionalFields) {
        this.id = id;
        this.requiredFields = requiredFields;
        this.optionalFields = optionalFields;
    }

    /**
     * @return the id for user interfaces and the REST API, for example <code>key-pair</code>. It does not change.
     */
    public String getId() {
        return id;
    }

    /**
     * @return the names of the fields that a secret of this shape has. A {@link #VALUE} can have one field with another
     *         name instead.
     */
    public Set<String> getRequiredFields() {
        return requiredFields;
    }

    /**
     * @return the names of the fields that a secret of this shape can have and that have a defined meaning
     */
    public Set<String> getOptionalFields() {
        return optionalFields;
    }

    /**
     * Returns the shape of a secret with these fields.
     *
     * @param fieldNames the names of the fields
     * @return the shape
     */
    public static SecretShape of(Set<String> fieldNames) {
        if (fieldNames.containsAll(KEY_PAIR.requiredFields)) {
            return KEY_PAIR;
        }
        if (fieldNames.containsAll(LOGIN.requiredFields)) {
            return LOGIN;
        }
        return fieldNames.size() == 1 || fieldNames.containsAll(VALUE.requiredFields) ? VALUE : FIELDS;
    }
}
