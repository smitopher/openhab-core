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

import java.util.Arrays;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;

/**
 * A secret from a {@link SecretProvider}: named fields with their values. Its {@link SecretShape} follows from the
 * names of the fields. A secret that the store ends after some time also has a {@link SecretLease}, which does not
 * change its shape.
 * <p>
 * A secret owns its values. {@link #close()} overwrites them, so use it in a <code>try</code> statement. The names of
 * the fields are not secret, and can appear in logs.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
public final class Secret implements AutoCloseable {

    /** The field of a {@link SecretShape#VALUE}. */
    public static final String FIELD_VALUE = "value";
    /** The user name of a {@link SecretShape#LOGIN}. */
    public static final String FIELD_USERNAME = "username";
    /** The password of a {@link SecretShape#LOGIN}. */
    public static final String FIELD_PASSWORD = "password";
    /** The certificate of a {@link SecretShape#KEY_PAIR}, in PEM format. */
    public static final String FIELD_CERTIFICATE = "certificate";
    /** The private key of a {@link SecretShape#KEY_PAIR}, in PEM format. */
    public static final String FIELD_PRIVATE_KEY = "private_key";
    /** The certificates of the issuers of a {@link SecretShape#KEY_PAIR}, in PEM format. */
    public static final String FIELD_CA_CHAIN = "ca_chain";

    private final Map<String, char[]> fields;
    private final Set<String> fieldNames;
    private final @Nullable SecretLease lease;
    private boolean closed;

    /**
     * Creates a secret without a lease.
     *
     * @param fields the values by field name. The secret takes over the arrays, so the caller must neither use nor
     *            clear them.
     */
    public Secret(Map<String, char[]> fields) {
        this(fields, null);
    }

    /**
     * Creates a secret.
     *
     * @param fields the values by field name. The secret takes over the arrays, so the caller must neither use nor
     *            clear them.
     * @param lease the lease, or <code>null</code> if the store does not end the secret
     */
    public Secret(Map<String, char[]> fields, @Nullable SecretLease lease) {
        this.fields = new TreeMap<>(fields);
        this.fieldNames = Set.copyOf(this.fields.keySet());
        this.lease = lease;
    }

    /**
     * Creates a secret of the shape {@link SecretShape#VALUE}.
     *
     * @param value the value. The secret takes over the array, so the caller must neither use nor clear it.
     * @return the secret
     */
    public static Secret of(char[] value) {
        return new Secret(Map.of(FIELD_VALUE, value));
    }

    /**
     * Creates a secret of the shape {@link SecretShape#LOGIN}.
     *
     * @param username the user name. The secret takes over the array, so the caller must neither use nor clear it.
     * @param password the password. The secret takes over the array, so the caller must neither use nor clear it.
     * @return the secret
     */
    public static Secret ofLogin(char[] username, char[] password) {
        return new Secret(Map.of(FIELD_USERNAME, username, FIELD_PASSWORD, password));
    }

    /**
     * @return the shape that follows from the names of the fields
     */
    public SecretShape getShape() {
        return SecretShape.of(fieldNames);
    }

    /**
     * @return the names of the fields
     */
    public Set<String> getFieldNames() {
        return fieldNames;
    }

    /**
     * @return the lease, or an empty {@link Optional} if the store does not end the secret
     */
    public Optional<SecretLease> getLease() {
        return Optional.ofNullable(lease);
    }

    /**
     * Returns the value of a field.
     *
     * @param fieldName the name of the field
     * @return a copy of the value that the caller clears, or an empty {@link Optional} if the secret has no such field
     * @throws IllegalStateException if the secret is closed
     */
    public synchronized Optional<char[]> get(String fieldName) {
        requireOpen();
        char[] value = fields.get(fieldName);
        return value == null ? Optional.empty() : Optional.of(value.clone());
    }

    /**
     * Returns the value for a consumer that names no field: the field <code>value</code>, or the only field.
     *
     * @return a copy of the value that the caller clears, or an empty {@link Optional} if the secret has several fields
     *         and none of them is <code>value</code>
     * @throws IllegalStateException if the secret is closed
     */
    public synchronized Optional<char[]> get() {
        requireOpen();
        return fields.size() == 1 ? get(fields.keySet().iterator().next()) : get(FIELD_VALUE);
    }

    private void requireOpen() {
        if (closed) {
            throw new IllegalStateException("The secret is closed");
        }
    }

    /**
     * Overwrites the values. The names of the fields stay available.
     */
    @Override
    public synchronized void close() {
        closed = true;
        fields.values().forEach(value -> Arrays.fill(value, '\0'));
        fields.clear();
    }

    /**
     * @return the shape and the names of the fields, without values
     */
    @Override
    public String toString() {
        return "Secret[shape=" + getShape() + ", fields=" + new TreeSet<>(fieldNames) + "]";
    }
}
