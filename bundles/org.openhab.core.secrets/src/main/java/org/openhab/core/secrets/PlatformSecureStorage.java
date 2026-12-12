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

import java.util.Optional;

import org.eclipse.jdt.annotation.NonNullByDefault;

/**
 * Stores the credentials that secrets add-ons need to reach their stores, sealed by hardware such as a TPM.
 * <p>
 * Core registers this service only when the configured backend is available. Without the service, a secrets add-on
 * cannot start. Add-ons cannot register a backend.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
public interface PlatformSecureStorage {

    /**
     * @return the id of the backend that seals the values, for example <code>systemd-creds</code>
     */
    String getBackendId();

    /**
     * @return <code>true</code> if {@link #store(String, byte[])} is supported. A read-only backend gets its values
     *         from an administrator.
     */
    boolean isWritable();

    /**
     * Loads a value.
     *
     * @param name the name of the value, for example the symbolic name of the add-on bundle. It must match
     *            <code>[A-Za-z0-9][A-Za-z0-9._-]*</code>.
     * @return the value, or an empty {@link Optional} if no value with this name exists. The caller clears the array.
     * @throws PlatformKeyException if the value exists but cannot be loaded, or if hardware does not protect it
     * @throws IllegalArgumentException if the name is not valid
     */
    Optional<byte[]> load(String name) throws PlatformKeyException;

    /**
     * Seals and stores a value.
     *
     * @param name the name of the value
     * @param plaintext the value. The caller clears the array after the call.
     * @throws PlatformKeyException if the value cannot be stored
     * @throws UnsupportedOperationException if the backend is not writable
     * @throws IllegalArgumentException if the name is not valid
     */
    void store(String name, byte[] plaintext) throws PlatformKeyException;
}
