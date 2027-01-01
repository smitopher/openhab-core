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

import java.net.URI;
import java.util.Collection;
import java.util.Optional;
import java.util.Set;

import org.eclipse.jdt.annotation.NonNullByDefault;

/**
 * A secrets store that resolves <code>${SECRET:name}</code> and <code>${SECRET:provider/name}</code> references. A
 * reference can select a field, as in <code>${SECRET:provider/name#field}</code>. Core splits off the field, so a
 * provider gets only the name of the secret.
 * <p>
 * Secrets add-ons register implementations as OSGi services. Core ships no implementation.
 * <p>
 * A {@link Secret} can be closed, which overwrites its values. A provider must not keep a reference to a secret that it
 * returns or receives. Implementations can be called from any thread and must be thread-safe. They must not log values
 * or put them into exception messages.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
public interface SecretProvider {

    /**
     * Returns the id of this provider. The id must match <code>[a-z0-9][a-z0-9_-]*</code> and must not change while
     * the service is registered. A second provider with the same id is ignored.
     *
     * @return the provider id, for example <code>openbao</code>
     */
    String getId();

    /**
     * Returns the shapes that a secret in this store can have, so that a user interface can offer them. The set must
     * not change while the service is registered.
     *
     * @return the supported shapes
     */
    Set<SecretShape> getShapes();

    /**
     * Returns the shapes that a secret with a {@link SecretLease} can have. Core keeps a secret with a lease in memory
     * and renews it, so that all references to it get the same values. The set must not change while the service is
     * registered.
     *
     * @return the supported shapes of secrets with a lease. It is empty if no secret of this store has a lease.
     */
    default Set<SecretShape> getLeasedShapes() {
        return Set.of();
    }

    /**
     * Reads a secret.
     *
     * @param name the name of the secret, without the provider id and without a field
     * @return the secret, or an empty {@link Optional} if it does not exist. The caller closes it.
     * @throws SecretProviderException if the store is not available at the moment. A provider must not report an
     *             outage as a missing secret.
     */
    Optional<Secret> get(String name) throws SecretProviderException;

    /**
     * Extends a renewable lease of a secret that {@link #get(String)} returned.
     *
     * @param lease the lease, as this provider returned it last
     * @return the lease with its new duration, which can be shorter than the first one. It is an empty
     *         {@link Optional} if the lease ended or if the store does not extend it any more. Core then reads the
     *         secret again.
     * @throws SecretProviderException if the store is not available at the moment
     */
    default Optional<SecretLease> renew(SecretLease lease) throws SecretProviderException {
        return Optional.empty();
    }

    /**
     * Ends a lease before its time, because openHAB no longer uses the secret. Core does not repeat a failed call. Core
     * cannot call this method after the service was unregistered, so a provider ends its open leases itself when it
     * stops.
     *
     * @param lease the lease, as this provider returned it last
     * @throws SecretProviderException if the store did not end the lease
     */
    default void release(SecretLease lease) throws SecretProviderException {
    }

    /**
     * Lists the secrets in this store.
     *
     * @return the metadata of the secrets, without values
     * @throws SecretProviderException if the store is not available at the moment
     */
    Collection<SecretInfo> list() throws SecretProviderException;

    /**
     * @return <code>true</code> if {@link #put(String, Secret)} and {@link #remove(String)} are supported
     */
    default boolean isWritable() {
        return false;
    }

    /**
     * Creates a secret, or replaces it with all its fields.
     *
     * @param name the name of the secret, without the provider id
     * @param secret the secret. The caller closes it after the call.
     * @throws SecretProviderException if the store is not available at the moment
     * @throws UnsupportedOperationException if the provider is not writable
     */
    default void put(String name, Secret secret) throws SecretProviderException {
        throw new UnsupportedOperationException();
    }

    /**
     * Deletes a secret.
     *
     * @param name the name of the secret, without the provider id
     * @throws SecretProviderException if the store is not available at the moment
     * @throws UnsupportedOperationException if the provider is not writable
     */
    default void remove(String name) throws SecretProviderException {
        throw new UnsupportedOperationException();
    }

    /**
     * Returns the address of the web UI of the store, where a person can manage the secrets.
     *
     * @return the address, or an empty {@link Optional} if the store has no web UI
     */
    default Optional<URI> getManagementUrl() {
        return Optional.empty();
    }
}
