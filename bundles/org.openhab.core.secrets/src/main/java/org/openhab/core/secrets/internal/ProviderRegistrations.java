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
package org.openhab.core.secrets.internal;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;

/**
 * Tracks the registered providers of one kind by their service IDs.
 * <p>
 * The first registered provider for an id is active. A later provider with the same id is kept, and it becomes active
 * when the earlier one is removed. The id is read once, at bind time, so no add-on code runs while the lock is held.
 *
 * @param <P> the provider type
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
final class ProviderRegistrations<P> {

    enum BindResult {
        /** The provider is now the active one for its id. */
        ACTIVE,
        /** Another provider with the same id is active. */
        DUPLICATE,
        /** The provider was removed before its bind completed. */
        REMOVED
    }

    private record Registration<P>(long serviceId, String id, P provider) {
    }

    // In bind order. Guarded by this.
    private final List<Registration<P>> registrations = new ArrayList<>();
    // DS can run the unbind of a service while its bind is still running. This holds the service IDs of unbinds that
    // found no registration. Guarded by this.
    private final Set<Long> removedBeforeAdd = new HashSet<>();
    // Service IDs of providers that the bind ignored. Guarded by this.
    private final Set<Long> ignored = new HashSet<>();

    synchronized BindResult add(long serviceId, String id, P provider) {
        if (removedBeforeAdd.remove(serviceId)) {
            return BindResult.REMOVED;
        }
        boolean active = get(id) == null;
        registrations.add(new Registration<>(serviceId, id, provider));
        return active ? BindResult.ACTIVE : BindResult.DUPLICATE;
    }

    /**
     * Records a provider that is not used, so that its unbind is expected.
     *
     * @param serviceId the service ID of the provider
     */
    synchronized void ignore(long serviceId) {
        if (!removedBeforeAdd.remove(serviceId)) {
            ignored.add(serviceId);
        }
    }

    /**
     * Removes a registration.
     *
     * @param serviceId the service ID of the provider
     * @return the id of the provider if the active provider for that id changed, otherwise <code>null</code>
     */
    synchronized @Nullable String remove(long serviceId) {
        if (ignored.remove(serviceId)) {
            return null;
        }
        for (int i = 0; i < registrations.size(); i++) {
            Registration<P> registration = registrations.get(i);
            if (registration.serviceId() == serviceId) {
                registrations.remove(i);
                return isActive(registration, i) ? registration.id() : null;
            }
        }
        removedBeforeAdd.add(serviceId);
        return null;
    }

    // A registration is active if no registration before it has the same id
    private boolean isActive(Registration<P> registration, int index) {
        return registrations.subList(0, index).stream().noneMatch(r -> r.id().equals(registration.id()));
    }

    synchronized @Nullable P get(String id) {
        for (Registration<P> registration : registrations) {
            if (registration.id().equals(id)) {
                return registration.provider();
            }
        }
        return null;
    }

    /**
     * @return the active provider for each id, in bind order
     */
    synchronized Map<String, P> getActive() {
        Map<String, P> active = new LinkedHashMap<>();
        for (Registration<P> registration : registrations) {
            active.putIfAbsent(registration.id(), registration.provider());
        }
        return active;
    }
}
