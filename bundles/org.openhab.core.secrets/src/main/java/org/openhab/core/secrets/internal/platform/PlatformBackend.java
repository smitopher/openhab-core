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
package org.openhab.core.secrets.internal.platform;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.openhab.core.secrets.PlatformSecureStorage;

/**
 * A backend of the {@link PlatformSecureStorage}. Backends are internal to core, so add-ons cannot register a backend.
 * Every backend uses hardware except the <code>software</code> backend, which is not secure and needs a confirmation
 * word in the configuration.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
interface PlatformBackend extends PlatformSecureStorage {

    /**
     * Checks whether the backend can be used on this host.
     *
     * @return <code>null</code> if the backend is available, otherwise the reason why it is not
     */
    @Nullable
    String getUnavailableReason();

    /**
     * Releases the hardware. The manager calls this when it no longer uses the backend.
     */
    default void close() {
    }
}
