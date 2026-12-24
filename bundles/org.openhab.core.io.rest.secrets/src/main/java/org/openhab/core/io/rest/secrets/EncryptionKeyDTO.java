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
package org.openhab.core.io.rest.secrets;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;

/**
 * The state of the key of an encryption provider.
 *
 * @param provider the id of the encryption provider
 * @param keyId the id of the key, or <code>null</code> if the host has no key or cannot open it
 * @param recoveryKeyShown <code>true</code> if a person already saw the recovery key
 * @param writable <code>true</code> if a user can create, restore and reset the key through the REST API
 * @param problem why the key cannot be opened, or <code>null</code>
 * @param setupCommand the shell commands with which an administrator of the host creates the missing key, or
 *            <code>null</code>
 * @param exposed <code>true</code> if an older copy of the user data still opens the key, because a file in it
 *            protected the key in the past
 * @param starting <code>true</code> if the provider still prepares the key, so that the state changes soon
 * @param protection the id of what protects the key, or <code>null</code> if this is not known
 * @param warning a problem that the user should solve although the key works, or <code>null</code>
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
public record EncryptionKeyDTO(String provider, @Nullable String keyId, boolean recoveryKeyShown, boolean writable,
        @Nullable String problem, @Nullable String setupCommand, boolean exposed, boolean starting,
        @Nullable String protection, @Nullable String warning) {
}
