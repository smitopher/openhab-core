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
 * The state of the key of an {@link EncryptionKeyManager}. It contains no key material.
 *
 * @param keyId an id that tells two keys apart, or <code>null</code> if the host has no key or cannot open it
 * @param recoveryKeyShown <code>true</code> if a person already saw the recovery key
 * @param writable <code>true</code> if a user can create, restore and reset the key through the
 *            {@link EncryptionKeyManager}
 * @param problem why a key that exists cannot be opened, or <code>null</code>
 * @param setupCommand the shell commands with which an administrator of the host creates the missing key, or
 *            <code>null</code> if this is not necessary or not known
 * @param exposed <code>true</code> if the <code>software</code> backend, which is not secure, protected this key in the
 *            past. An older copy of the user data then still opens the key, until a new key replaces it.
 * @param starting <code>true</code> if the provider still prepares the key, so that the state changes soon
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
public record EncryptionKeyState(@Nullable String keyId, boolean recoveryKeyShown, boolean writable,
        @Nullable String problem, @Nullable String setupCommand, boolean exposed, boolean starting) {
}
