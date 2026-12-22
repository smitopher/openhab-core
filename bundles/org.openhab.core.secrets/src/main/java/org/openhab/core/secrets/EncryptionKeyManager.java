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
 * Manages the key that an {@link EncryptionProvider} encrypts values with, so that a user interface can offer the same
 * actions for every provider.
 * <p>
 * This service is optional. A secrets add-on registers it as an OSGi service with the id of its encryption provider. It
 * is registered separately, because these actions are also necessary while the provider cannot open its key.
 * Implementations can be called from any thread and must be thread-safe. They must not log a key or put it into
 * exception messages.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
public interface EncryptionKeyManager {

    /**
     * @return the id of the encryption provider that uses the key
     */
    String getProviderId();

    /**
     * Returns the state of the key. A key that cannot be opened is a state, and not an exception.
     *
     * @return the state of the key
     */
    EncryptionKeyState getKeyState();

    /**
     * Creates the key of a host that has none.
     *
     * @throws EncryptionKeyException if the host has a key already, or if openHAB cannot write the key
     */
    void createKey() throws EncryptionKeyException;

    /**
     * Returns the recovery key and records that a person saw it. A recovery key is returned only once.
     *
     * @return the recovery key, as text for a person to write down. The caller clears the array.
     * @throws EncryptionKeyException if there is no key, if the recovery key was already returned, or if the key cannot
     *             be opened
     */
    char[] takeRecoveryKey() throws EncryptionKeyException;

    /**
     * Uses the key of a recovery key on this host. It does nothing if the host already uses this key.
     *
     * @param recoveryKey the recovery key as the person entered it. The caller clears the array after the call.
     * @param replace <code>true</code> to replace another key of this host. Values that the other key encrypted do not
     *            work afterwards.
     * @throws EncryptionKeyException if the recovery key is not valid, if the host has another key and
     *             <code>replace</code> is <code>false</code>, or if openHAB cannot write the key
     */
    void restoreKey(char[] recoveryKey, boolean replace) throws EncryptionKeyException;

    /**
     * Replaces the key with a new one. Every value that the old key encrypted stops working.
     *
     * @throws EncryptionKeyException if there is no key to replace, or if openHAB cannot write the key
     */
    void resetKey() throws EncryptionKeyException;
}
