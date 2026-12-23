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
 * Manages the people who log in to the user interface of a secrets store that openHAB runs itself.
 * <p>
 * This service is optional. A secrets add-on registers it as an OSGi service with the id of its provider.
 * Implementations can be called from any thread and must be thread-safe. They must not log a password or put it into
 * exception messages.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
public interface SecretStoreUserManager {

    /**
     * @return the id of the provider of the secrets store
     */
    String getId();

    /**
     * Creates a user, or changes the password of a user who exists. The user must not get more rights than people need
     * to manage the secrets of openHAB.
     *
     * @param userName the name of the user
     * @param password the new password. The caller clears the array after the call.
     * @throws IllegalArgumentException if the name is not valid. The message says which names are valid.
     * @throws SecretProviderException if the store does not manage users, or if it is not available
     */
    void setUserPassword(String userName, char[] password) throws SecretProviderException;
}
