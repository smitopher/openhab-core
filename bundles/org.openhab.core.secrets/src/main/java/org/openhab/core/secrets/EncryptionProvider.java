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
 * Encrypts values for <code>${ENCRYPTED:provider/ciphertext}</code> references and decrypts them.
 * <p>
 * Core has a built-in implementation with the id <code>local</code>. Secrets add-ons register other implementations as
 * OSGi services.
 * <p>
 * The context binds a ciphertext to one configuration parameter. A ciphertext must decrypt only with the context that
 * was used to encrypt it. Implementations can be called from any thread and must be thread-safe. They must not log
 * plaintexts or put them into exception messages.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
public interface EncryptionProvider {

    /**
     * Returns the id of this provider. The id must match <code>[a-z0-9][a-z0-9_-]*</code> and must not change while
     * the service is registered. A second provider with the same id is ignored.
     *
     * @return the provider id, for example <code>openbao</code>
     */
    String getId();

    /**
     * Encrypts a value.
     *
     * @param plaintext the value. The caller clears the array after the call.
     * @param context the context, for example <code>&lt;Thing UID&gt;/&lt;parameter name&gt;</code>
     * @return the ciphertext, without the provider id. It must not be empty and must not contain <code>}</code>.
     * @throws SecretProviderException if the provider is not available at the moment
     */
    String encrypt(char[] plaintext, String context) throws SecretProviderException;

    /**
     * Decrypts a value.
     *
     * @param ciphertext the ciphertext, without the provider id
     * @param context the context that was used to encrypt the value
     * @return the plaintext. The caller clears the array.
     * @throws DecryptionException if the ciphertext cannot be decrypted with this context
     * @throws SecretProviderException if the provider is not available at the moment
     */
    char[] decrypt(String ciphertext, String context) throws SecretProviderException;
}
