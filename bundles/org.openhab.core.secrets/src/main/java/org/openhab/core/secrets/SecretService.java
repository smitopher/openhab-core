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

import java.util.Map;
import java.util.Optional;
import java.util.Set;

import org.eclipse.jdt.annotation.NonNullByDefault;

/**
 * Collects the registered {@link SecretProvider} and {@link EncryptionProvider} services, and resolves
 * <code>${SECRET:}</code> and <code>${ENCRYPTED:}</code> references through them.
 * <p>
 * This service has no method that returns a secret by name. Handlers get resolved values only through the
 * configuration that the framework gives them.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
public interface SecretService {

    /**
     * @return the ids of the registered secret providers
     */
    Set<String> getSecretProviderIds();

    /**
     * Returns the shapes that the registered secret providers support.
     *
     * @return the shapes by provider id
     */
    Map<String, Set<SecretShape>> getSecretShapes();

    /**
     * Returns the shapes of secrets with a {@link SecretLease} that the registered secret providers support.
     *
     * @return the shapes by provider id. The set of a provider without leases is empty.
     */
    Map<String, Set<SecretShape>> getLeasedSecretShapes();

    /**
     * @return the ids of the registered encryption providers
     */
    Set<String> getEncryptionProviderIds();

    /**
     * Returns the provider that resolves <code>${SECRET:name}</code> references without a provider id. This is the
     * configured default provider. Without a configured default, it is the only registered provider.
     *
     * @return the id of the default provider, or an empty {@link Optional} if no default is configured and the number
     *         of registered providers is not one. A configured default is returned even when that provider is not
     *         registered.
     */
    Optional<String> getDefaultSecretProviderId();

    /**
     * Returns the provider that encrypts new values. This is the configured default provider. Without a configured
     * default, it is the provider that is built in to core. Existing references are not affected, because each of them
     * names its provider.
     *
     * @return the id of the default provider. It is empty only if no default is configured and the built-in provider is
     *         not registered. A configured default is returned even when that provider is not registered.
     */
    Optional<String> getDefaultEncryptionProviderId();

    /**
     * Returns the choice of the user whether a user interface encrypts new passwords.
     *
     * @return the choice, or an empty {@link Optional} if the user did not decide yet
     */
    Optional<Boolean> isPasswordEncryptionEnabled();

    /**
     * Encrypts a value with an encryption provider.
     *
     * @param providerId the id of the encryption provider
     * @param plaintext the value. The caller clears the array after the call.
     * @param context the context, for example <code>&lt;Thing UID&gt;/&lt;parameter name&gt;</code>
     * @return the complete reference, for example <code>${ENCRYPTED:openbao/vault:v1:AbC}</code>
     * @throws SecretProviderException if the provider is not registered, is not available at the moment, or returns
     *             an invalid ciphertext
     */
    String encrypt(String providerId, char[] plaintext, String context) throws SecretProviderException;
}
