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

import java.util.List;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;

/**
 * The state of the Secrets API. It contains no names of secrets and no values.
 *
 * @param secretProviders the ids of the providers that resolve <code>${SECRET:}</code> references
 * @param defaultSecretProvider the id of the provider for references without a provider id, or <code>null</code>
 * @param encryptionProviders the ids of the providers that encrypt values
 * @param defaultEncryptionProvider the id of the provider that encrypts new values, or <code>null</code>
 * @param passwordEncryption whether the Main UI encrypts new passwords, or <code>null</code> if the user did not decide
 * @param platformBackend the id of the backend that seals the credentials of secrets add-ons, or <code>null</code> if
 *            no backend is available
 * @param hardware the hardware of this host that can protect keys, also if no backend uses it
 * @param encryptionKeys the state of the keys of the encryption providers
 * @param privateConnection <code>true</code> if this request came over HTTPS or from this host, so that the server
 *            accepts actions on a key
 * @param httpsPort the port of the server for HTTPS, or <code>null</code> if it has none
 * @param secretShapes the shapes of the secrets that each secret provider supports
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
public record SecretsStatusDTO(List<String> secretProviders, @Nullable String defaultSecretProvider,
        List<String> encryptionProviders, @Nullable String defaultEncryptionProvider,
        @Nullable Boolean passwordEncryption, @Nullable String platformBackend, List<PlatformHardwareDTO> hardware,
        List<EncryptionKeyDTO> encryptionKeys, boolean privateConnection, @Nullable Integer httpsPort,
        List<SecretShapesDTO> secretShapes) {
}
