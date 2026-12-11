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

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.openhab.core.config.core.variable.VariableContext;
import org.openhab.core.config.core.variable.VariableResolutionException;
import org.openhab.core.config.core.variable.VariableResolver;
import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Reference;

/**
 * Decrypts <code>${ENCRYPTED:provider/ciphertext}</code> references through the registered
 * {@link org.openhab.core.secrets.EncryptionProvider} services. The ciphertext is bound to the parameter that contains
 * it.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
@Component(service = VariableResolver.class)
public class EncryptedVariableResolver implements VariableResolver {

    private final SecretServiceImpl secretService;

    @Activate
    public EncryptedVariableResolver(final @Reference SecretServiceImpl secretService) {
        this.secretService = secretService;
    }

    @Override
    public String getNamespace() {
        return SecretServiceImpl.ENCRYPTED_NAMESPACE;
    }

    @Override
    public String resolve(String expression, VariableContext context) throws VariableResolutionException {
        return secretService.decrypt(expression, context);
    }

    @Override
    public void addChangeListener(Runnable listener) {
        secretService.addListener(SecretServiceImpl.ENCRYPTED_NAMESPACE, listener);
    }

    @Override
    public void removeChangeListener(Runnable listener) {
        secretService.removeListener(SecretServiceImpl.ENCRYPTED_NAMESPACE, listener);
    }
}
