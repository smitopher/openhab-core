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

import java.util.Set;
import java.util.function.Consumer;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.openhab.core.config.core.variable.VariableContext;
import org.openhab.core.config.core.variable.VariableResolutionException;
import org.openhab.core.config.core.variable.VariableResolver;
import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Reference;

/**
 * Resolves <code>${SECRET:name}</code> and <code>${SECRET:provider/name}</code> references through the registered
 * {@link org.openhab.core.secrets.SecretProvider} services.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
@Component(service = VariableResolver.class)
public class SecretVariableResolver implements VariableResolver {

    private final SecretServiceImpl secretService;

    @Activate
    public SecretVariableResolver(final @Reference SecretServiceImpl secretService) {
        this.secretService = secretService;
    }

    @Override
    public String getNamespace() {
        return SecretServiceImpl.SECRET_NAMESPACE;
    }

    @Override
    public String resolve(String expression, VariableContext context) throws VariableResolutionException {
        return secretService.resolveSecret(expression, context);
    }

    @Override
    public void addChangeListener(Runnable listener) {
        secretService.addListener(SecretServiceImpl.SECRET_NAMESPACE, listener);
    }

    @Override
    public void removeChangeListener(Runnable listener) {
        secretService.removeListener(SecretServiceImpl.SECRET_NAMESPACE, listener);
    }

    @Override
    public void addValueListener(Consumer<Set<String>> listener) {
        secretService.addValueListener(listener);
    }

    @Override
    public void removeValueListener(Consumer<Set<String>> listener) {
        secretService.removeValueListener(listener);
    }

    @Override
    public void release(String targetUID) {
        secretService.release(targetUID);
    }
}
