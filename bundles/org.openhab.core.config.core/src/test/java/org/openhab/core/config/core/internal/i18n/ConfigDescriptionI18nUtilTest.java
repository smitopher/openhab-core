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
package org.openhab.core.config.core.internal.i18n;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import java.net.URI;
import java.util.Locale;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.openhab.core.i18n.TranslationProvider;
import org.osgi.framework.Bundle;

/**
 * Tests for {@link ConfigDescriptionI18nUtil}.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
public class ConfigDescriptionI18nUtilTest {

    @ParameterizedTest
    @ValueSource(strings = { "binding", "secrets" })
    public void addonConfigurationUsesAddonKeys(String addonType) {
        TranslationProvider i18nProvider = mock(TranslationProvider.class);
        Bundle bundle = mock(Bundle.class);
        when(i18nProvider.getText(eq(bundle), eq("addon.config.acme.url.label"), isNull(), any()))
                .thenReturn("Server URL");
        ConfigDescriptionI18nUtil util = new ConfigDescriptionI18nUtil(i18nProvider);

        assertEquals("Server URL",
                util.getParameterLabel(bundle, URI.create(addonType + ":acme"), "url", "Default", Locale.ENGLISH));
    }
}
