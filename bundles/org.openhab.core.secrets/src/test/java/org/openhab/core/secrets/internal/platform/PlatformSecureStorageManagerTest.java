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
package org.openhab.core.secrets.internal.platform;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Dictionary;
import java.util.Map;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.ArgumentCaptor;
import org.openhab.core.secrets.PlatformSecureStorage;
import org.osgi.framework.BundleContext;
import org.osgi.framework.ServiceRegistration;

/**
 * Tests for {@link PlatformSecureStorageManager}.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
public class PlatformSecureStorageManagerTest {

    private static final Map<String, Object> SYSTEMD_CREDS = Map.of(PlatformSecureStorageManager.CONFIG_BACKEND,
            SystemdCredsBackend.ID);

    private @TempDir @NonNullByDefault({}) Path tempDir;
    private final BundleContext bundleContext = mock(BundleContext.class);
    @SuppressWarnings("unchecked")
    private final ServiceRegistration<PlatformSecureStorage> registration = mock(ServiceRegistration.class);
    private @Nullable String credentialsDirectory;

    @BeforeEach
    public void setUp() throws IOException {
        credentialsDirectory = Files.createDirectory(tempDir.resolve("credentials")).toString();
        when(bundleContext.registerService(eq(PlatformSecureStorage.class), any(PlatformSecureStorage.class), any()))
                .thenReturn(registration);
    }

    private PlatformSecureStorageManager createManager(Map<String, Object> config) {
        return new PlatformSecureStorageManager(bundleContext, config,
                variable -> SystemdCredsBackend.CREDENTIALS_DIRECTORY_VARIABLE.equals(variable) ? credentialsDirectory
                        : null);
    }

    @Test
    @SuppressWarnings("unchecked")
    public void registersAvailableBackend() {
        createManager(SYSTEMD_CREDS);

        ArgumentCaptor<PlatformSecureStorage> storage = ArgumentCaptor.forClass(PlatformSecureStorage.class);
        ArgumentCaptor<Dictionary<String, ?>> properties = ArgumentCaptor.forClass(Dictionary.class);
        verify(bundleContext).registerService(eq(PlatformSecureStorage.class), storage.capture(), properties.capture());
        assertEquals(SystemdCredsBackend.ID, storage.getValue().getBackendId());
        assertEquals(SystemdCredsBackend.ID, properties.getValue().get(PlatformSecureStorageManager.BACKEND_PROPERTY));
    }

    @Test
    public void registersNothingWithoutBackend() {
        createManager(Map.of());
        createManager(Map.of(PlatformSecureStorageManager.CONFIG_BACKEND, " "));
        createManager(Map.of(PlatformSecureStorageManager.CONFIG_BACKEND, "plaintext-file"));

        verify(bundleContext, never()).registerService(eq(PlatformSecureStorage.class),
                any(PlatformSecureStorage.class), any());
    }

    @Test
    public void registersNothingWhenBackendIsUnavailable() {
        credentialsDirectory = null;

        createManager(SYSTEMD_CREDS);

        verify(bundleContext, never()).registerService(eq(PlatformSecureStorage.class),
                any(PlatformSecureStorage.class), any());
    }

    @Test
    public void unregistersOnChangeAndDeactivation() {
        PlatformSecureStorageManager manager = createManager(SYSTEMD_CREDS);

        manager.modified(Map.of());

        verify(registration).unregister();

        manager.modified(SYSTEMD_CREDS);
        manager.deactivate();

        verify(registration, times(2)).unregister();
        verify(bundleContext, times(2)).registerService(eq(PlatformSecureStorage.class),
                any(PlatformSecureStorage.class), any());
    }

    @Test
    public void toleratesServiceThatIsAlreadyUnregistered() {
        PlatformSecureStorageManager manager = createManager(SYSTEMD_CREDS);
        doThrow(new IllegalStateException()).when(registration).unregister();

        assertDoesNotThrow(manager::deactivate);
    }
}
