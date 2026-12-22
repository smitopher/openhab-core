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
package org.openhab.core.io.rest.secrets.internal;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import java.util.List;
import java.util.Optional;
import java.util.Set;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.openhab.core.auth.Role;
import org.openhab.core.io.rest.secrets.EncryptRequestDTO;
import org.openhab.core.io.rest.secrets.EncryptedValueDTO;
import org.openhab.core.io.rest.secrets.SecretsStatusDTO;
import org.openhab.core.secrets.PlatformSecureStorage;
import org.openhab.core.secrets.SecretProviderException;
import org.openhab.core.secrets.SecretService;

import jakarta.annotation.security.RolesAllowed;
import jakarta.ws.rs.core.Response;

/**
 * Tests {@link SecretsResource}.
 *
 * @author Christopher Smith - Initial contribution
 */
@ExtendWith(MockitoExtension.class)
@NonNullByDefault
public class SecretsResourceTest {

    private static final String VALUE = "correct-horse";
    private static final EncryptRequestDTO REQUEST = new EncryptRequestDTO("hue:bridge:1", "password", VALUE);

    private @Mock @NonNullByDefault({}) SecretService secretService;
    private @Mock @NonNullByDefault({}) PlatformSecureStorage storage;
    private @NonNullByDefault({}) SecretsResource resource;

    @BeforeEach
    public void setUp() {
        resource = new SecretsResource(secretService);
    }

    @Test
    public void onlyAdminsHaveAccess() {
        RolesAllowed roles = SecretsResource.class.getAnnotation(RolesAllowed.class);
        assertNotNull(roles);
        assertArrayEquals(new String[] { Role.ADMIN }, roles.value());
    }

    @Test
    public void statusNamesTheProvidersAndTheBackend() {
        when(secretService.getSecretProviderIds()).thenReturn(Set.of("openbao"));
        when(secretService.getDefaultSecretProviderId()).thenReturn(Optional.of("openbao"));
        when(secretService.getEncryptionProviderIds()).thenReturn(Set.of("openbao", "local"));
        when(storage.getBackendId()).thenReturn("software");
        resource.platformSecureStorage = storage;

        assertEquals(new SecretsStatusDTO(List.of("openbao"), "openbao", List.of("local", "openbao"), "software"),
                resource.getStatus().getEntity());
    }

    @Test
    public void statusWorksWithoutAddOnsAndBackend() {
        when(secretService.getDefaultSecretProviderId()).thenReturn(Optional.empty());

        assertEquals(new SecretsStatusDTO(List.of(), null, List.of(), null), resource.getStatus().getEntity());
    }

    @Test
    public void encryptsForTheContextOfTheParameterAndClearsTheValue() throws SecretProviderException {
        when(secretService.getEncryptionProviderIds()).thenReturn(Set.of("local"));
        char[][] seen = new char[2][];
        when(secretService.encrypt(eq("local"), any(), eq("hue:bridge:1/password"))).thenAnswer(invocation -> {
            seen[0] = invocation.getArgument(1);
            seen[1] = seen[0].clone();
            return "${ENCRYPTED:local/abc}";
        });

        Response response = resource.encrypt("local", REQUEST);

        assertEquals(200, response.getStatus());
        assertEquals(new EncryptedValueDTO("${ENCRYPTED:local/abc}"), response.getEntity());
        assertEquals(VALUE, new String(seen[1]));
        assertArrayEquals(new char[VALUE.length()], seen[0]);
    }

    @ParameterizedTest
    @CsvSource({ ",password,x", "a:b:c,,x", "a:b:c,password,", "' ',password,x", "a:b:c,' ',x", "a:b:c,password,''" })
    public void refusesAnIncompleteRequest(@Nullable String uid, @Nullable String parameter, @Nullable String value)
            throws SecretProviderException {
        assertEquals(400, resource.encrypt("local", new EncryptRequestDTO(uid, parameter, value)).getStatus());
        verify(secretService, never()).encrypt(any(), any(), any());
    }

    @Test
    public void refusesAMissingBody() {
        assertEquals(400, resource.encrypt("local", null).getStatus());
    }

    @Test
    public void reportsAnUnknownProvider() throws SecretProviderException {
        when(secretService.getEncryptionProviderIds()).thenReturn(Set.of("openbao"));

        assertEquals(404, resource.encrypt("local", REQUEST).getStatus());
        verify(secretService, never()).encrypt(any(), any(), any());
    }

    @Test
    public void reportsAProviderThatIsNotAvailable() throws SecretProviderException {
        when(secretService.getEncryptionProviderIds()).thenReturn(Set.of("local"));
        when(secretService.encrypt(any(), any(), any())).thenThrow(new SecretProviderException("no key"));

        assertEquals(503, resource.encrypt("local", REQUEST).getStatus());
    }

    @Test
    public void theRequestDoesNotPrintItsValue() {
        assertFalse(REQUEST.toString().contains(VALUE));
    }
}
