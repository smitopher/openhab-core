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

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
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
import org.openhab.core.auth.Authentication;
import org.openhab.core.auth.AuthenticationException;
import org.openhab.core.auth.Role;
import org.openhab.core.auth.UserRegistry;
import org.openhab.core.auth.UsernamePasswordCredentials;
import org.openhab.core.io.rest.secrets.EncryptRequestDTO;
import org.openhab.core.io.rest.secrets.EncryptedValueDTO;
import org.openhab.core.io.rest.secrets.EncryptionKeyDTO;
import org.openhab.core.io.rest.secrets.EncryptionKeyRequestDTO;
import org.openhab.core.io.rest.secrets.PlatformHardwareDTO;
import org.openhab.core.io.rest.secrets.RecoveryKeyDTO;
import org.openhab.core.io.rest.secrets.SecretShapesDTO;
import org.openhab.core.io.rest.secrets.SecretStoreUserRequestDTO;
import org.openhab.core.io.rest.secrets.SecretsStatusDTO;
import org.openhab.core.secrets.EncryptionKeyException;
import org.openhab.core.secrets.EncryptionKeyManager;
import org.openhab.core.secrets.EncryptionKeyState;
import org.openhab.core.secrets.PlatformHardware;
import org.openhab.core.secrets.PlatformHardwareDetector;
import org.openhab.core.secrets.PlatformSecureStorage;
import org.openhab.core.secrets.SecretProviderException;
import org.openhab.core.secrets.SecretService;
import org.openhab.core.secrets.SecretShape;
import org.openhab.core.secrets.SecretStoreUserManager;

import jakarta.annotation.security.RolesAllowed;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.SecurityContext;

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
    private @Mock @NonNullByDefault({}) PlatformHardwareDetector hardwareDetector;
    private @Mock @NonNullByDefault({}) PlatformSecureStorage storage;
    private @Mock @NonNullByDefault({}) UserRegistry userRegistry;
    private @Mock @NonNullByDefault({}) HttpServletRequest httpRequest;
    private @Mock @NonNullByDefault({}) SecurityContext securityContext;
    private @Mock @NonNullByDefault({}) EncryptionKeyManager keyManager;
    private @Mock @NonNullByDefault({}) SecretStoreUserManager userManager;
    private @NonNullByDefault({}) SecretsResource resource;

    @BeforeEach
    public void setUp() {
        resource = new SecretsResource(secretService, hardwareDetector, new UserConfirmation(userRegistry), 8443);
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
        when(secretService.getSecretShapes()).thenReturn(
                Map.of("openbao", Set.of(SecretShape.LOGIN, SecretShape.VALUE), "file", Set.of(SecretShape.VALUE)));
        when(secretService.getLeasedSecretShapes()).thenReturn(Map.of("openbao", Set.of(SecretShape.LOGIN)));
        when(secretService.getDefaultSecretProviderId()).thenReturn(Optional.of("openbao"));
        when(secretService.getEncryptionProviderIds()).thenReturn(Set.of("openbao", "openhab"));
        when(secretService.getDefaultEncryptionProviderId()).thenReturn(Optional.of("openhab"));
        when(secretService.isPasswordEncryptionEnabled()).thenReturn(Optional.of(true));
        when(storage.getBackendId()).thenReturn("software");
        resource.platformSecureStorage = storage;
        when(hardwareDetector.getHardware()).thenReturn(List.of(
                new PlatformHardware(PlatformHardware.Type.SECURE_ENCLAVE, PlatformHardware.State.READY, null, null),
                new PlatformHardware(PlatformHardware.Type.USB_TOKEN, PlatformHardware.State.NEEDS_SETUP, "YubiKey",
                        PlatformHardware.Missing.CONTAINER_PCSCD)));
        when(httpRequest.isSecure()).thenReturn(true);
        addKeyManager();

        assertEquals(
                new SecretsStatusDTO(List.of("openbao"), "openbao", List.of("openbao", "openhab"), "openhab", true,
                        "software",
                        List.of(new PlatformHardwareDTO("secure-enclave", "ready", null,
                                null),
                                new PlatformHardwareDTO("usb-token", "needs-setup", "YubiKey", "container-pcscd")),
                        List.of(new EncryptionKeyDTO("openhab", "b5cf0504", true, true, null, null, true, false, "file",
                                "w")),
                        true, 8443,
                        List.of(new SecretShapesDTO("file", List.of("value"), List.of()),
                                new SecretShapesDTO("openbao", List.of("value", "login"), List.of("login")))),
                resource.getStatus(httpRequest).getEntity());
    }

    @Test
    public void statusWorksWithoutAddOnsAndBackend() {
        when(httpRequest.getRemoteAddr()).thenReturn("192.0.2.7");
        when(secretService.getDefaultSecretProviderId()).thenReturn(Optional.empty());
        when(secretService.getDefaultEncryptionProviderId()).thenReturn(Optional.empty());
        when(secretService.isPasswordEncryptionEnabled()).thenReturn(Optional.empty());

        assertEquals(new SecretsStatusDTO(List.of(), null, List.of(), null, null, null, List.of(), List.of(), false,
                8443, List.of()), resource.getStatus(httpRequest).getEntity());
    }

    @Test
    public void encryptsForTheContextOfTheParameterAndClearsTheValue() throws SecretProviderException {
        when(secretService.getEncryptionProviderIds()).thenReturn(Set.of("openhab"));
        char[][] seen = new char[2][];
        when(secretService.encrypt(eq("openhab"), any(), eq("hue:bridge:1/password"))).thenAnswer(invocation -> {
            seen[0] = invocation.getArgument(1);
            seen[1] = seen[0].clone();
            return "${ENCRYPTED:openhab/abc}";
        });

        Response response = resource.encrypt("openhab", REQUEST);

        assertEquals(200, response.getStatus());
        assertEquals(new EncryptedValueDTO("${ENCRYPTED:openhab/abc}"), response.getEntity());
        assertEquals(VALUE, new String(seen[1]));
        assertArrayEquals(new char[VALUE.length()], seen[0]);
    }

    @ParameterizedTest
    @CsvSource({ ",password,x", "a:b:c,,x", "a:b:c,password,", "' ',password,x", "a:b:c,' ',x", "a:b:c,password,''" })
    public void refusesAnIncompleteRequest(@Nullable String uid, @Nullable String parameter, @Nullable String value)
            throws SecretProviderException {
        assertEquals(400, resource.encrypt("openhab", new EncryptRequestDTO(uid, parameter, value)).getStatus());
        verify(secretService, never()).encrypt(any(), any(), any());
    }

    @Test
    public void refusesAMissingBody() {
        assertEquals(400, resource.encrypt("openhab", null).getStatus());
    }

    @Test
    public void reportsAnUnknownProvider() throws SecretProviderException {
        when(secretService.getEncryptionProviderIds()).thenReturn(Set.of("openbao"));

        assertEquals(404, resource.encrypt("openhab", REQUEST).getStatus());
        verify(secretService, never()).encrypt(any(), any(), any());
    }

    @Test
    public void reportsAProviderThatIsNotAvailable() throws SecretProviderException {
        when(secretService.getEncryptionProviderIds()).thenReturn(Set.of("openhab"));
        when(secretService.encrypt(any(), any(), any())).thenThrow(new SecretProviderException("no key"));

        assertEquals(503, resource.encrypt("openhab", REQUEST).getStatus());
    }

    @Test
    public void theRequestDoesNotPrintItsValue() {
        assertFalse(REQUEST.toString().contains(VALUE));
    }

    private void addKeyManager() {
        lenient().when(keyManager.getProviderId()).thenReturn("openhab");
        lenient().when(keyManager.getKeyState())
                .thenReturn(new EncryptionKeyState("b5cf0504", true, true, null, null, true, false, "file", "w"));
        resource.addEncryptionKeyManager(keyManager);
    }

    /**
     * An admin with the password "admin-password" on this host.
     */
    private void logIn() throws AuthenticationException {
        addKeyManager();
        lenient().when(httpRequest.getRemoteAddr()).thenReturn("127.0.0.1");
        lenient().when(securityContext.getUserPrincipal()).thenReturn(() -> "admin");
        lenient().when(userRegistry.authenticate(any())).thenAnswer(invocation -> {
            UsernamePasswordCredentials credentials = invocation.getArgument(0);
            if ("admin".equals(credentials.getUsername()) && "admin-password".equals(credentials.getPassword())) {
                return new Authentication("admin", Role.ADMIN);
            }
            throw new AuthenticationException("wrong");
        });
    }

    private static EncryptionKeyRequestDTO request(@Nullable String password, @Nullable String recoveryKey,
            @Nullable Boolean replace) {
        return new EncryptionKeyRequestDTO(password, recoveryKey, replace);
    }

    @Test
    public void returnsTheRecoveryKeyAndClearsIt() throws Exception {
        logIn();
        char[] recoveryKey = "ABCD-EFGH".toCharArray();
        when(keyManager.takeRecoveryKey()).thenReturn(recoveryKey);

        Response response = resource.takeRecoveryKey(httpRequest, securityContext, "openhab",
                request("admin-password", null, null));

        assertEquals(200, response.getStatus());
        assertEquals(new RecoveryKeyDTO("ABCD-EFGH"), response.getEntity());
        assertEquals("no-store", response.getHeaderString("Cache-Control"));
        assertArrayEquals(new char[9], recoveryKey);
    }

    @Test
    public void restoresAndResetsTheKey() throws Exception {
        logIn();
        List<String> seen = new ArrayList<>();
        doAnswer(invocation -> seen.add(new String((char[]) invocation.getArgument(0)))).when(keyManager)
                .restoreKey(any(), anyBoolean());

        assertEquals(200,
                resource.restoreKey(httpRequest, securityContext, "openhab", request("admin-password", "ABCD", null))
                        .getStatus());
        verify(keyManager).restoreKey(any(), eq(false));
        assertEquals(200,
                resource.restoreKey(httpRequest, securityContext, "openhab", request("admin-password", "ABCD", true))
                        .getStatus());
        verify(keyManager).restoreKey(any(), eq(true));
        assertEquals(List.of("ABCD", "ABCD"), seen);

        assertEquals(200, resource
                .resetKey(httpRequest, securityContext, "openhab", request("admin-password", null, null)).getStatus());
        verify(keyManager).resetKey();
    }

    @Test
    public void keyActionsNeedThePassword() throws Exception {
        logIn();
        assertEquals(403, resource
                .takeRecoveryKey(httpRequest, securityContext, "openhab", request("wrong", null, null)).getStatus());
        // the right password must wait after a wrong one, so that nobody can guess fast
        assertEquals(429, resource
                .resetKey(httpRequest, securityContext, "openhab", request("admin-password", null, null)).getStatus());
        verify(keyManager, never()).takeRecoveryKey();
        verify(keyManager, never()).resetKey();
    }

    @Test
    public void keyActionsRefuseAMissingPasswordAndAMissingUser() throws Exception {
        logIn();
        assertEquals(403, resource.resetKey(httpRequest, securityContext, "openhab", null).getStatus());
        resource = new SecretsResource(secretService, hardwareDetector, new UserConfirmation(userRegistry), -1);
        addKeyManager();
        when(securityContext.getUserPrincipal()).thenReturn(null);
        assertEquals(403, resource
                .resetKey(httpRequest, securityContext, "openhab", request("admin-password", null, null)).getStatus());
        verify(keyManager, never()).resetKey();
    }

    @Test
    public void keyActionsNeedAPrivateConnection() throws Exception {
        logIn();
        when(httpRequest.getRemoteAddr()).thenReturn("192.0.2.7");
        assertEquals(403,
                resource.takeRecoveryKey(httpRequest, securityContext, "openhab", request("admin-password", null, null))
                        .getStatus());
        verify(userRegistry, never()).authenticate(any());
        verify(keyManager, never()).takeRecoveryKey();
    }

    @ParameterizedTest
    @CsvSource({ "true,192.0.2.7,,,true", "false,192.0.2.7,,,false", "false,127.0.0.1,,,true", "false,::1,,,true",
            "false,127.0.0.1,192.0.2.7,,false", "false,127.0.0.1,192.0.2.7,http,false",
            "false,127.0.0.1,192.0.2.7,https,true" })
    public void knowsAPrivateConnection(boolean secure, String address, @Nullable String forwardedFor,
            @Nullable String forwardedProtocol, boolean expected) {
        lenient().when(httpRequest.isSecure()).thenReturn(secure);
        lenient().when(httpRequest.getRemoteAddr()).thenReturn(address);
        lenient().when(httpRequest.getHeader("X-Forwarded-For")).thenReturn(forwardedFor);
        lenient().when(httpRequest.getHeader("X-Forwarded-Proto")).thenReturn(forwardedProtocol);
        assertEquals(expected, UserConfirmation.isPrivateConnection(httpRequest));
    }

    @ParameterizedTest
    @CsvSource({ "NO_KEY,409", "ALREADY_SHOWN,409", "INVALID_RECOVERY_KEY,400", "OTHER_KEY_EXISTS,409", "READ_ONLY,409",
            "UNAVAILABLE,503" })
    public void reportsWhyAKeyActionFailed(EncryptionKeyException.Reason reason, int status) throws Exception {
        logIn();
        doThrow(new EncryptionKeyException(reason, "why")).when(keyManager).restoreKey(any(), anyBoolean());
        assertEquals(status,
                resource.restoreKey(httpRequest, securityContext, "openhab", request("admin-password", "ABCD", null))
                        .getStatus());
    }

    @Test
    public void reportsAProviderWithoutKeyManagementAndAMissingRecoveryKey() throws Exception {
        logIn();
        assertEquals(404, resource
                .resetKey(httpRequest, securityContext, "openbao", request("admin-password", null, null)).getStatus());
        assertEquals(400, resource
                .restoreKey(httpRequest, securityContext, "openhab", request("admin-password", " ", null)).getStatus());
        resource.removeEncryptionKeyManager(keyManager);
        assertEquals(404, resource
                .resetKey(httpRequest, securityContext, "openhab", request("admin-password", null, null)).getStatus());
    }

    @Test
    public void createsAKeyOverAnyConnectionWithoutThePassword() throws Exception {
        logIn();
        lenient().when(httpRequest.getRemoteAddr()).thenReturn("192.0.2.7");

        Response response = resource.createKey(securityContext, "openhab");

        assertEquals(200, response.getStatus());
        assertEquals(new EncryptionKeyDTO("openhab", "b5cf0504", true, true, null, null, true, false, "file", "w"),
                response.getEntity());
        verify(keyManager).createKey();
        verify(userRegistry, never()).authenticate(any());
    }

    @ParameterizedTest
    @CsvSource({ "OTHER_KEY_EXISTS,409", "READ_ONLY,409", "UNAVAILABLE,503" })
    public void reportsWhyItCreatedNoKey(EncryptionKeyException.Reason reason, int status) throws Exception {
        logIn();
        doThrow(new EncryptionKeyException(reason, "why")).when(keyManager).createKey();
        assertEquals(status, resource.createKey(securityContext, "openhab").getStatus());
        assertEquals(404, resource.createKey(securityContext, "openbao").getStatus());
    }

    private int setUserPassword(String provider, @Nullable String password, @Nullable String newPassword) {
        return resource.setUserPassword(httpRequest, securityContext, provider, "alice",
                new SecretStoreUserRequestDTO(password, newPassword)).getStatus();
    }

    private void addUserManager() {
        lenient().when(userManager.getId()).thenReturn("openbao");
        resource.addSecretStoreUserManager(userManager);
    }

    @Test
    public void setsThePasswordOfAStoreUserAndClearsIt() throws Exception {
        logIn();
        addUserManager();
        char[][] seen = new char[2][];
        doAnswer(invocation -> {
            seen[0] = invocation.getArgument(1);
            seen[1] = seen[0].clone();
            return null;
        }).when(userManager).setUserPassword(eq("alice"), any());

        assertEquals(204, setUserPassword("openbao", "admin-password", VALUE));
        assertEquals(VALUE, new String(seen[1]));
        assertArrayEquals(new char[VALUE.length()], seen[0]);
    }

    @Test
    public void aStoreUserNeedsAPrivateConnectionAndThePassword() throws Exception {
        logIn();
        addUserManager();
        when(httpRequest.getRemoteAddr()).thenReturn("192.0.2.7");
        assertEquals(403, setUserPassword("openbao", "admin-password", VALUE));
        verify(userRegistry, never()).authenticate(any());

        when(httpRequest.getRemoteAddr()).thenReturn("127.0.0.1");
        assertEquals(403, setUserPassword("openbao", "wrong", VALUE));
        assertEquals(429, setUserPassword("openbao", "admin-password", VALUE));
        verify(userManager, never()).setUserPassword(any(), any());
    }

    @Test
    public void reportsWhyItSetNoPasswordOfAStoreUser() throws Exception {
        logIn();
        assertEquals(404, setUserPassword("openbao", "admin-password", VALUE));
        addUserManager();
        assertEquals(400, setUserPassword("openbao", "admin-password", null));
        assertEquals(400, setUserPassword("openbao", "admin-password", ""));
        doThrow(new IllegalArgumentException("name")).doThrow(new SecretProviderException("sealed")).when(userManager)
                .setUserPassword(any(), any());
        assertEquals(400, setUserPassword("openbao", "admin-password", VALUE));
        assertEquals(503, setUserPassword("openbao", "admin-password", VALUE));
        resource.removeSecretStoreUserManager(userManager);
        assertEquals(404, setUserPassword("openbao", "admin-password", VALUE));
    }

    @Test
    public void theKeyDTOsDoNotPrintASecret() {
        assertFalse(new SecretStoreUserRequestDTO("admin-password", VALUE).toString().matches(".*(admin|correct).*"));
        assertFalse(request("admin-password", "ABCD", true).toString().matches(".*(admin-password|ABCD).*"));
        assertFalse(new RecoveryKeyDTO("ABCD").toString().contains("ABCD"));
    }
}
