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

import java.security.Principal;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Map.Entry;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.openhab.core.auth.Role;
import org.openhab.core.auth.UserRegistry;
import org.openhab.core.config.core.variable.VariableContext;
import org.openhab.core.io.rest.JSONResponse;
import org.openhab.core.io.rest.RESTConstants;
import org.openhab.core.io.rest.RESTResource;
import org.openhab.core.io.rest.secrets.EncryptRequestDTO;
import org.openhab.core.io.rest.secrets.EncryptedValueDTO;
import org.openhab.core.io.rest.secrets.EncryptionKeyDTO;
import org.openhab.core.io.rest.secrets.EncryptionKeyRequestDTO;
import org.openhab.core.io.rest.secrets.PlatformHardwareDTO;
import org.openhab.core.io.rest.secrets.RecoveryKeyDTO;
import org.openhab.core.io.rest.secrets.SecretShapesDTO;
import org.openhab.core.io.rest.secrets.SecretStoreUserRequestDTO;
import org.openhab.core.io.rest.secrets.SecretsStatusDTO;
import org.openhab.core.net.HttpServiceUtil;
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
import org.osgi.framework.BundleContext;
import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Reference;
import org.osgi.service.component.annotations.ReferenceCardinality;
import org.osgi.service.component.annotations.ReferencePolicy;
import org.osgi.service.jakartars.whiteboard.JakartarsWhiteboardConstants;
import org.osgi.service.jakartars.whiteboard.propertytypes.JSONRequired;
import org.osgi.service.jakartars.whiteboard.propertytypes.JakartarsApplicationSelect;
import org.osgi.service.jakartars.whiteboard.propertytypes.JakartarsName;
import org.osgi.service.jakartars.whiteboard.propertytypes.JakartarsResource;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.Parameter;
import io.swagger.v3.oas.annotations.media.Content;
import io.swagger.v3.oas.annotations.media.Schema;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.annotation.security.RolesAllowed;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.PUT;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.Response.Status;
import jakarta.ws.rs.core.SecurityContext;

/**
 * The REST resource of the Secrets API. No endpoint returns the value of a secret or decrypts a value. The only key
 * material that leaves the server is a recovery key, once, over a private connection and after the user entered the
 * password again.
 *
 * @author Christopher Smith - Initial contribution
 */
@Component
@JakartarsResource
@JakartarsName(SecretsResource.PATH_SECRETS)
@JakartarsApplicationSelect("(" + JakartarsWhiteboardConstants.JAKARTA_RS_NAME + "=" + RESTConstants.JAX_RS_NAME + ")")
@JSONRequired
@Path(SecretsResource.PATH_SECRETS)
@RolesAllowed({ Role.ADMIN })
@SecurityRequirement(name = "oauth2", scopes = { "admin" })
@Tag(name = SecretsResource.PATH_SECRETS)
@NonNullByDefault
public class SecretsResource implements RESTResource {

    public static final String PATH_SECRETS = "secrets";

    private final Logger logger = LoggerFactory.getLogger(SecretsResource.class);
    private final SecretService secretService;
    private final PlatformHardwareDetector hardwareDetector;
    private final UserConfirmation userConfirmation;
    private final int httpsPort;
    private final List<EncryptionKeyManager> keyManagers = new CopyOnWriteArrayList<>();
    private final List<SecretStoreUserManager> userManagers = new CopyOnWriteArrayList<>();

    // registered only while a backend is available
    @Reference(cardinality = ReferenceCardinality.OPTIONAL, policy = ReferencePolicy.DYNAMIC)
    protected volatile @Nullable PlatformSecureStorage platformSecureStorage;

    @Activate
    public SecretsResource(final @Reference SecretService secretService, final @Reference UserRegistry userRegistry,
            final @Reference PlatformHardwareDetector hardwareDetector, BundleContext bundleContext) {
        this(secretService, hardwareDetector, new UserConfirmation(userRegistry),
                HttpServiceUtil.getHttpServicePortSecure(bundleContext));
    }

    SecretsResource(SecretService secretService, PlatformHardwareDetector hardwareDetector,
            UserConfirmation userConfirmation, int httpsPort) {
        this.secretService = secretService;
        this.hardwareDetector = hardwareDetector;
        this.userConfirmation = userConfirmation;
        this.httpsPort = httpsPort;
    }

    @Reference(cardinality = ReferenceCardinality.MULTIPLE, policy = ReferencePolicy.DYNAMIC)
    protected void addEncryptionKeyManager(EncryptionKeyManager keyManager) {
        keyManagers.add(keyManager);
    }

    protected void removeEncryptionKeyManager(EncryptionKeyManager keyManager) {
        keyManagers.remove(keyManager);
    }

    @Reference(cardinality = ReferenceCardinality.MULTIPLE, policy = ReferencePolicy.DYNAMIC)
    protected void addSecretStoreUserManager(SecretStoreUserManager userManager) {
        userManagers.add(userManager);
    }

    protected void removeSecretStoreUserManager(SecretStoreUserManager userManager) {
        userManagers.remove(userManager);
    }

    @GET
    @Path("status")
    @Produces(MediaType.APPLICATION_JSON)
    @Operation(operationId = "getSecretsStatus", summary = "Get the providers of the Secrets API and the backend that seals their credentials.", responses = {
            @ApiResponse(responseCode = "200", description = "OK", content = @Content(schema = @Schema(implementation = SecretsStatusDTO.class))) })
    public Response getStatus(@Context HttpServletRequest httpRequest) {
        PlatformSecureStorage storage = platformSecureStorage;
        Map<String, Set<SecretShape>> leasedShapes = secretService.getLeasedSecretShapes();
        return Response
                .ok(new SecretsStatusDTO(secretService.getSecretProviderIds().stream().sorted().toList(),
                        secretService.getDefaultSecretProviderId().orElse(null),
                        secretService.getEncryptionProviderIds().stream().sorted().toList(),
                        secretService.getDefaultEncryptionProviderId().orElse(null),
                        secretService.isPasswordEncryptionEnabled().orElse(null),
                        storage == null ? null : storage.getBackendId(),
                        hardwareDetector.getHardware().stream().map(SecretsResource::toDTO).toList(),
                        keyManagers.stream().map(SecretsResource::toDTO)
                                .sorted(Comparator.comparing(EncryptionKeyDTO::provider)).toList(),
                        UserConfirmation.isPrivateConnection(httpRequest), httpsPort > 0 ? httpsPort : null,
                        secretService.getSecretShapes().entrySet().stream().sorted(Entry.comparingByKey())
                                .map(entry -> new SecretShapesDTO(entry.getKey(), shapeIds(entry.getValue()),
                                        shapeIds(leasedShapes.getOrDefault(entry.getKey(), Set.of()))))
                                .toList()))
                .cacheControl(RESTConstants.CACHE_CONTROL).build();
    }

    private static List<String> shapeIds(Set<SecretShape> shapes) {
        return shapes.stream().sorted().map(SecretShape::getId).toList();
    }

    @POST
    @Path("{provider}/encrypt")
    @Consumes(MediaType.APPLICATION_JSON)
    @Produces(MediaType.APPLICATION_JSON)
    @Operation(operationId = "encryptSecret", summary = "Encrypt a value for one configuration parameter of a Thing or channel.", responses = {
            @ApiResponse(responseCode = "200", description = "OK", content = @Content(schema = @Schema(implementation = EncryptedValueDTO.class))),
            @ApiResponse(responseCode = "400", description = "The UID, the parameter or the value is missing."),
            @ApiResponse(responseCode = "404", description = "No encryption provider with this id."),
            @ApiResponse(responseCode = "503", description = "The provider cannot encrypt at the moment.") })
    public Response encrypt(
            @PathParam("provider") @Parameter(description = "id of the encryption provider") String providerId,
            @Parameter(description = "the value and the parameter that uses it", required = true) @Nullable EncryptRequestDTO request) {
        String uid = request == null ? null : request.uid();
        String parameter = request == null ? null : request.parameter();
        String value = request == null ? null : request.value();
        if (uid == null || uid.isBlank() || parameter == null || parameter.isBlank() || value == null
                || value.isEmpty()) {
            return JSONResponse.createErrorResponse(Status.BAD_REQUEST, "uid, parameter and value are required");
        }
        if (!secretService.getEncryptionProviderIds().contains(providerId)) {
            return JSONResponse.createErrorResponse(Status.NOT_FOUND,
                    "No encryption provider with the id '" + providerId + "'");
        }
        char[] plaintext = value.toCharArray();
        try {
            String reference = secretService.encrypt(providerId, plaintext,
                    new VariableContext(uid, parameter).encryptionContext());
            return Response.ok(new EncryptedValueDTO(reference)).cacheControl(RESTConstants.CACHE_CONTROL).build();
        } catch (SecretProviderException e) {
            logger.debug("Encryption provider '{}' cannot encrypt a value: {}", providerId, e.getMessage());
            return JSONResponse.createErrorResponse(Status.SERVICE_UNAVAILABLE, String.valueOf(e.getMessage()));
        } finally {
            Arrays.fill(plaintext, '\0');
        }
    }

    // needs neither the password nor a private connection, because it returns no secret and replaces nothing
    @POST
    @Path("{provider}/key/create")
    @Produces(MediaType.APPLICATION_JSON)
    @Operation(operationId = "createEncryptionKey", summary = "Create the key of an encryption provider on a host that has none.", responses = {
            @ApiResponse(responseCode = "200", description = "OK", content = @Content(schema = @Schema(implementation = EncryptionKeyDTO.class))),
            @ApiResponse(responseCode = "404", description = "No key management for this provider."),
            @ApiResponse(responseCode = "409", description = "There is a key already, or openHAB cannot write the key."),
            @ApiResponse(responseCode = "503", description = "The key cannot be stored at the moment.") })
    public Response createKey(@Context SecurityContext securityContext,
            @PathParam("provider") @Parameter(description = "id of the encryption provider") String providerId) {
        return runKeyAction(providerId, keyManager -> {
            keyManager.createKey();
            logger.info("The user '{}' created the key of the encryption provider '{}'", userName(securityContext),
                    providerId);
            return Response.ok(toDTO(keyManager)).cacheControl(RESTConstants.CACHE_CONTROL).build();
        });
    }

    @POST
    @Path("{provider}/key/recovery")
    @Consumes(MediaType.APPLICATION_JSON)
    @Produces(MediaType.APPLICATION_JSON)
    @Operation(operationId = "takeEncryptionRecoveryKey", summary = "Get the recovery key of an encryption provider. The server returns it only once.", responses = {
            @ApiResponse(responseCode = "200", description = "OK", content = @Content(schema = @Schema(implementation = RecoveryKeyDTO.class))),
            @ApiResponse(responseCode = "403", description = "The connection is not private, or the password is wrong."),
            @ApiResponse(responseCode = "404", description = "No key management for this provider."),
            @ApiResponse(responseCode = "409", description = "There is no key, or the recovery key was already returned."),
            @ApiResponse(responseCode = "429", description = "Too many wrong passwords."),
            @ApiResponse(responseCode = "503", description = "The key is not available at the moment.") })
    public Response takeRecoveryKey(@Context HttpServletRequest httpRequest, @Context SecurityContext securityContext,
            @PathParam("provider") @Parameter(description = "id of the encryption provider") String providerId,
            @Parameter(description = "the password of the user", required = true) @Nullable EncryptionKeyRequestDTO request) {
        return manageKey(httpRequest, securityContext, providerId, request, keyManager -> {
            char[] recoveryKey = keyManager.takeRecoveryKey();
            try {
                logger.info("Showed the recovery key of the encryption provider '{}' to the user '{}'", providerId,
                        userName(securityContext));
                return Response.ok(new RecoveryKeyDTO(new String(recoveryKey)))
                        .header(HttpHeaders.CACHE_CONTROL, "no-store").build();
            } finally {
                Arrays.fill(recoveryKey, '\0');
            }
        });
    }

    @POST
    @Path("{provider}/key/restore")
    @Consumes(MediaType.APPLICATION_JSON)
    @Produces(MediaType.APPLICATION_JSON)
    @Operation(operationId = "restoreEncryptionKey", summary = "Use the key of a recovery key on this host.", responses = {
            @ApiResponse(responseCode = "200", description = "OK", content = @Content(schema = @Schema(implementation = EncryptionKeyDTO.class))),
            @ApiResponse(responseCode = "400", description = "The recovery key is missing or not valid."),
            @ApiResponse(responseCode = "403", description = "The connection is not private, or the password is wrong."),
            @ApiResponse(responseCode = "404", description = "No key management for this provider."),
            @ApiResponse(responseCode = "409", description = "The host has another key, or openHAB cannot write the key."),
            @ApiResponse(responseCode = "429", description = "Too many wrong passwords."),
            @ApiResponse(responseCode = "503", description = "The key is not available at the moment.") })
    public Response restoreKey(@Context HttpServletRequest httpRequest, @Context SecurityContext securityContext,
            @PathParam("provider") @Parameter(description = "id of the encryption provider") String providerId,
            @Parameter(description = "the password of the user and the recovery key", required = true) @Nullable EncryptionKeyRequestDTO request) {
        String text = request == null ? null : request.recoveryKey();
        if (text == null || text.isBlank()) {
            return JSONResponse.createErrorResponse(Status.BAD_REQUEST, "recoveryKey is required");
        }
        boolean replace = request != null && Boolean.TRUE.equals(request.replace());
        return manageKey(httpRequest, securityContext, providerId, request, keyManager -> {
            char[] recoveryKey = text.toCharArray();
            try {
                keyManager.restoreKey(recoveryKey, replace);
            } finally {
                Arrays.fill(recoveryKey, '\0');
            }
            logger.info("The user '{}' restored the key of the encryption provider '{}'", userName(securityContext),
                    providerId);
            return Response.ok(toDTO(keyManager)).cacheControl(RESTConstants.CACHE_CONTROL).build();
        });
    }

    @POST
    @Path("{provider}/key/reset")
    @Consumes(MediaType.APPLICATION_JSON)
    @Produces(MediaType.APPLICATION_JSON)
    @Operation(operationId = "resetEncryptionKey", summary = "Replace the key of an encryption provider. Every value that the old key encrypted stops working.", responses = {
            @ApiResponse(responseCode = "200", description = "OK", content = @Content(schema = @Schema(implementation = EncryptionKeyDTO.class))),
            @ApiResponse(responseCode = "403", description = "The connection is not private, or the password is wrong."),
            @ApiResponse(responseCode = "404", description = "No key management for this provider."),
            @ApiResponse(responseCode = "409", description = "There is no key, or openHAB cannot write the key."),
            @ApiResponse(responseCode = "429", description = "Too many wrong passwords."),
            @ApiResponse(responseCode = "503", description = "The key is not available at the moment.") })
    public Response resetKey(@Context HttpServletRequest httpRequest, @Context SecurityContext securityContext,
            @PathParam("provider") @Parameter(description = "id of the encryption provider") String providerId,
            @Parameter(description = "the password of the user", required = true) @Nullable EncryptionKeyRequestDTO request) {
        return manageKey(httpRequest, securityContext, providerId, request, keyManager -> {
            keyManager.resetKey();
            logger.info("The user '{}' replaced the key of the encryption provider '{}'", userName(securityContext),
                    providerId);
            return Response.ok(toDTO(keyManager)).cacheControl(RESTConstants.CACHE_CONTROL).build();
        });
    }

    @PUT
    @Path("{provider}/users/{userName}")
    @Consumes(MediaType.APPLICATION_JSON)
    @Operation(operationId = "setSecretStoreUserPassword", summary = "Create a user who can log in to the user interface of a secrets store, or change the password of the user.", responses = {
            @ApiResponse(responseCode = "204", description = "OK"),
            @ApiResponse(responseCode = "400", description = "The new password is missing, or the user name is not valid."),
            @ApiResponse(responseCode = "403", description = "The connection is not private, or the password is wrong."),
            @ApiResponse(responseCode = "404", description = "No user management for this provider."),
            @ApiResponse(responseCode = "429", description = "Too many wrong passwords."),
            @ApiResponse(responseCode = "503", description = "The secrets store does not manage users, or it is not available at the moment.") })
    public Response setUserPassword(@Context HttpServletRequest httpRequest, @Context SecurityContext securityContext,
            @PathParam("provider") @Parameter(description = "id of the secrets provider") String providerId,
            @PathParam("userName") @Parameter(description = "name of the user in the secrets store") String userName,
            @Parameter(description = "the openHAB password of the user who asks, and the new password", required = true) @Nullable SecretStoreUserRequestDTO request) {
        String newPassword = request == null ? null : request.newPassword();
        if (request == null || newPassword == null || newPassword.isEmpty()) {
            return JSONResponse.createErrorResponse(Status.BAD_REQUEST, "newPassword is required");
        }
        SecretStoreUserManager userManager = userManagers.stream().filter(manager -> providerId.equals(manager.getId()))
                .findFirst().orElse(null);
        Response notFound = JSONResponse.createErrorResponse(Status.NOT_FOUND,
                "No user management for the provider '" + providerId + "'");
        Response refusal = confirm(httpRequest, securityContext, providerId, request.password(),
                userManager == null ? notFound : null);
        if (refusal != null) {
            return refusal;
        }
        if (userManager == null) {
            return notFound;
        }
        char[] characters = newPassword.toCharArray();
        try {
            userManager.setUserPassword(userName, characters);
        } catch (IllegalArgumentException e) {
            return JSONResponse.createErrorResponse(Status.BAD_REQUEST, String.valueOf(e.getMessage()));
        } catch (SecretProviderException e) {
            return JSONResponse.createErrorResponse(Status.SERVICE_UNAVAILABLE, String.valueOf(e.getMessage()));
        } finally {
            Arrays.fill(characters, '\0');
        }
        logger.info("The user '{}' set the password of the user '{}' of the secrets provider '{}'",
                userName(securityContext), userName, providerId);
        return Response.noContent().build();
    }

    private interface KeyAction {
        Response run(EncryptionKeyManager keyManager) throws EncryptionKeyException;
    }

    private Response manageKey(HttpServletRequest httpRequest, SecurityContext securityContext, String providerId,
            @Nullable EncryptionKeyRequestDTO request, KeyAction action) {
        Response refusal = confirm(httpRequest, securityContext, providerId,
                request == null ? null : request.password(),
                findKeyManager(providerId) == null ? noKeyManagement(providerId) : null);
        return refusal != null ? refusal : runKeyAction(providerId, action);
    }

    /**
     * Checks that a protected action has a private connection and the password of the user.
     *
     * @param notFound the answer if the provider has no such action, or <code>null</code> if it has
     * @return the answer that refuses the action, or <code>null</code> to run it
     */
    private @Nullable Response confirm(HttpServletRequest httpRequest, SecurityContext securityContext,
            String providerId, @Nullable String password, @Nullable Response notFound) {
        // checked first, because the password itself must not cross the network in plaintext
        if (!UserConfirmation.isPrivateConnection(httpRequest)) {
            return JSONResponse.createErrorResponse(Status.FORBIDDEN,
                    "This action needs HTTPS or a browser on the openHAB host");
        }
        if (notFound != null) {
            return notFound;
        }
        switch (userConfirmation.confirm(securityContext.getUserPrincipal(), password)) {
            case WRONG_PASSWORD:
                logger.warn("Wrong password for a protected action on the secrets provider '{}'", providerId);
                return JSONResponse.createErrorResponse(Status.FORBIDDEN, "Your openHAB password is wrong");
            case TOO_MANY_ATTEMPTS:
                return JSONResponse.createErrorResponse(Status.TOO_MANY_REQUESTS,
                        "Too many wrong passwords. Wait a few seconds and try again");
            default:
                return null;
        }
    }

    private @Nullable EncryptionKeyManager findKeyManager(String providerId) {
        return keyManagers.stream().filter(manager -> providerId.equals(manager.getProviderId())).findFirst()
                .orElse(null);
    }

    private static Response noKeyManagement(String providerId) {
        return JSONResponse.createErrorResponse(Status.NOT_FOUND,
                "No key management for the encryption provider '" + providerId + "'");
    }

    private Response runKeyAction(String providerId, KeyAction action) {
        EncryptionKeyManager keyManager = findKeyManager(providerId);
        if (keyManager == null) {
            return noKeyManagement(providerId);
        }
        try {
            return action.run(keyManager);
        } catch (EncryptionKeyException e) {
            Status status = switch (e.getReason()) {
                case INVALID_RECOVERY_KEY -> Status.BAD_REQUEST;
                case UNAVAILABLE -> Status.SERVICE_UNAVAILABLE;
                default -> Status.CONFLICT;
            };
            return JSONResponse.createErrorResponse(status, String.valueOf(e.getMessage()));
        }
    }

    private static @Nullable String userName(SecurityContext securityContext) {
        Principal principal = securityContext.getUserPrincipal();
        return principal == null ? null : principal.getName();
    }

    private static PlatformHardwareDTO toDTO(PlatformHardware hardware) {
        Enum<?> missing = hardware.missing();
        return new PlatformHardwareDTO(toId(hardware.type()), toId(hardware.state()), hardware.name(),
                missing == null ? null : toId(missing));
    }

    private static String toId(Enum<?> value) {
        return value.name().toLowerCase(Locale.ROOT).replace('_', '-');
    }

    private static EncryptionKeyDTO toDTO(EncryptionKeyManager keyManager) {
        EncryptionKeyState state = keyManager.getKeyState();
        return new EncryptionKeyDTO(keyManager.getProviderId(), state.keyId(), state.recoveryKeyShown(),
                state.writable(), state.problem(), state.setupCommand(), state.exposed(), state.starting(),
                state.protection(), state.warning());
    }
}
