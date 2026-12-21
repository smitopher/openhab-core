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

import java.util.Arrays;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.openhab.core.auth.Role;
import org.openhab.core.config.core.variable.VariableContext;
import org.openhab.core.io.rest.JSONResponse;
import org.openhab.core.io.rest.RESTConstants;
import org.openhab.core.io.rest.RESTResource;
import org.openhab.core.io.rest.secrets.EncryptRequestDTO;
import org.openhab.core.io.rest.secrets.EncryptedValueDTO;
import org.openhab.core.io.rest.secrets.SecretsStatusDTO;
import org.openhab.core.secrets.PlatformSecureStorage;
import org.openhab.core.secrets.SecretProviderException;
import org.openhab.core.secrets.SecretService;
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
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.Response.Status;

/**
 * The REST resource of the Secrets API. No endpoint returns the value of a secret or decrypts a value.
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

    // registered only while a backend is available
    @Reference(cardinality = ReferenceCardinality.OPTIONAL, policy = ReferencePolicy.DYNAMIC)
    protected volatile @Nullable PlatformSecureStorage platformSecureStorage;

    @Activate
    public SecretsResource(final @Reference SecretService secretService) {
        this.secretService = secretService;
    }

    @GET
    @Path("status")
    @Produces(MediaType.APPLICATION_JSON)
    @Operation(operationId = "getSecretsStatus", summary = "Get the providers of the Secrets API and the backend that seals their credentials.", responses = {
            @ApiResponse(responseCode = "200", description = "OK", content = @Content(schema = @Schema(implementation = SecretsStatusDTO.class))) })
    public Response getStatus() {
        PlatformSecureStorage storage = platformSecureStorage;
        return Response
                .ok(new SecretsStatusDTO(secretService.getSecretProviderIds().stream().sorted().toList(),
                        secretService.getDefaultSecretProviderId().orElse(null),
                        secretService.getEncryptionProviderIds().stream().sorted().toList(),
                        storage == null ? null : storage.getBackendId()))
                .cacheControl(RESTConstants.CACHE_CONTROL).build();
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
}
