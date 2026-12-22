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

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.security.Principal;
import java.time.Duration;
import java.time.Instant;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.openhab.core.auth.AuthenticationException;
import org.openhab.core.auth.UserRegistry;
import org.openhab.core.auth.UsernamePasswordCredentials;

import jakarta.servlet.http.HttpServletRequest;

/**
 * Checks that the person who asks for a dangerous action knows the password of the user, so that a stolen session or
 * API
 * token is not enough.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
class UserConfirmation {

    enum Result {
        CONFIRMED,
        WRONG_PASSWORD,
        TOO_MANY_ATTEMPTS
    }

    private final UserRegistry userRegistry;

    private int failures;
    private Instant lastFailure = Instant.EPOCH;

    UserConfirmation(UserRegistry userRegistry) {
        this.userRegistry = userRegistry;
    }

    /**
     * Each wrong password makes the next attempt wait one second longer, as on the login page.
     */
    synchronized Result confirm(@Nullable Principal principal, @Nullable String password) {
        if (Duration.between(lastFailure, Instant.now()).compareTo(Duration.ofSeconds(failures)) < 0) {
            return Result.TOO_MANY_ATTEMPTS;
        }
        if (principal != null && password != null && !password.isEmpty()) {
            try {
                userRegistry.authenticate(new UsernamePasswordCredentials(principal.getName(), password));
                failures = 0;
                return Result.CONFIRMED;
            } catch (AuthenticationException e) {
                // counted below
            }
        }
        failures++;
        lastFailure = Instant.now();
        return Result.WRONG_PASSWORD;
    }

    /**
     * @return <code>true</code> if nobody on the network can read the request: it uses HTTPS, or it comes from this
     *         host. A reverse proxy must say that its client uses HTTPS.
     */
    static boolean isPrivateConnection(HttpServletRequest request) {
        String forwardedProtocol = request.getHeader("X-Forwarded-Proto");
        if (forwardedProtocol != null) {
            return "https".equalsIgnoreCase(forwardedProtocol.trim());
        }
        if (request.isSecure()) {
            return true;
        }
        if (request.getHeader("X-Forwarded-For") != null || request.getHeader("Forwarded") != null) {
            return false;
        }
        try {
            return InetAddress.getByName(request.getRemoteAddr()).isLoopbackAddress();
        } catch (UnknownHostException e) {
            return false;
        }
    }
}
