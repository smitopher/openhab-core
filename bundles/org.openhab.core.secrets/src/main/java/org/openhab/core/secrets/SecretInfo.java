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
package org.openhab.core.secrets;

import java.time.Instant;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;

/**
 * Describes a secret in a {@link SecretProvider}. It never contains the value.
 *
 * @param name the name of the secret, without the provider id
 * @param lastModified the time of the last change, or <code>null</code> if the provider does not know it
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
public record SecretInfo(String name, @Nullable Instant lastModified) {
}
