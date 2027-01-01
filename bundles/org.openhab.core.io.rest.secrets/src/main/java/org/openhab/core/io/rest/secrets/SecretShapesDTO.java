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
package org.openhab.core.io.rest.secrets;

import java.util.List;

import org.eclipse.jdt.annotation.NonNullByDefault;

/**
 * The shapes of the secrets that a secrets store supports.
 *
 * @param provider the id of the secret provider
 * @param shapes <code>value</code>, <code>login</code>, <code>key-pair</code> or <code>fields</code>. Later versions
 *            can add shapes.
 * @param leasedShapes the shapes of secrets that the store ends after some time, and that openHAB renews. It is empty
 *            if the store has no such secrets.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
public record SecretShapesDTO(String provider, List<String> shapes, List<String> leasedShapes) {
}
