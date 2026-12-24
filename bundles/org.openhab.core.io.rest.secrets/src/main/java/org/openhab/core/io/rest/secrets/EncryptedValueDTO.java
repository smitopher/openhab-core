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

import org.eclipse.jdt.annotation.NonNullByDefault;

/**
 * An encrypted value.
 *
 * @param reference the complete reference for the configuration, for example <code>${ENCRYPTED:openhab/v1:AbC}</code>
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
public record EncryptedValueDTO(String reference) {
}
