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
 * A recovery key, which the server returns only once.
 *
 * @param recoveryKey the recovery key
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
public record RecoveryKeyDTO(String recoveryKey) {

    // the generated method would print the recovery key
    @Override
    public String toString() {
        return "RecoveryKeyDTO[]";
    }
}
