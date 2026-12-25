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
import org.eclipse.jdt.annotation.Nullable;

/**
 * Hardware that can protect keys.
 *
 * @param type <code>tpm</code>, <code>secure-enclave</code> or <code>usb-token</code>
 * @param state <code>ready</code>, <code>needs-setup</code> or <code>not-found</code>
 * @param name the name of the device, or <code>null</code> if it is not known
 * @param missing <code>service</code>, <code>systemd-creds</code>, <code>container</code>, <code>pcscd</code>,
 *            <code>container-pcscd</code> or <code>settings</code>, or <code>null</code>
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
public record PlatformHardwareDTO(String type, String state, @Nullable String name, @Nullable String missing) {
}
