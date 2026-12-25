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

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;

/**
 * Hardware of this host that can protect the keys of the Secrets API.
 *
 * @param type the kind of hardware
 * @param state whether openHAB can use it
 * @param name the name of the device, for example <code>YubiKey</code>, or <code>null</code> if it is not known. It
 *            comes from the device, so it can contain any printable text.
 * @param missing what prevents its use, or <code>null</code> if only the usual setup is missing or nothing is known
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
public record PlatformHardware(Type type, State state, @Nullable String name, @Nullable Missing missing) {

    public enum Type {
        /** The TPM 2.0 of a computer with Linux or Windows */
        TPM,
        /** The Secure Enclave of a Mac */
        SECURE_ENCLAVE,
        /** A USB security key with a smart card function, or a smart card reader */
        USB_TOKEN
    }

    public enum State {
        /** openHAB can use the hardware now */
        READY,
        /** The hardware is there, but a person must set it up first */
        NEEDS_SETUP,
        /** The hardware is not there, or openHAB cannot use it in this environment */
        NOT_FOUND
    }

    public enum Missing {
        /** openHAB does not run as a system service, which the TPM needs on Linux */
        SERVICE,
        /** The program <code>systemd-creds</code> is not installed */
        SYSTEMD_CREDS,
        /** The host has the hardware, but openHAB cannot use it in a container */
        CONTAINER,
        /** The smart card service <code>pcscd</code> does not run on this host */
        PCSCD,
        /** The container has no access to the socket of <code>pcscd</code> */
        CONTAINER_PCSCD,
        /** The hardware is chosen in the settings, but these settings do not work */
        SETTINGS
    }
}
