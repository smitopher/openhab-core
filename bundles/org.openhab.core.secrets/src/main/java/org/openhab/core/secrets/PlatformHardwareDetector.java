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

import java.util.List;

import org.eclipse.jdt.annotation.NonNullByDefault;

/**
 * Tells which hardware of this host can protect keys, also if openHAB does not use it. This service is always
 * available.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
public interface PlatformHardwareDetector {

    /**
     * Looks for the hardware at the time of the call. It changes nothing and never logs in to a token, because a failed
     * login uses up one of its PIN attempts.
     *
     * @return one entry for each {@link PlatformHardware.Type} that this kind of host can have
     */
    List<PlatformHardware> getHardware();
}
