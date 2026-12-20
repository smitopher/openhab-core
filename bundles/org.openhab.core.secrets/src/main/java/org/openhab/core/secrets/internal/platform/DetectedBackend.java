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
package org.openhab.core.secrets.internal.platform;

import java.util.Optional;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.openhab.core.secrets.PlatformKeyException;

/**
 * A hardware backend that the manager detected on this host, without a configured backend.
 * <p>
 * The secrets bundle runs on every openHAB host, also on hosts where nobody uses the Secrets API. So the detection only
 * probes the hardware, and this wrapper connects the backend, which can create a key in the TPM or the Secure Enclave,
 * only when a secrets add-on first loads or stores a value. When the backend first stores a value or loads an existing
 * one, the wrapper records its id with the {@link Recorder}. From then on, the manager uses only this backend, because
 * another backend cannot open the sealed values.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
class DetectedBackend implements PlatformBackend {

    /**
     * Records the id of the backend that holds sealed values.
     */
    interface Recorder {
        void record(String backendId) throws PlatformKeyException;
    }

    private final PlatformBackend backend;
    private final Recorder recorder;

    private boolean connected;
    private boolean recorded;

    /**
     * @param backend a backend whose hardware the manager probed, but which is not connected yet
     * @param recorded <code>true</code> if the id of the backend is already recorded
     */
    DetectedBackend(PlatformBackend backend, Recorder recorder, boolean recorded) {
        this.backend = backend;
        this.recorder = recorder;
        this.recorded = recorded;
    }

    /**
     * The manager registers this backend only after a successful probe, so the backend counts as available until it
     * connects.
     */
    @Override
    public @Nullable String getUnavailableReason() {
        return null;
    }

    @Override
    public String getBackendId() {
        return backend.getBackendId();
    }

    @Override
    public boolean isWritable() {
        return backend.isWritable();
    }

    @Override
    public Optional<byte[]> load(String name) throws PlatformKeyException {
        connect();
        Optional<byte[]> value = backend.load(name);
        if (value.isPresent()) {
            record();
        }
        return value;
    }

    @Override
    public void store(String name, byte[] plaintext) throws PlatformKeyException {
        connect();
        backend.store(name, plaintext);
        record();
    }

    private synchronized void connect() throws PlatformKeyException {
        if (connected) {
            return;
        }
        String reason = backend.getUnavailableReason();
        if (reason != null) {
            throw new PlatformKeyException("The detected platform secure storage backend '" + backend.getBackendId()
                    + "' is not available: " + reason);
        }
        connected = true;
    }

    private synchronized void record() throws PlatformKeyException {
        if (!recorded) {
            recorder.record(backend.getBackendId());
            recorded = true;
        }
    }

    @Override
    public void close() {
        backend.close();
    }
}
