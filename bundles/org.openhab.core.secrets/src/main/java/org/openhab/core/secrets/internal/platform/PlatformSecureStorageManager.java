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

import java.nio.file.Path;
import java.util.Hashtable;
import java.util.Map;
import java.util.function.BooleanSupplier;
import java.util.function.Function;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.openhab.core.OpenHAB;
import org.openhab.core.config.core.ConfigurableService;
import org.openhab.core.secrets.PlatformSecureStorage;
import org.osgi.framework.BundleContext;
import org.osgi.framework.Constants;
import org.osgi.framework.ServiceRegistration;
import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Deactivate;
import org.osgi.service.component.annotations.Modified;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Registers the {@link PlatformSecureStorage} service for the configured backend, but only when that backend is
 * available on this host.
 * <p>
 * The service is registered by hand, because its registration depends on the configuration and on the host. Without
 * a configured and available backend, no service is registered, and secrets add-ons cannot start.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
@Component(immediate = true, service = PlatformSecureStorageManager.class, configurationPid = PlatformSecureStorageManager.CONFIGURATION_PID, //
        property = Constants.SERVICE_PID + "=" + PlatformSecureStorageManager.CONFIGURATION_PID)
@ConfigurableService(category = "system", label = "Secrets Platform Storage", description_uri = PlatformSecureStorageManager.CONFIG_URI)
public class PlatformSecureStorageManager {

    static final String CONFIGURATION_PID = "org.openhab.secrets.platform";
    static final String CONFIG_URI = "system:secretsplatform";
    static final String CONFIG_BACKEND = "backend";
    static final String CONFIG_ENCRYPTED_DIRECTORY = "encryptedCredentialsDirectory";
    static final String CONFIG_PKCS11_LIBRARY = "pkcs11Library";
    static final String CONFIG_PKCS11_SLOT_LIST_INDEX = "pkcs11SlotListIndex";
    static final String CONFIG_PKCS11_KEY_ALIAS = "pkcs11KeyAlias";
    static final String CONFIG_PKCS11_PIN_FILE = "pkcs11PinFile";
    static final String CONFIG_PKCS11_PIN_CREDENTIAL = "pkcs11PinCredential";
    static final String CONFIG_CNG_KEY_NAME = "cngKeyName";
    static final String BACKEND_PROPERTY = "backend";

    private final Logger logger = LoggerFactory.getLogger(PlatformSecureStorageManager.class);

    private final BundleContext bundleContext;
    private final Function<String, @Nullable String> environment;
    private final Path sealedDirectory;
    private final Pkcs11Backend.TokenOpener tokenOpener;
    private final BooleanSupplier tpmCanSealPin;
    private final CngProvider.Opener cngOpener;
    private final SecureEnclaveProvider.Opener secureEnclaveOpener;

    // DS does not run activate, modified and deactivate at the same time
    private volatile @Nullable ServiceRegistration<PlatformSecureStorage> registration;
    private volatile @Nullable PlatformBackend activeBackend;

    @Activate
    public PlatformSecureStorageManager(BundleContext bundleContext, Map<String, Object> config) {
        this(bundleContext, config, System::getenv, Path.of(OpenHAB.getUserDataFolder(), "secrets", "platform"),
                Pkcs11Token::open, () -> Pkcs11Pin.tpmCanSealPin(Path.of("/")), CngBackend::openPlatformProvider,
                SecureEnclaveBackend::openPlatformProvider);
    }

    PlatformSecureStorageManager(BundleContext bundleContext, Map<String, Object> config,
            Function<String, @Nullable String> environment, Path sealedDirectory, Pkcs11Backend.TokenOpener tokenOpener,
            BooleanSupplier tpmCanSealPin, CngProvider.Opener cngOpener,
            SecureEnclaveProvider.Opener secureEnclaveOpener) {
        this.bundleContext = bundleContext;
        this.environment = environment;
        this.sealedDirectory = sealedDirectory;
        this.tokenOpener = tokenOpener;
        this.tpmCanSealPin = tpmCanSealPin;
        this.cngOpener = cngOpener;
        this.secureEnclaveOpener = secureEnclaveOpener;
        apply(config);
    }

    @Modified
    protected void modified(Map<String, Object> config) {
        apply(config);
    }

    @Deactivate
    protected void deactivate() {
        unregister();
    }

    private void apply(Map<String, Object> config) {
        unregister();
        String backendId = stringValue(config.get(CONFIG_BACKEND));
        if (backendId == null) {
            logger.debug("No platform secure storage backend is configured");
            return;
        }
        PlatformBackend backend = createBackend(backendId, config);
        if (backend == null) {
            logger.warn("Unknown platform secure storage backend '{}'", backendId);
            return;
        }
        String unavailableReason = backend.getUnavailableReason();
        if (unavailableReason != null) {
            backend.close();
            logger.warn("Platform secure storage backend '{}' is not available: {}", backendId, unavailableReason);
            return;
        }
        Hashtable<String, Object> properties = new Hashtable<>();
        properties.put(BACKEND_PROPERTY, backendId);
        try {
            registration = bundleContext.registerService(PlatformSecureStorage.class, backend, properties);
        } catch (RuntimeException e) {
            backend.close();
            throw e;
        }
        activeBackend = backend;
        logger.debug("Registered platform secure storage with backend '{}'", backendId);
    }

    private @Nullable PlatformBackend createBackend(String backendId, Map<String, Object> config) {
        if (SystemdCredsBackend.ID.equals(backendId)) {
            return createSystemdCredsBackend(config);
        }
        if (Pkcs11Backend.ID.equals(backendId)) {
            String pinFile = stringValue(config.get(CONFIG_PKCS11_PIN_FILE));
            String pinCredential = stringValue(config.get(CONFIG_PKCS11_PIN_CREDENTIAL));
            SystemdCredsBackend credentials = createSystemdCredsBackend(config);
            return new Pkcs11Backend(stringValue(config.get(CONFIG_PKCS11_LIBRARY)),
                    stringValue(config.get(CONFIG_PKCS11_SLOT_LIST_INDEX)),
                    stringValue(config.get(CONFIG_PKCS11_KEY_ALIAS)),
                    () -> Pkcs11Pin.read(pinFile, pinCredential, credentials, tpmCanSealPin.getAsBoolean()),
                    sealedDirectory, tokenOpener);
        }
        if (CngBackend.ID.equals(backendId)) {
            return new CngBackend(stringValue(config.get(CONFIG_CNG_KEY_NAME)), sealedDirectory, cngOpener);
        }
        if (SecureEnclaveBackend.ID.equals(backendId)) {
            return new SecureEnclaveBackend(sealedDirectory, sealedDirectory.resolveSibling(SecureEnclaveBackend.ID),
                    secureEnclaveOpener);
        }
        return null;
    }

    private SystemdCredsBackend createSystemdCredsBackend(Map<String, Object> config) {
        String encryptedDirectory = stringValue(config.get(CONFIG_ENCRYPTED_DIRECTORY));
        return new SystemdCredsBackend(environment.apply(SystemdCredsBackend.CREDENTIALS_DIRECTORY_VARIABLE),
                encryptedDirectory != null ? Path.of(encryptedDirectory)
                        : SystemdCredsBackend.DEFAULT_ENCRYPTED_DIRECTORY);
    }

    private void unregister() {
        ServiceRegistration<PlatformSecureStorage> current = registration;
        registration = null;
        if (current != null) {
            try {
                current.unregister();
            } catch (IllegalStateException e) {
                // The framework unregisters the service itself when the bundle stops
                logger.debug("Platform secure storage service was already unregistered");
            }
        }
        PlatformBackend backend = activeBackend;
        activeBackend = null;
        if (backend != null) {
            backend.close();
        }
    }

    private static @Nullable String stringValue(@Nullable Object value) {
        if (value == null) {
            return null;
        }
        String trimmed = value.toString().trim();
        return trimmed.isEmpty() ? null : trimmed;
    }
}
