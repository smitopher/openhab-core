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

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.Hashtable;
import java.util.List;
import java.util.Map;
import java.util.function.BooleanSupplier;
import java.util.function.Function;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.openhab.core.OpenHAB;
import org.openhab.core.config.core.ConfigurableService;
import org.openhab.core.secrets.PlatformHardware;
import org.openhab.core.secrets.PlatformHardwareDetector;
import org.openhab.core.secrets.PlatformKeyException;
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
 * an available backend, no service is registered, and secrets add-ons cannot start.
 * <p>
 * Without a configured backend, or with the backend <code>{@value #BACKEND_AUTO}</code>, the manager detects the
 * hardware of the host, see {@link DetectedBackend}. It never detects <code>pkcs11</code>, which needs a library and a
 * PIN, or the <code>software</code> backend, which is not secure. Once a detected backend holds sealed values, the
 * manager records it and never detects another backend, because another backend cannot open those values.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
@Component(immediate = true, service = { PlatformSecureStorageManager.class,
        PlatformHardwareDetector.class }, configurationPid = PlatformSecureStorageManager.CONFIGURATION_PID, //
        property = Constants.SERVICE_PID + "=" + PlatformSecureStorageManager.CONFIGURATION_PID)
@ConfigurableService(category = "system", label = "Secrets Platform Storage", description_uri = PlatformSecureStorageManager.CONFIG_URI)
public class PlatformSecureStorageManager implements PlatformHardwareDetector {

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
    static final String CONFIG_SOFTWARE_CONFIRMATION = "softwareConfirmation";
    static final String BACKEND_PROPERTY = "backend";
    static final String BACKEND_AUTO = "auto";
    static final String DETECTED_DIRECTORY = "detected";
    static final String DETECTED_FILE = "backend";
    // The order matters only on a host where more than one of them works, which no supported host is
    static final List<String> DETECTED_BACKENDS = List.of(SystemdCredsBackend.ID, CngBackend.ID,
            SecureEnclaveBackend.ID);

    private final Logger logger = LoggerFactory.getLogger(PlatformSecureStorageManager.class);

    private final BundleContext bundleContext;
    private final Function<String, @Nullable String> environment;
    private final Path sealedDirectory;
    private final Pkcs11Backend.TokenOpener tokenOpener;
    private final BooleanSupplier tpmCanSealPin;
    private final BooleanSupplier systemdCredsCanBeSetUp;
    private final CngProvider.Opener cngOpener;
    private final SecureEnclaveProvider.Opener secureEnclaveOpener;

    private final HardwareDetector hardwareDetector;

    private volatile Map<String, Object> config = Map.of();
    // DS does not run activate, modified and deactivate at the same time
    private volatile @Nullable ServiceRegistration<PlatformSecureStorage> registration;
    private volatile @Nullable PlatformBackend activeBackend;

    @Activate
    public PlatformSecureStorageManager(BundleContext bundleContext, Map<String, Object> config) {
        this(bundleContext, config, System::getenv, Path.of(OpenHAB.getUserDataFolder(), "secrets", "platform"),
                Pkcs11Token::open, () -> Pkcs11Pin.tpmCanSealPin(Path.of("/")),
                () -> SystemdCredsBackend.canBeSetUp(Path.of("/")), CngBackend::openPlatformProvider,
                SecureEnclaveBackend::openPlatformProvider, new HardwareDetector(Path.of("/"),
                        String.valueOf(System.getProperty("os.name")), SmartCardReaders::list));
    }

    PlatformSecureStorageManager(BundleContext bundleContext, Map<String, Object> config,
            Function<String, @Nullable String> environment, Path sealedDirectory, Pkcs11Backend.TokenOpener tokenOpener,
            BooleanSupplier tpmCanSealPin, BooleanSupplier systemdCredsCanBeSetUp, CngProvider.Opener cngOpener,
            SecureEnclaveProvider.Opener secureEnclaveOpener, HardwareDetector hardwareDetector) {
        this.bundleContext = bundleContext;
        this.environment = environment;
        this.sealedDirectory = sealedDirectory;
        this.tokenOpener = tokenOpener;
        this.tpmCanSealPin = tpmCanSealPin;
        this.systemdCredsCanBeSetUp = systemdCredsCanBeSetUp;
        this.cngOpener = cngOpener;
        this.secureEnclaveOpener = secureEnclaveOpener;
        this.hardwareDetector = hardwareDetector;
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

    @Override
    public List<PlatformHardware> getHardware() {
        Map<String, Object> config = this.config;
        PlatformBackend backend = activeBackend;
        return hardwareDetector.detect(backend == null ? null : backend.getBackendId(),
                stringValue(config.get(CONFIG_BACKEND)), hasCredential(config),
                () -> probe(CngBackend.ID, config) == null, () -> probe(SecureEnclaveBackend.ID, config) == null);
    }

    private boolean hasCredential(Map<String, Object> config) {
        String directory = environment.apply(SystemdCredsBackend.CREDENTIALS_DIRECTORY_VARIABLE);
        // off Linux, there is no such directory and the path in the settings may be invalid
        return directory != null && !directory.isBlank()
                && SystemdCredsBackend.hasCredential(Path.of(directory), encryptedDirectory(config));
    }

    private static Path encryptedDirectory(Map<String, Object> config) {
        String directory = stringValue(config.get(CONFIG_ENCRYPTED_DIRECTORY));
        return directory != null ? Path.of(directory) : SystemdCredsBackend.DEFAULT_ENCRYPTED_DIRECTORY;
    }

    private void apply(Map<String, Object> config) {
        this.config = config;
        unregister();
        String backendId = stringValue(config.get(CONFIG_BACKEND));
        if (backendId == null || BACKEND_AUTO.equals(backendId)) {
            applyDetected(config);
            return;
        }
        PlatformBackend backend = createBackend(backendId, config);
        if (backend == null) {
            logger.warn("Unknown platform secure storage backend '{}'", backendId);
            return;
        }
        if (!moveSoftwareValues(backend)) {
            return;
        }
        String unavailableReason = backend.getUnavailableReason();
        if (unavailableReason != null) {
            backend.close();
            logger.warn("Platform secure storage backend '{}' is not available: {}", backendId, unavailableReason);
            return;
        }
        register(backendId, backend);
    }

    private void register(String backendId, PlatformBackend backend) {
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

    private void applyDetected(Map<String, Object> config) {
        Path detectedFile = sealedDirectory.resolveSibling(DETECTED_DIRECTORY).resolve(DETECTED_FILE);
        String recordedId;
        try {
            recordedId = readRecordedBackend(detectedFile);
        } catch (PlatformKeyException e) {
            logger.warn("Cannot read the recorded platform secure storage backend in {}: {}", detectedFile,
                    e.getMessage());
            return;
        }
        List<String> reasons = new ArrayList<>();
        for (String backendId : recordedId != null ? List.of(recordedId) : DETECTED_BACKENDS) {
            String reason = probe(backendId, config);
            if (reason == null) {
                PlatformBackend backend = createBackend(backendId, config);
                if (backend != null) {
                    boolean recorded = recordedId != null;
                    // also with a recorded backend: a software backend chosen later can leave a key behind
                    if (SoftwareBackend.hasKey(sealedDirectory.resolveSibling(SoftwareBackend.ID))) {
                        if (!moveSoftwareValues(backend)) {
                            return;
                        }
                        if (!recorded) {
                            try {
                                recordBackend(detectedFile, backendId);
                                recorded = true;
                            } catch (PlatformKeyException e) {
                                logger.warn("Cannot record the platform secure storage backend in {}: {}", detectedFile,
                                        e.getMessage());
                            }
                        }
                    }
                    register(backendId, new DetectedBackend(backend, id -> recordBackend(detectedFile, id), recorded));
                    return;
                }
            }
            reasons.add(backendId + ": " + reason);
        }
        if (recordedId != null) {
            logger.warn("The platform secure storage backend '{}' holds sealed values, but it is not available: {}."
                    + " openHAB does not switch to another backend, because another backend cannot open the values.",
                    recordedId, reasons.getFirst());
        } else {
            logger.debug("No hardware for the platform secure storage was found: {}", reasons);
        }
    }

    private static void recordBackend(Path detectedFile, String backendId) throws PlatformKeyException {
        PlatformFiles.write(detectedFile.getParent(), DETECTED_FILE, backendId.getBytes(StandardCharsets.US_ASCII));
    }

    /**
     * Moves the values of the software backend to a hardware backend, if a software key exists.
     *
     * @return <code>false</code> if the move failed. The backend is then closed. A read-only backend cannot take the
     *         values, so they stay with the software key, and the manager logs a warning and uses the backend.
     */
    private boolean moveSoftwareValues(PlatformBackend backend) {
        if (SoftwareBackend.ID.equals(backend.getBackendId())) {
            return true;
        }
        SoftwareMigration.Result result = SoftwareMigration.run(sealedDirectory,
                sealedDirectory.resolveSibling(SoftwareBackend.ID), backend);
        String failure = result.failure();
        if (failure != null) {
            backend.close();
            logger.warn("{}", failure);
            return false;
        }
        String warning = result.warning();
        if (warning != null) {
            logger.warn("{}", warning);
        }
        if (result.moved() > 0) {
            logger.info("Sealed {} values of the software backend again with the backend '{}', and deleted the"
                    + " software key", result.moved(), backend.getBackendId());
        }
        return true;
    }

    private static @Nullable String readRecordedBackend(Path detectedFile) throws PlatformKeyException {
        if (!Files.exists(detectedFile, LinkOption.NOFOLLOW_LINKS)) {
            return null;
        }
        String backendId = new String(PlatformFiles.read(detectedFile, 64), StandardCharsets.US_ASCII).trim();
        if (!DETECTED_BACKENDS.contains(backendId)) {
            throw new PlatformKeyException("The file names the unknown backend '" + backendId + "'");
        }
        return backendId;
    }

    /**
     * Checks whether the hardware of a backend exists, without creating a key or changing anything on the host.
     *
     * @return <code>null</code> if the hardware exists, otherwise the reason why not
     */
    private @Nullable String probe(String backendId, Map<String, Object> config) {
        if (SystemdCredsBackend.ID.equals(backendId)) {
            return createSystemdCredsBackend(config, systemdCredsCanBeSetUp.getAsBoolean()).getUnavailableReason();
        }
        try {
            if (CngBackend.ID.equals(backendId)) {
                try (CngProvider provider = cngOpener.open()) {
                    // Fails without a TPM
                    provider.getPlatformType();
                }
            } else if (SecureEnclaveBackend.ID.equals(backendId)) {
                secureEnclaveOpener.open();
            } else {
                return "the backend is never detected";
            }
            return null;
        } catch (GeneralSecurityException e) {
            return Pkcs11Backend.describe(e);
        }
    }

    private @Nullable PlatformBackend createBackend(String backendId, Map<String, Object> config) {
        if (SystemdCredsBackend.ID.equals(backendId)) {
            return createSystemdCredsBackend(config, systemdCredsCanBeSetUp.getAsBoolean());
        }
        if (Pkcs11Backend.ID.equals(backendId)) {
            String pinFile = stringValue(config.get(CONFIG_PKCS11_PIN_FILE));
            String pinCredential = stringValue(config.get(CONFIG_PKCS11_PIN_CREDENTIAL));
            SystemdCredsBackend credentials = createSystemdCredsBackend(config, false);
            return new Pkcs11Backend(stringValue(config.get(CONFIG_PKCS11_LIBRARY)),
                    stringValue(config.get(CONFIG_PKCS11_SLOT_LIST_INDEX)),
                    stringValue(config.get(CONFIG_PKCS11_KEY_ALIAS)),
                    () -> Pkcs11Pin.read(pinFile, pinCredential, credentials, tpmCanSealPin.getAsBoolean()),
                    sealedDirectory, tokenOpener);
        }
        if (CngBackend.ID.equals(backendId)) {
            return new CngBackend(stringValue(config.get(CONFIG_CNG_KEY_NAME)), sealedDirectory, cngOpener);
        }
        if (SoftwareBackend.ID.equals(backendId)) {
            return new SoftwareBackend(stringValue(config.get(CONFIG_SOFTWARE_CONFIRMATION)), sealedDirectory,
                    sealedDirectory.resolveSibling(SoftwareBackend.ID));
        }
        if (SecureEnclaveBackend.ID.equals(backendId)) {
            return new SecureEnclaveBackend(sealedDirectory, sealedDirectory.resolveSibling(SecureEnclaveBackend.ID),
                    secureEnclaveOpener);
        }
        return null;
    }

    private SystemdCredsBackend createSystemdCredsBackend(Map<String, Object> config, boolean canBeSetUp) {
        return new SystemdCredsBackend(environment.apply(SystemdCredsBackend.CREDENTIALS_DIRECTORY_VARIABLE),
                encryptedDirectory(config), canBeSetUp);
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
