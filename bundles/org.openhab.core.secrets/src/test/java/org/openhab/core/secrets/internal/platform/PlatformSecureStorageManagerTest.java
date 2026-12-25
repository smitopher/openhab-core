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

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import java.io.IOException;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.Dictionary;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.ArgumentCaptor;
import org.openhab.core.secrets.PlatformHardware;
import org.openhab.core.secrets.PlatformKeyException;
import org.openhab.core.secrets.PlatformSecureStorage;
import org.osgi.framework.BundleContext;
import org.osgi.framework.ServiceRegistration;

/**
 * Tests for {@link PlatformSecureStorageManager}.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
public class PlatformSecureStorageManagerTest {

    private static final Map<String, Object> SYSTEMD_CREDS = Map.of(PlatformSecureStorageManager.CONFIG_BACKEND,
            SystemdCredsBackend.ID);

    private @TempDir @NonNullByDefault({}) Path tempDir;
    private final BundleContext bundleContext = mock(BundleContext.class);
    @SuppressWarnings("unchecked")
    private final ServiceRegistration<PlatformSecureStorage> registration = mock(ServiceRegistration.class);
    private @Nullable String credentialsDirectory;
    private final SoftwareTokenKey token = new SoftwareTokenKey("secp256r1");
    private final List<String> pins = new ArrayList<>();
    private boolean tpmCanSealPin;
    private boolean systemdCredsCanBeSetUp;
    private final FakeCngProvider cngProvider = new FakeCngProvider();
    private final FakeSecureEnclaveProvider secureEnclaveProvider = new FakeSecureEnclaveProvider();

    @BeforeEach
    public void setUp() throws IOException {
        credentialsDirectory = Files.createDirectory(tempDir.resolve("credentials")).toString();
        when(bundleContext.registerService(eq(PlatformSecureStorage.class), any(PlatformSecureStorage.class), any()))
                .thenReturn(registration);
    }

    private HardwareDetector hardwareDetector() {
        return new HardwareDetector(tempDir, "Windows 11", () -> List.of("Yubico YubiKey CCID 0"));
    }

    private PlatformSecureStorageManager createManager(Map<String, Object> config) {
        return new PlatformSecureStorageManager(bundleContext, config,
                variable -> SystemdCredsBackend.CREDENTIALS_DIRECTORY_VARIABLE.equals(variable) ? credentialsDirectory
                        : null,
                tempDir.resolve("platform"), (library, slotListIndex, keyAlias, pin) -> {
                    pins.add(new String(pin));
                    return token;
                }, () -> tpmCanSealPin, () -> systemdCredsCanBeSetUp, cngProvider::open, secureEnclaveProvider::open,
                hardwareDetector());
    }

    private Map<String, Object> pkcs11Config() throws IOException {
        return Map.of(PlatformSecureStorageManager.CONFIG_BACKEND, Pkcs11Backend.ID,
                PlatformSecureStorageManager.CONFIG_PKCS11_LIBRARY,
                Files.writeString(tempDir.resolve("libykcs11.so"), "").toString(),
                PlatformSecureStorageManager.CONFIG_PKCS11_SLOT_LIST_INDEX, new BigDecimal(0),
                PlatformSecureStorageManager.CONFIG_PKCS11_KEY_ALIAS, "key",
                PlatformSecureStorageManager.CONFIG_PKCS11_PIN_FILE, pinFile().toString());
    }

    /**
     * Writes a PIN file that only the owner can read, because the backend refuses a PIN file that every user can read.
     */
    private Path pinFile() throws IOException {
        Path file = Files.writeString(tempDir.resolve("pin"), "123456");
        if (Files.getFileStore(file).supportsFileAttributeView(PosixFileAttributeView.class)) {
            Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-------"));
        }
        return file;
    }

    @Test
    @SuppressWarnings("unchecked")
    public void registersAvailableBackend() {
        createManager(SYSTEMD_CREDS);

        ArgumentCaptor<PlatformSecureStorage> storage = ArgumentCaptor.forClass(PlatformSecureStorage.class);
        ArgumentCaptor<Dictionary<String, ?>> properties = ArgumentCaptor.forClass(Dictionary.class);
        verify(bundleContext).registerService(eq(PlatformSecureStorage.class), storage.capture(), properties.capture());
        assertEquals(SystemdCredsBackend.ID, storage.getValue().getBackendId());
        assertEquals(SystemdCredsBackend.ID, properties.getValue().get(PlatformSecureStorageManager.BACKEND_PROPERTY));
    }

    @Test
    public void registersNothingForAnUnknownBackend() {
        createManager(Map.of(PlatformSecureStorageManager.CONFIG_BACKEND, "plaintext-file"));

        verify(bundleContext, never()).registerService(eq(PlatformSecureStorage.class),
                any(PlatformSecureStorage.class), any());
    }

    @Test
    public void registersNothingWhenBackendIsUnavailable() {
        credentialsDirectory = null;

        createManager(SYSTEMD_CREDS);

        verify(bundleContext, never()).registerService(eq(PlatformSecureStorage.class),
                any(PlatformSecureStorage.class), any());
    }

    @Test
    public void detectsATpmForWhichTheServiceHasNoCredentialYet() throws Exception {
        credentialsDirectory = null;
        systemdCredsCanBeSetUp = true;

        createManager(Map.of());

        PlatformSecureStorage storage = registeredStorage();
        assertEquals(SystemdCredsBackend.ID, storage.getBackendId());
        assertFalse(storage.isWritable());
        assertTrue(storage.load("org.openhab.secrets.openbao").isEmpty());
    }

    private Path detectedFile() {
        return tempDir.resolve(PlatformSecureStorageManager.DETECTED_DIRECTORY)
                .resolve(PlatformSecureStorageManager.DETECTED_FILE);
    }

    private PlatformSecureStorage registeredStorage() {
        ArgumentCaptor<PlatformSecureStorage> storage = ArgumentCaptor.forClass(PlatformSecureStorage.class);
        verify(bundleContext).registerService(eq(PlatformSecureStorage.class), storage.capture(), any());
        return storage.getValue();
    }

    private void verifyNothingRegistered() {
        verify(bundleContext, never()).registerService(eq(PlatformSecureStorage.class),
                any(PlatformSecureStorage.class), any());
    }

    @Test
    public void detectsTheHardwareWithoutCreatingAKeyAndRecordsItOnceAValueIsSealed() throws Exception {
        credentialsDirectory = null;

        createManager(Map.of());

        PlatformSecureStorage storage = registeredStorage();
        assertEquals(CngBackend.ID, storage.getBackendId());
        assertTrue(cngProvider.createdKeys.isEmpty());
        assertFalse(Files.exists(detectedFile()));

        assertTrue(storage.load("org.openhab.secrets.openbao").isEmpty());
        assertFalse(Files.exists(detectedFile()));

        storage.store("org.openhab.secrets.openbao", "s3cr3t".getBytes(StandardCharsets.UTF_8));

        assertEquals(1, cngProvider.createdKeys.size());
        assertEquals(CngBackend.ID, Files.readString(detectedFile()));
    }

    @Test
    public void detectsTheSecureEnclaveWithTheAutomaticSetting() {
        credentialsDirectory = null;
        cngProvider.openFailure = new GeneralSecurityException("not Windows");

        createManager(Map.of(PlatformSecureStorageManager.CONFIG_BACKEND, PlatformSecureStorageManager.BACKEND_AUTO));

        assertEquals(SecureEnclaveBackend.ID, registeredStorage().getBackendId());
        assertEquals(0, secureEnclaveProvider.createdKeys);
    }

    @Test
    public void detectsSystemdCredsFirst() {
        createManager(Map.of());

        assertEquals(SystemdCredsBackend.ID, registeredStorage().getBackendId());
    }

    @Test
    public void detectsNothingWithoutHardware() {
        credentialsDirectory = null;
        cngProvider.openFailure = new GeneralSecurityException("not Windows");
        secureEnclaveProvider.openFailure = new GeneralSecurityException("not macOS");

        createManager(Map.of());

        verifyNothingRegistered();
    }

    @Test
    public void usesOnlyTheRecordedBackend() throws IOException {
        Files.createDirectories(detectedFile().getParent());
        Files.writeString(detectedFile(), CngBackend.ID);

        createManager(Map.of());

        assertEquals(CngBackend.ID, registeredStorage().getBackendId());
    }

    @Test
    public void neverSwitchesFromAnUnavailableRecordedBackend() throws IOException {
        Files.createDirectories(detectedFile().getParent());
        Files.writeString(detectedFile(), SecureEnclaveBackend.ID);
        secureEnclaveProvider.openFailure = new GeneralSecurityException("not macOS");

        createManager(Map.of());

        verifyNothingRegistered();
    }

    @Test
    public void detectsNothingWithADamagedRecord() throws IOException {
        Files.createDirectories(detectedFile().getParent());
        Files.writeString(detectedFile(), SoftwareBackend.ID);

        createManager(Map.of());

        verifyNothingRegistered();
    }

    @Test
    public void movesTheValuesOfTheSoftwareBackendToTheConfiguredHardware() throws Exception {
        SoftwareBackend software = new SoftwareBackend(SoftwareBackend.CONFIRMATION_WORD, tempDir.resolve("platform"),
                tempDir.resolve(SoftwareBackend.ID));
        assertNull(software.getUnavailableReason());
        software.store("org.openhab.secrets.openbao", "s3cr3t".getBytes(StandardCharsets.UTF_8));
        software.close();

        createManager(Map.of(PlatformSecureStorageManager.CONFIG_BACKEND, SecureEnclaveBackend.ID));

        PlatformSecureStorage storage = registeredStorage();
        assertEquals(SecureEnclaveBackend.ID, storage.getBackendId());
        assertEquals("s3cr3t",
                new String(storage.load("org.openhab.secrets.openbao").orElseThrow(), StandardCharsets.UTF_8));
        assertFalse(Files.exists(tempDir.resolve(SoftwareBackend.ID)));
    }

    @Test
    public void movesTheValuesOfTheSoftwareBackendToDetectedHardwareAndRecordsIt() throws Exception {
        credentialsDirectory = null;
        SoftwareBackend software = new SoftwareBackend(SoftwareBackend.CONFIRMATION_WORD, tempDir.resolve("platform"),
                tempDir.resolve(SoftwareBackend.ID));
        assertNull(software.getUnavailableReason());
        software.store("org.openhab.secrets.openbao", "s3cr3t".getBytes(StandardCharsets.UTF_8));
        software.close();

        createManager(Map.of());

        PlatformSecureStorage storage = registeredStorage();
        assertEquals(CngBackend.ID, storage.getBackendId());
        assertEquals(CngBackend.ID, Files.readString(detectedFile()));
        assertEquals("s3cr3t",
                new String(storage.load("org.openhab.secrets.openbao").orElseThrow(), StandardCharsets.UTF_8));
    }

    private void storeWithSoftware() throws PlatformKeyException {
        SoftwareBackend software = new SoftwareBackend(SoftwareBackend.CONFIRMATION_WORD, tempDir.resolve("platform"),
                tempDir.resolve(SoftwareBackend.ID));
        assertNull(software.getUnavailableReason());
        software.store("org.openhab.secrets.openbao", "s3cr3t".getBytes(StandardCharsets.UTF_8));
        software.close();
    }

    @Test
    public void usesAConfiguredReadOnlyBackendAndLeavesTheSoftwareValues() throws Exception {
        storeWithSoftware();

        createManager(SYSTEMD_CREDS);

        assertEquals(SystemdCredsBackend.ID, registeredStorage().getBackendId());
        assertTrue(Files.exists(tempDir.resolve(SoftwareBackend.ID).resolve(SoftwareBackend.KEY_FILE_NAME)));
        assertTrue(Files.exists(tempDir.resolve("platform").resolve("org.openhab.secrets.openbao")));
    }

    @Test
    public void usesADetectedReadOnlyBackendAndLeavesTheSoftwareValues() throws Exception {
        Files.createDirectories(detectedFile().getParent());
        Files.writeString(detectedFile(), SystemdCredsBackend.ID);
        storeWithSoftware();

        createManager(Map.of());

        assertEquals(SystemdCredsBackend.ID, registeredStorage().getBackendId());
        assertTrue(Files.exists(tempDir.resolve(SoftwareBackend.ID).resolve(SoftwareBackend.KEY_FILE_NAME)));
    }

    @Test
    public void movesTheValuesOfTheSoftwareBackendToARecordedBackend() throws Exception {
        credentialsDirectory = null;
        Files.createDirectories(detectedFile().getParent());
        Files.writeString(detectedFile(), SecureEnclaveBackend.ID);
        storeWithSoftware();

        createManager(Map.of());

        PlatformSecureStorage storage = registeredStorage();
        assertEquals(SecureEnclaveBackend.ID, storage.getBackendId());
        assertEquals("s3cr3t",
                new String(storage.load("org.openhab.secrets.openbao").orElseThrow(), StandardCharsets.UTF_8));
        assertFalse(Files.exists(tempDir.resolve(SoftwareBackend.ID)));
    }

    @Test
    public void unregistersOnChangeAndDeactivation() {
        PlatformSecureStorageManager manager = createManager(SYSTEMD_CREDS);

        manager.modified(Map.of(PlatformSecureStorageManager.CONFIG_BACKEND, "plaintext-file"));

        verify(registration).unregister();

        manager.modified(SYSTEMD_CREDS);
        manager.deactivate();

        verify(registration, times(2)).unregister();
        verify(bundleContext, times(2)).registerService(eq(PlatformSecureStorage.class),
                any(PlatformSecureStorage.class), any());
    }

    @Test
    public void toleratesServiceThatIsAlreadyUnregistered() {
        PlatformSecureStorageManager manager = createManager(SYSTEMD_CREDS);
        doThrow(new IllegalStateException()).when(registration).unregister();

        assertDoesNotThrow(manager::deactivate);
    }

    @Test
    public void registersPkcs11BackendAndClosesItOnDeactivation() throws IOException {
        PlatformSecureStorageManager manager = createManager(pkcs11Config());

        ArgumentCaptor<PlatformSecureStorage> storage = ArgumentCaptor.forClass(PlatformSecureStorage.class);
        verify(bundleContext).registerService(eq(PlatformSecureStorage.class), storage.capture(), any());
        assertEquals(Pkcs11Backend.ID, storage.getValue().getBackendId());

        manager.deactivate();

        verify(registration).unregister();
        assertTrue(token.closed);
    }

    @Test
    public void closesPkcs11BackendWhenRegistrationFails() throws IOException {
        when(bundleContext.registerService(eq(PlatformSecureStorage.class), any(PlatformSecureStorage.class), any()))
                .thenThrow(new IllegalStateException("The bundle is stopping"));
        Map<String, Object> config = pkcs11Config();

        assertThrows(IllegalStateException.class, () -> createManager(config));

        assertTrue(token.closed);
    }

    @Test
    public void readsPkcs11PinFromTpmCredentialOnHostWithTpm() throws IOException {
        tpmCanSealPin = true;
        Path encryptedDirectory = Files.createDirectory(tempDir.resolve("credstore.openhab"));
        Files.writeString(encryptedDirectory.resolve("pkcs11-pin"),
                SystemdCredsBackendTest.encryptedCredential(SystemdCredsBackendTest.BY_TPM2_HMAC));
        Files.writeString(Path.of(String.valueOf(credentialsDirectory)).resolve("pkcs11-pin"), "654321\n");
        Map<String, Object> config = new HashMap<>(pkcs11Config());
        config.remove(PlatformSecureStorageManager.CONFIG_PKCS11_PIN_FILE);
        config.put(PlatformSecureStorageManager.CONFIG_PKCS11_PIN_CREDENTIAL, "pkcs11-pin");
        config.put(PlatformSecureStorageManager.CONFIG_ENCRYPTED_DIRECTORY, encryptedDirectory.toString());

        createManager(config);

        assertEquals(List.of("654321"), pins);
        verify(bundleContext).registerService(eq(PlatformSecureStorage.class), any(PlatformSecureStorage.class), any());
    }

    @Test
    public void registersNothingForPkcs11PinFileOnHostWithTpm() throws IOException {
        tpmCanSealPin = true;

        createManager(pkcs11Config());

        assertTrue(pins.isEmpty());
        verify(bundleContext, never()).registerService(eq(PlatformSecureStorage.class),
                any(PlatformSecureStorage.class), any());
    }

    @Test
    public void registersNothingWhenPkcs11IsNotConfigured() {
        createManager(Map.of(PlatformSecureStorageManager.CONFIG_BACKEND, Pkcs11Backend.ID));

        verify(bundleContext, never()).registerService(eq(PlatformSecureStorage.class),
                any(PlatformSecureStorage.class), any());
    }

    @Test
    public void registersCngBackendWithTheConfiguredKeyName() {
        PlatformSecureStorageManager manager = createManager(Map.of(PlatformSecureStorageManager.CONFIG_BACKEND,
                CngBackend.ID, PlatformSecureStorageManager.CONFIG_CNG_KEY_NAME, "openHAB test"));

        ArgumentCaptor<PlatformSecureStorage> storage = ArgumentCaptor.forClass(PlatformSecureStorage.class);
        verify(bundleContext).registerService(eq(PlatformSecureStorage.class), storage.capture(), any());
        assertEquals(CngBackend.ID, storage.getValue().getBackendId());
        assertEquals(List.of("openHAB test"), cngProvider.createdKeys);

        manager.deactivate();

        assertTrue(cngProvider.closed);
    }

    @Test
    public void registersNothingForASoftwareCngKey() {
        cngProvider.implementationType = CngProvider.IMPL_SOFTWARE_FLAG;

        createManager(Map.of(PlatformSecureStorageManager.CONFIG_BACKEND, CngBackend.ID));

        verify(bundleContext, never()).registerService(eq(PlatformSecureStorage.class),
                any(PlatformSecureStorage.class), any());
    }

    @Test
    public void registersTheSoftwareBackendOnlyWithTheConfirmationWord() {
        createManager(Map.of(PlatformSecureStorageManager.CONFIG_BACKEND, SoftwareBackend.ID));

        verify(bundleContext, never()).registerService(eq(PlatformSecureStorage.class),
                any(PlatformSecureStorage.class), any());

        PlatformSecureStorageManager manager = createManager(
                Map.of(PlatformSecureStorageManager.CONFIG_BACKEND, SoftwareBackend.ID,
                        PlatformSecureStorageManager.CONFIG_SOFTWARE_CONFIRMATION, SoftwareBackend.CONFIRMATION_WORD));

        ArgumentCaptor<PlatformSecureStorage> storage = ArgumentCaptor.forClass(PlatformSecureStorage.class);
        verify(bundleContext).registerService(eq(PlatformSecureStorage.class), storage.capture(), any());
        assertEquals(SoftwareBackend.ID, storage.getValue().getBackendId());
        assertTrue(Files.isRegularFile(tempDir.resolve(SoftwareBackend.ID).resolve(SoftwareBackend.KEY_FILE_NAME)));

        manager.deactivate();
    }

    @Test
    public void registersSecureEnclaveBackendWithTheKeyFileNextToTheSealedValues() {
        PlatformSecureStorageManager manager = createManager(
                Map.of(PlatformSecureStorageManager.CONFIG_BACKEND, SecureEnclaveBackend.ID));

        ArgumentCaptor<PlatformSecureStorage> storage = ArgumentCaptor.forClass(PlatformSecureStorage.class);
        verify(bundleContext).registerService(eq(PlatformSecureStorage.class), storage.capture(), any());
        assertEquals(SecureEnclaveBackend.ID, storage.getValue().getBackendId());
        assertTrue(Files
                .isRegularFile(tempDir.resolve(SecureEnclaveBackend.ID).resolve(SecureEnclaveBackend.KEY_FILE_NAME)));

        manager.deactivate();

        assertTrue(secureEnclaveProvider.handedOut.get(0).closed);
    }

    @Test
    @DisabledOnOs(OS.MAC)
    public void registersNothingForSecureEnclaveOffMacOs() {
        new PlatformSecureStorageManager(bundleContext,
                Map.of(PlatformSecureStorageManager.CONFIG_BACKEND, SecureEnclaveBackend.ID), variable -> null,
                tempDir.resolve("platform"), (library, slotListIndex, keyAlias, pin) -> token, () -> false, () -> false,
                CngBackend::openPlatformProvider, SecureEnclaveBackend::openPlatformProvider, hardwareDetector());

        verify(bundleContext, never()).registerService(eq(PlatformSecureStorage.class),
                any(PlatformSecureStorage.class), any());
    }

    @Test
    @DisabledOnOs(OS.WINDOWS)
    public void registersNothingForCngOffWindows() {
        new PlatformSecureStorageManager(bundleContext,
                Map.of(PlatformSecureStorageManager.CONFIG_BACKEND, CngBackend.ID), variable -> null,
                tempDir.resolve("platform"), (library, slotListIndex, keyAlias, pin) -> token, () -> false, () -> false,
                CngBackend::openPlatformProvider, SecureEnclaveBackend::openPlatformProvider, hardwareDetector());

        verify(bundleContext, never()).registerService(eq(PlatformSecureStorage.class),
                any(PlatformSecureStorage.class), any());
    }

    @Test
    public void reportsTheHardwareAlsoIfTheSettingsDoNotUseIt() {
        PlatformSecureStorageManager manager = createManager(
                Map.of(PlatformSecureStorageManager.CONFIG_BACKEND, Pkcs11Backend.ID));

        assertEquals(List.of(new PlatformHardware(PlatformHardware.Type.TPM, PlatformHardware.State.READY, null, null),
                new PlatformHardware(PlatformHardware.Type.USB_TOKEN, PlatformHardware.State.NEEDS_SETUP, "YubiKey",
                        PlatformHardware.Missing.SETTINGS)),
                manager.getHardware());

        manager.modified(Map.of());

        assertNull(manager.getHardware().getLast().missing());
    }
}
