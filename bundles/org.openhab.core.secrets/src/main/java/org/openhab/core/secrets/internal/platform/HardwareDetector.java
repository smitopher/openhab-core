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

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;
import java.util.function.BooleanSupplier;
import java.util.function.Supplier;
import java.util.stream.Stream;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.openhab.core.secrets.PlatformHardware;
import org.openhab.core.secrets.PlatformHardware.Missing;
import org.openhab.core.secrets.PlatformHardware.State;
import org.openhab.core.secrets.PlatformHardware.Type;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Finds the hardware of this host for the user interface. The {@link PlatformSecureStorageManager} decides on its own
 * which backend openHAB uses.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
class HardwareDetector {

    private static final String USB_DEVICES = "sys/bus/usb/devices";
    // CCID, the class of smart card readers and of security keys with a smart card function
    private static final String SMART_CARD_CLASS = "0b";
    private static final String YUBICO = "1050";
    private static final String YUBIKEY = "YubiKey";
    private static final int MAX_NAME_LENGTH = 64;

    private final Logger logger = LoggerFactory.getLogger(HardwareDetector.class);
    private final Path root;
    private final String os;
    private final Supplier<List<String>> smartCardReaders;

    /**
     * @param root the file system root, which tests replace
     * @param osName the name of the operating system
     * @param smartCardReaders the names of the smart card readers. Only for Windows and macOS.
     */
    HardwareDetector(Path root, String osName, Supplier<List<String>> smartCardReaders) {
        this.root = root;
        this.os = osName.toLowerCase(Locale.ROOT);
        this.smartCardReaders = smartCardReaders;
    }

    /**
     * Checks for the files of the common container runtimes.
     */
    static boolean isContainer(Path root) {
        return Stream.of("run/systemd/container", ".dockerenv", "run/.containerenv")
                .anyMatch(file -> Files.exists(root.resolve(file)));
    }

    /**
     * @param activeBackend the id of the backend that openHAB uses, or <code>null</code>
     * @param configuredBackend the id of the backend in the settings, or <code>null</code>
     * @param hasCredentials whether systemd gave a credential to openHAB that the TPM protects
     * @param cng whether the TPM works on Windows
     * @param secureEnclave whether the Secure Enclave works on macOS
     */
    List<PlatformHardware> detect(@Nullable String activeBackend, @Nullable String configuredBackend,
            boolean hasCredentials, BooleanSupplier cng, BooleanSupplier secureEnclave) {
        PlatformHardware token = detectToken(activeBackend, configuredBackend);
        if (isMac()) {
            return List.of(simple(Type.SECURE_ENCLAVE, secureEnclave.getAsBoolean()), token);
        }
        return List.of(isWindows() ? simple(Type.TPM, cng.getAsBoolean()) : detectLinuxTpm(hasCredentials), token);
    }

    private boolean isMac() {
        return os.startsWith("mac");
    }

    private boolean isWindows() {
        return os.startsWith("windows");
    }

    private static PlatformHardware simple(Type type, boolean ready) {
        return new PlatformHardware(type, ready ? State.READY : State.NOT_FOUND, null, null);
    }

    private PlatformHardware detectLinuxTpm(boolean hasCredentials) {
        if (hasCredentials) {
            return new PlatformHardware(Type.TPM, State.READY, null, null);
        }
        if (SystemdCredsBackend.canBeSetUp(root)) {
            return new PlatformHardware(Type.TPM, State.NEEDS_SETUP, null, null);
        }
        if (!SystemdCredsBackend.hasTpm(root)) {
            return new PlatformHardware(Type.TPM, State.NOT_FOUND, null, null);
        }
        if (isContainer(root)) {
            return new PlatformHardware(Type.TPM, State.NOT_FOUND, null, Missing.CONTAINER);
        }
        return new PlatformHardware(Type.TPM, State.NEEDS_SETUP, null,
                SystemdCredsBackend.hasProgram(root) ? Missing.SERVICE : Missing.SYSTEMD_CREDS);
    }

    private PlatformHardware detectToken(@Nullable String activeBackend, @Nullable String configuredBackend) {
        String name = isMac() || isWindows() ? findReader() : findUsbDevice();
        if (Pkcs11Backend.ID.equals(activeBackend)) {
            return new PlatformHardware(Type.USB_TOKEN, State.READY, name, null);
        }
        if (name == null) {
            return new PlatformHardware(Type.USB_TOKEN, State.NOT_FOUND, null, null);
        }
        Missing missing = null;
        if (!isMac() && !isWindows() && !Files.exists(root.resolve("run/pcscd/pcscd.comm"))) {
            missing = isContainer(root) ? Missing.CONTAINER_PCSCD : Missing.PCSCD;
        } else if (Pkcs11Backend.ID.equals(configuredBackend)) {
            missing = Missing.SETTINGS;
        }
        return new PlatformHardware(Type.USB_TOKEN, State.NEEDS_SETUP, name, missing);
    }

    private @Nullable String findReader() {
        return prefer(smartCardReaders.get().stream()
                // Windows shows its own sign-in and the virtual smart cards of a TPM as readers
                .filter(name -> !name.contains("Windows Hello") && !name.contains("Virtual"))
                .map(name -> name.contains("Yubi") ? YUBIKEY : clean(name)).toList());
    }

    /**
     * Reads the USB devices from sysfs, which needs neither access to the device nor a smart card service.
     */
    private @Nullable String findUsbDevice() {
        Path devices = root.resolve(USB_DEVICES);
        if (!Files.isDirectory(devices)) {
            return null;
        }
        try (Stream<Path> entries = Files.list(devices)) {
            // the interface 1-2:1.0 belongs to the device 1-2
            return prefer(entries.filter(entry -> SMART_CARD_CLASS.equals(read(entry.resolve("bInterfaceClass"))))
                    .map(entry -> String.valueOf(entry.getFileName())).map(name -> name.split(":", 2)[0]).sorted()
                    .distinct().map(name -> describe(devices.resolve(name))).toList());
        } catch (IOException e) {
            logger.debug("Cannot list the USB devices in {}: {}", devices, e.getMessage());
            return null;
        }
    }

    private static @Nullable String prefer(List<String> names) {
        return names.contains(YUBIKEY) ? YUBIKEY : names.isEmpty() ? null : names.getFirst();
    }

    private static String describe(Path device) {
        return YUBICO.equals(read(device.resolve("idVendor"))) ? YUBIKEY
                : clean(read(device.resolve("manufacturer")) + " " + read(device.resolve("product")));
    }

    private static String read(Path file) {
        try {
            // a device can send any bytes
            return new String(Files.readAllBytes(file), StandardCharsets.UTF_8).trim();
        } catch (IOException e) {
            return "";
        }
    }

    private static String clean(String name) {
        String printable = name.replaceAll("\\p{C}", "").trim();
        return printable.isEmpty() ? "USB" : printable.substring(0, Math.min(printable.length(), MAX_NAME_LENGTH));
    }
}
