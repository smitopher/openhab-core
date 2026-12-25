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

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.openhab.core.secrets.PlatformHardware;
import org.openhab.core.secrets.PlatformHardware.Missing;
import org.openhab.core.secrets.PlatformHardware.State;
import org.openhab.core.secrets.PlatformHardware.Type;

/**
 * Tests {@link HardwareDetector} with the files that Linux shows on different hosts.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
@DisabledOnOs(value = OS.WINDOWS, disabledReason = "The names of USB interfaces contain a colon")
class HardwareDetectorTest {

    private static final String TPM = "sys/class/tpmrm/tpmrm0";
    private static final String TPM_DEVICE = "dev/tpmrm0";
    private static final String PROGRAM = "usr/bin/systemd-creds";
    private static final String PCSCD = "run/pcscd/pcscd.comm";
    private static final PlatformHardware NO_TPM = new PlatformHardware(Type.TPM, State.NOT_FOUND, null, null);
    private static final PlatformHardware NO_TOKEN = new PlatformHardware(Type.USB_TOKEN, State.NOT_FOUND, null, null);

    private @TempDir @NonNullByDefault({}) Path root;

    @BeforeEach
    void runAsAService() throws IOException {
        file("proc/self/cgroup", "0::/system.slice/openhab.service\n");
    }

    private void file(String name, String content) throws IOException {
        Path file = root.resolve(name);
        Files.createDirectories(file.getParent());
        Files.writeString(file, content);
    }

    private void files(String... names) throws IOException {
        for (String name : names) {
            file(name, "");
        }
    }

    private void usb(String device, String vendor, String manufacturer, String product, String... classes)
            throws IOException {
        String folder = "sys/bus/usb/devices/" + device;
        for (Map.Entry<String, String> value : Map
                .of("idVendor", vendor, "manufacturer", manufacturer, "product", product).entrySet()) {
            file(folder + "/" + value.getKey(), value.getValue() + "\n");
        }
        for (int i = 0; i < classes.length; i++) {
            file(folder + ":1." + i + "/bInterfaceClass", classes[i] + "\n");
        }
    }

    private List<PlatformHardware> detect(@Nullable String active, @Nullable String configured, boolean credentials) {
        return new HardwareDetector(root, "Linux", () -> {
            throw new AssertionError("Linux needs no smart card service");
        }).detect(active, configured, credentials, () -> true, () -> true);
    }

    private PlatformHardware tpm(boolean credentials) {
        return detect(null, null, credentials).getFirst();
    }

    private PlatformHardware token() {
        return detect(null, null, false).getLast();
    }

    private static PlatformHardware tpm(State state, @Nullable Missing missing) {
        return new PlatformHardware(Type.TPM, state, null, missing);
    }

    private static PlatformHardware token(State state, @Nullable String name, @Nullable Missing missing) {
        return new PlatformHardware(Type.USB_TOKEN, state, name, missing);
    }

    @Test
    void findsNothingOnAHostWithoutHardware() {
        assertEquals(List.of(NO_TPM, NO_TOKEN), detect(null, null, false));
    }

    @Test
    void theTpmNeedsTheCommandsOfRootFirst() throws IOException {
        files(TPM, PROGRAM);
        assertEquals(tpm(State.NEEDS_SETUP, null), tpm(false));
        assertEquals(tpm(State.READY, null), tpm(true));
    }

    @Test
    void saysWhatTheTpmNeeds() throws IOException {
        files(TPM);
        assertEquals(tpm(State.NEEDS_SETUP, Missing.SYSTEMD_CREDS), tpm(false));
        files(PROGRAM);
        file("proc/self/cgroup", "0::/user.slice/user-1000.slice/session-3.scope\n");
        assertEquals(tpm(State.NEEDS_SETUP, Missing.SERVICE), tpm(false));
    }

    @Test
    void aContainerCannotUseTheTpmOfItsHost() throws IOException {
        file("proc/self/cgroup", "0::/\n");
        files(TPM, PROGRAM);
        for (String marker : new String[] { ".dockerenv", "run/.containerenv", "run/systemd/container" }) {
            files(marker);
            assertEquals(tpm(State.NOT_FOUND, Missing.CONTAINER), tpm(false), marker);
            files(TPM_DEVICE);
            assertEquals(tpm(State.NOT_FOUND, Missing.CONTAINER), tpm(false), marker + " with the device");
            Files.delete(root.resolve(TPM_DEVICE));
            Files.delete(root.resolve(marker));
        }
    }

    @Test
    void findsAYubiKeyThatNobodySetUp() throws IOException {
        files(PCSCD);
        usb("1-1", "8087", "Intel", "Hub", "09");
        usb("1-2", "1050", "Yubico", "YubiKey OTP+FIDO+CCID", "03", "03", "0b");
        assertEquals(token(State.NEEDS_SETUP, "YubiKey", null), token());
        assertEquals(token(State.READY, "YubiKey", null), detect("pkcs11", "pkcs11", false).getLast());
        assertEquals(token(State.NEEDS_SETUP, "YubiKey", Missing.SETTINGS), detect(null, "pkcs11", false).getLast());
    }

    @Test
    void ignoresAKeyWithoutASmartCardFunction() throws IOException {
        files(PCSCD);
        usb("1-2", "1050", "Yubico", "Security Key", "03");
        assertEquals(NO_TOKEN, token());
    }

    @Test
    void namesOtherDevicesAndPrefersAYubiKey() throws IOException {
        files(PCSCD);
        usb("1-1", "20a0", "Nitrokey", "Nitrokey 3", "0b");
        assertEquals(token(State.NEEDS_SETUP, "Nitrokey Nitrokey 3", null), token());
        usb("2-1.4", "1050", "Yubico", "YubiKey", "0b");
        assertEquals(token(State.NEEDS_SETUP, "YubiKey", null), token());
    }

    @Test
    void removesControlCharactersFromALongName() throws IOException {
        files(PCSCD);
        usb("1-1", "1234", "", "a\u0007\u202eb" + "x".repeat(100), "0b");
        assertEquals("ab" + "x".repeat(62), token().name());
        usb("1-1", "1234", "", "", "0b");
        assertEquals("USB", token().name());
        Files.write(root.resolve("sys/bus/usb/devices/1-1/product"), new byte[] { (byte) 0xff, 'k' });
        assertTrue(String.valueOf(token().name()).endsWith("k"));
    }

    @Test
    void saysThatTheSmartCardServiceIsMissing() throws IOException {
        usb("1-2", "1050", "Yubico", "YubiKey", "0b");
        assertEquals(token(State.NEEDS_SETUP, "YubiKey", Missing.PCSCD), token());
        files(".dockerenv");
        assertEquals(token(State.NEEDS_SETUP, "YubiKey", Missing.CONTAINER_PCSCD), token());
        files(PCSCD);
        assertEquals(token(State.NEEDS_SETUP, "YubiKey", null), token());
    }

    @Test
    void usesTheReadersOfWindowsAndMacOs() {
        List<String> readers = List.of("Windows Hello for Business 1", "Microsoft Virtual Smart Card 0", "ACS ACR39U 0",
                "Yubico YubiKey OTP+FIDO+CCID 0");
        HardwareDetector windows = new HardwareDetector(root, "Windows 11", () -> readers);
        assertEquals(List.of(tpm(State.READY, null), token(State.NEEDS_SETUP, "YubiKey", null)),
                windows.detect(null, null, false, () -> true, () -> false));
        assertEquals(tpm(State.NOT_FOUND, null), windows.detect(null, null, false, () -> false, () -> true).getFirst());
        assertEquals(NO_TOKEN, new HardwareDetector(root, "Windows 11", () -> readers.subList(0, 2))
                .detect(null, null, false, () -> true, () -> false).getLast());

        HardwareDetector mac = new HardwareDetector(root, "Mac OS X", () -> readers.subList(2, 3));
        assertEquals(
                List.of(new PlatformHardware(Type.SECURE_ENCLAVE, State.READY, null, null),
                        token(State.NEEDS_SETUP, "ACS ACR39U 0", null)),
                mac.detect(null, null, false, () -> false, () -> true));
    }

    @Test
    void splitsTheListOfReaders() {
        byte[] names = "Reader A\0Reader B\0\0".getBytes(StandardCharsets.US_ASCII);
        assertEquals(List.of("Reader A", "Reader B"), SmartCardReaders.parse(names, names.length));
        assertEquals(List.of(), SmartCardReaders.parse(new byte[1], 1));
        assertEquals(List.of("Reader A"), SmartCardReaders.parse(names, 9));
    }

    @Test
    void asksTheSmartCardServiceOfThisHost() {
        // there may be no reader, but the call must work or fail without an exception
        assertNotNull(SmartCardReaders.list());
    }
}
