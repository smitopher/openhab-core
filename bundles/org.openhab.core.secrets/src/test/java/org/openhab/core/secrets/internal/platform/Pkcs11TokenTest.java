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

import java.nio.file.Path;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.openhab.core.secrets.PlatformKeyException;

/**
 * Tests for the SunPKCS11 configuration of {@link Pkcs11Token}. The ECDH itself needs a token, so a manual test with
 * SoftHSM2 covers it.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
public class Pkcs11TokenTest {

    @Test
    public void configuresTheLibraryAndTheSlot() {
        String config = Pkcs11Token.providerConfig("/usr/lib/softhsm/libsofthsm2.so", 2);

        assertTrue(config.contains("library = \"/usr/lib/softhsm/libsofthsm2.so\"\n"), config);
        assertTrue(config.contains("slotListIndex = 2\n"), config);
    }

    @Test
    public void asksForReadableDerivedSecretKeys() {
        String config = Pkcs11Token.providerConfig("/usr/lib/softhsm/libsofthsm2.so", 0);

        // SoftHSM2 makes derived keys sensitive, and SunPKCS11 then cannot read the ECDH result
        assertTrue(config.contains(
                "attributes(*, CKO_SECRET_KEY, *) = {\n  CKA_SENSITIVE = false\n" + "  CKA_EXTRACTABLE = true\n}\n"),
                config);
        assertFalse(config.contains("CKO_PRIVATE_KEY"), config);
    }

    @Test
    public void namesTheCausesWhenTheLibraryGivesNoToken(@TempDir Path folder) {
        Path library = folder.resolve("missing.so");
        char[] pin = "123456".toCharArray();

        PlatformKeyException e = assertThrows(PlatformKeyException.class,
                () -> Pkcs11Token.open(library, 0, "key", pin));

        String message = String.valueOf(e.getMessage());
        assertTrue(message.contains(library.toString()), message);
        assertTrue(message.contains("plugged in"), message);
        assertTrue(message.contains("polkit"), message);
        assertFalse(message.contains("123456"), message);
    }
}
