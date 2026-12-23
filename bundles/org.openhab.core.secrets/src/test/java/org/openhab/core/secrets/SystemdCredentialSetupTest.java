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

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * Tests for {@link SystemdCredentialSetup}.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
public class SystemdCredentialSetupTest {

    private static final String KEY = "org.openhab.secrets.example";

    @ParameterizedTest
    @CsvSource({ "0::/system.slice/openhab.service,openhab", "0::/system.slice/openhab-test.service,openhab-test",
            "0::/user.slice/session-1.scope,openhab", "'',openhab" })
    public void namesTheServiceThatRunsOpenHAB(String controlGroup, String service) {
        String commands = SystemdCredentialSetup.getCommands(KEY, "secrets-example", controlGroup + "\n");

        assertTrue(commands.contains("/etc/systemd/system/" + service + ".service.d/secrets-example.conf\n"), commands);
        assertTrue(commands.endsWith("sudo systemctl restart " + service + "\n"), commands);
        assertTrue(commands.contains("sudo test -e /etc/credstore.openhab/" + KEY + " || "), commands);
        assertTrue(commands.contains("'[Service]\\nLoadCredentialEncrypted=" + KEY + ":/etc/credstore.openhab/" + KEY),
                commands);
    }

    @ParameterizedTest
    @ValueSource(strings = { "a b", "a;b", "$(id)", "../a", "a/b", "", "a'b", "-a" })
    public void refusesANameThatAShellInterprets(String name) {
        assertThrows(IllegalArgumentException.class, () -> SystemdCredentialSetup.getCommands(name, "secrets", ""));
        assertThrows(IllegalArgumentException.class, () -> SystemdCredentialSetup.getCommands(KEY, name, ""));
    }

    @ParameterizedTest
    @CsvSource({ "systemd-creds,false,true", "systemd-creds,true,false", "cng,true,false", "other,false,false" })
    public void onlyAReadOnlySystemdBackendNeedsCommands(String backend, boolean writable, boolean expected) {
        PlatformSecureStorage storage = mock(PlatformSecureStorage.class);
        when(storage.getBackendId()).thenReturn(backend);
        when(storage.isWritable()).thenReturn(writable);

        assertEquals(expected, SystemdCredentialSetup.getCommands(storage, KEY, "secrets-example") != null);
    }

    @Test
    public void keepsAKeyThatIsThereAlready() {
        String commands = SystemdCredentialSetup.getCommands(KEY, "secrets-example", "");
        assertFalse(commands.contains("rm "), commands);
        assertTrue(commands.lines().filter(line -> line.contains("systemd-creds encrypt"))
                .allMatch(line -> line.startsWith("sudo test -e ")), commands);
    }

    @Test
    public void asksForAValueInsteadOfCreatingOne() {
        PlatformSecureStorage storage = mock(PlatformSecureStorage.class);
        assertNull(SystemdCredentialSetup.getCommandsForValue(storage, KEY, "secrets-example", "secret_id"));

        when(storage.getBackendId()).thenReturn("systemd-creds");
        String commands = String
                .valueOf(SystemdCredentialSetup.getCommandsForValue(storage, KEY, "secrets-example", "secret_id"));
        assertTrue(commands.contains(" systemd-ask-password \"Enter the secret_id:\" | systemd-creds encrypt "),
                commands);
        // a second sudo in the pipe would take the terminal away from the question
        assertTrue(commands.startsWith("sudo sh -c '\n"), commands);
        assertEquals(1, commands.split("sudo ", -1).length - 1, commands);
        assertEquals(2, commands.split("'", -1).length - 1, commands);
        // without a sealed value, the service must stay as it is
        assertTrue(commands.indexOf("systemd-creds encrypt") < commands.indexOf("LoadCredentialEncrypted"), commands);
        assertTrue(commands.contains("\\nLoadCredentialEncrypted="), commands);
        assertTrue(commands.contains("--name=" + KEY + " - /etc/credstore.openhab/" + KEY + " &&\n"), commands);
        assertTrue(commands.contains(".service.d/secrets-example.conf &&\n"), commands);
        assertFalse(commands.contains("urandom"), commands);
        assertThrows(IllegalArgumentException.class,
                () -> SystemdCredentialSetup.getCommandsForValue(storage, KEY, "secrets-example", "a\"; id"));
    }
}
