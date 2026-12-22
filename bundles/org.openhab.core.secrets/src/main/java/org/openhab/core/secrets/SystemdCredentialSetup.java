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

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Writes the shell commands with which an administrator creates the key of a secrets add-on on a host where only root
 * can seal a value with the TPM, which is the case for the backend <code>systemd-creds</code>.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
public final class SystemdCredentialSetup {

    private static final String BACKEND = "systemd-creds";
    /**
     * The control group of a service ends with the name of its unit, for example
     * {@code 0::/system.slice/openhab.service}.
     */
    private static final Pattern SERVICE = Pattern.compile("/([A-Za-z0-9_.@-]+)\\.service$", Pattern.MULTILINE);
    private static final Path CONTROL_GROUP = Path.of("/proc/self/cgroup");
    private static final String DEFAULT_SERVICE = "openhab";
    // The names go into commands for root, so they must not contain a character that a shell or a path interprets
    private static final Pattern NAME = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._-]*");
    /**
     * The arguments are the name of the key, the name of the service and the name of the drop-in file. Every openHAB on
     * a host reads its key from the same folder, so the commands keep a key that is there already.
     */
    private static final String COMMANDS = """
            sudo mkdir -p /etc/credstore.openhab /etc/systemd/system/%2$s.service.d
            sudo test -e /etc/credstore.openhab/%1$s || head -c 32 /dev/urandom | sudo systemd-creds encrypt --with-key=tpm2 --name=%1$s - /etc/credstore.openhab/%1$s
            printf '[Service]\\nLoadCredentialEncrypted=%1$s:/etc/credstore.openhab/%1$s\\n' | sudo tee /etc/systemd/system/%2$s.service.d/%3$s.conf
            sudo systemctl daemon-reload
            sudo systemctl restart %2$s
            """;

    /**
     * The fourth argument is the name of the value. The terminal asks for the value, so that it is not in the history
     * of
     * the shell. A new value replaces the old one.
     * <p>
     * This is one command for root. A <code>sudo</code> in a pipe takes the terminal away from the question, which then
     * waits forever. The service gets the credential only after the value is sealed, because a service with a missing
     * credential does not start.
     */
    private static final String COMMANDS_FOR_VALUE = """
            sudo sh -c '
              mkdir -p /etc/credstore.openhab /etc/systemd/system/%2$s.service.d &&
              systemd-ask-password "Enter the %4$s:" | systemd-creds encrypt --with-key=tpm2 --name=%1$s - /etc/credstore.openhab/%1$s &&
              printf "[Service]\\nLoadCredentialEncrypted=%1$s:/etc/credstore.openhab/%1$s\\n" > /etc/systemd/system/%2$s.service.d/%3$s.conf &&
              systemctl daemon-reload &&
              systemctl restart %2$s
            '
            """;

    private static final Logger LOGGER = LoggerFactory.getLogger(SystemdCredentialSetup.class);

    private SystemdCredentialSetup() {
    }

    /**
     * Returns the commands that create a key of 32 random bytes and give it to the service that runs this openHAB.
     *
     * @param storage the platform secure storage
     * @param keyName the name under which the add-on loads the key from the storage
     * @param dropInName the name of the drop-in file for the service, without its extension. Each add-on uses its own.
     * @return the commands, or <code>null</code> if this storage does not need them
     * @throws IllegalArgumentException if a name contains a character other than letters, digits, dots, underscores and
     *             hyphens
     */
    public static @Nullable String getCommands(PlatformSecureStorage storage, String keyName, String dropInName) {
        return !storage.isWritable() && BACKEND.equals(storage.getBackendId())
                ? getCommands(keyName, dropInName, readControlGroup())
                : null;
    }

    /**
     * Returns the commands that ask for a value, for example a credential of a server, seal it and give it to the
     * service that runs this openHAB.
     *
     * @param storage the platform secure storage
     * @param keyName the name under which the add-on loads the value from the storage
     * @param dropInName the name of the drop-in file for the service, without its extension. Each value uses its own.
     * @param valueName the name of the value in the question to the user
     * @return the commands, or <code>null</code> if this storage does not need them
     * @throws IllegalArgumentException if a name contains a character other than letters, digits, dots, underscores and
     *             hyphens
     */
    public static @Nullable String getCommandsForValue(PlatformSecureStorage storage, String keyName, String dropInName,
            String valueName) {
        return !storage.isWritable() && BACKEND.equals(storage.getBackendId())
                ? format(COMMANDS_FOR_VALUE, keyName, dropInName, valueName, readControlGroup())
                : null;
    }

    static String getCommands(String keyName, String dropInName, String controlGroup) {
        return format(COMMANDS, keyName, dropInName, "key", controlGroup);
    }

    private static String format(String commands, String keyName, String dropInName, String valueName,
            String controlGroup) {
        if (!NAME.matcher(keyName).matches() || !NAME.matcher(dropInName).matches()
                || !NAME.matcher(valueName).matches()) {
            throw new IllegalArgumentException("The name of the key, of the drop-in file or of the value is not valid");
        }
        // a host can run a second openHAB as another service
        Matcher matcher = SERVICE.matcher(controlGroup);
        return commands.formatted(keyName, matcher.find() ? matcher.group(1) : DEFAULT_SERVICE, dropInName, valueName);
    }

    private static String readControlGroup() {
        try {
            return Files.readString(CONTROL_GROUP);
        } catch (IOException e) {
            LOGGER.debug("Cannot read the name of the service from {}", CONTROL_GROUP, e);
            return "";
        }
    }
}
