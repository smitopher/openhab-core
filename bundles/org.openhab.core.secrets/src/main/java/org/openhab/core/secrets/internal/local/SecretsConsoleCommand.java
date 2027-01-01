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
package org.openhab.core.secrets.internal.local;

import java.io.IOException;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.stream.Collectors;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.openhab.core.io.console.Console;
import org.openhab.core.io.console.extensions.AbstractConsoleCommandExtension;
import org.openhab.core.io.console.extensions.ConsoleCommandExtension;
import org.openhab.core.secrets.EncryptionKeyException;
import org.openhab.core.secrets.EncryptionKeyException.Reason;
import org.openhab.core.secrets.EncryptionKeyState;
import org.openhab.core.secrets.SecretProviderException;
import org.openhab.core.secrets.SecretService;
import org.openhab.core.secrets.SecretShape;
import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Reference;

/**
 * The console command <code>openhab:secrets</code>. It manages the key of the built-in encryption, and it encrypts
 * values
 * with the default encryption provider. No command decrypts a value.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
@Component(service = ConsoleCommandExtension.class)
public class SecretsConsoleCommand extends AbstractConsoleCommandExtension {

    static final String STATUS = "status";
    static final String ENCRYPT = "encrypt";
    static final String RECOVERY = "recovery";
    static final String RESTORE = "restore";
    static final String RESET = "reset";
    static final String REPLACE_WORD = "REPLACE";
    static final String RESET_WORD = "RESET";

    private static final Character MASK = '*';

    private final SecretService secretService;
    private final LocalKeyManager manager;

    @Activate
    public SecretsConsoleCommand(final @Reference SecretService secretService,
            final @Reference LocalKeyManager manager) {
        super("secrets", "Encrypt values for the configuration, and manage the key of this host.");
        this.secretService = secretService;
        this.manager = manager;
    }

    @Override
    public List<String> getUsages() {
        return List.of(buildCommandUsage(STATUS, "shows the state of the key, and what to do next"), buildCommandUsage(
                ENCRYPT + " <UID> <parameter>",
                "asks for a value and prints an ${ENCRYPTED:} value for this parameter of this Thing or channel"),
                buildCommandUsage(RECOVERY, "shows the recovery key once"),
                buildCommandUsage(RESTORE, "asks for a recovery key and uses it on this host"),
                buildCommandUsage(RESET, "makes a new key, when the recovery key is lost"));
    }

    @Override
    public void execute(String[] args, Console console) {
        String subcommand = args.length > 0 ? args[0] : "";
        int expected = ENCRYPT.equals(subcommand) ? 3 : 1;
        if (args.length != expected || !List.of(STATUS, ENCRYPT, RECOVERY, RESTORE, RESET).contains(subcommand)) {
            printUsage(console);
            return;
        }
        try {
            switch (subcommand) {
                case STATUS -> status(console);
                case ENCRYPT -> encrypt(args[1], args[2], console);
                case RECOVERY -> recovery(console);
                case RESTORE -> restore(console);
                default -> reset(console);
            }
        } catch (UnsupportedOperationException e) {
            console.println("This console cannot read hidden input. Use the Karaf console.");
        } catch (EncryptionKeyException | SecretProviderException | IOException e) {
            console.println(String.valueOf(e.getMessage()));
        }
    }

    private void status(Console console) {
        Map<String, Set<SecretShape>> leased = secretService.getLeasedSecretShapes();
        new TreeMap<>(secretService.getSecretShapes()).forEach((provider, shapes) -> {
            Set<SecretShape> leasedShapes = leased.getOrDefault(provider, Set.of());
            console.println("Secrets store: " + provider + ", shapes: " + ids(shapes)
                    + (leasedShapes.isEmpty() ? "" : ", with a lease: " + ids(leasedShapes)));
        });
        EncryptionKeyState state = manager.getKeyState();
        console.println("Master password: " + state.protection());
        if (state.warning() != null) {
            console.println(String.valueOf(state.warning()));
        }
        if (state.problem() != null) {
            console.println("This host cannot open its key: " + state.problem());
        } else if (state.keyId() != null) {
            console.println("Key: " + state.keyId());
            console.println(state.recoveryKeyShown() ? "Recovery key: already shown"
                    : "Recovery key: not shown yet. Run 'openhab:secrets " + RECOVERY + "' and keep the key offline.");
            if (state.exposed()) {
                console.println("An older copy of userdata can still open this key, because a file in it had the master"
                        + " password before. Run 'openhab:secrets " + RESET
                        + "' to make a new key, and give your devices new"
                        + " passwords, because the copy also opens the old ones.");
            }
        } else {
            console.println(state.writable()
                    ? "Key: none. The first 'openhab:secrets " + ENCRYPT + "' creates it. If your configuration already"
                            + " has encrypted values, run 'openhab:secrets " + RESTORE + "' instead."
                    : "Key: none.");
        }
        if (state.setupCommand() != null) {
            console.println("An administrator of this host must run these commands, which restart openHAB:");
            console.println(String.valueOf(state.setupCommand()));
        }
    }

    private void encrypt(String uid, String parameter, Console console) throws SecretProviderException, IOException {
        String value = console.readLine("Value: ", MASK);
        if (value.isEmpty()) {
            console.println("The value is empty, so nothing was encrypted.");
            return;
        }
        // asks twice, because a typing error in a hidden value is not visible
        if (!value.equals(console.readLine("Value again: ", MASK))) {
            console.println("The two values differ, so nothing was encrypted.");
            return;
        }
        char[] plaintext = value.toCharArray();
        try {
            Optional<String> provider = secretService.getDefaultEncryptionProviderId();
            console.println(
                    secretService.encrypt(provider.isPresent() ? provider.get() : LocalEncryptionProvider.PROVIDER_ID,
                            plaintext, uid + "/" + parameter));
        } finally {
            Arrays.fill(plaintext, '\0');
        }
        console.println("It works only for the parameter '" + parameter + "' of '" + uid + "'.");
    }

    private void recovery(Console console) throws EncryptionKeyException {
        char[] recoveryKey = manager.takeRecoveryKey();
        console.println("Recovery key of the key " + manager.getKeyState().keyId() + ":");
        console.println("");
        console.println("    " + new String(recoveryKey));
        console.println("");
        Arrays.fill(recoveryKey, '\0');
        console.println(
                "Write it down now and keep it offline. This command does not show it again. Anyone with this key"
                        + " and your configuration can read every encrypted value. Without it, the values are lost when this host"
                        + " fails.");
    }

    private void restore(Console console) throws EncryptionKeyException, IOException {
        EncryptionKeyState before = manager.getKeyState();
        // without this check, the console asks for the recovery key in vain
        char[] recoveryKey = before.writable() ? console.readLine("Recovery key: ", MASK).toCharArray() : new char[0];
        try {
            try {
                manager.restoreKey(recoveryKey, false);
            } catch (EncryptionKeyException e) {
                if (e.getReason() != Reason.OTHER_KEY_EXISTS) {
                    throw e;
                }
                console.println(String.valueOf(e.getMessage()));
                if (!REPLACE_WORD.equals(console.readLine("Type " + REPLACE_WORD + " to replace it: ", null).trim())) {
                    console.println("Nothing was changed.");
                    return;
                }
                manager.restoreKey(recoveryKey, true);
            }
        } finally {
            Arrays.fill(recoveryKey, '\0');
        }
        String keyId = manager.getKeyState().keyId();
        console.println(keyId != null && keyId.equals(before.keyId()) ? "This host already uses the key " + keyId + "."
                : "Restored the key " + keyId + ". Things with its encrypted values start now.");
    }

    private void reset(Console console) throws EncryptionKeyException, IOException {
        EncryptionKeyState state = manager.getKeyState();
        if (state.problem() != null) {
            console.println("This host cannot open its key: " + state.problem());
        }
        if (state.writable() && (state.keyId() != null || state.problem() != null)) {
            console.println("A reset replaces the key of this host. It cannot be undone. Every existing"
                    + " ${ENCRYPTED:openhab/...} value stops working, and you must encrypt each of them again. Only the"
                    + " recovery key of the old key can make the old values work again.");
            if (!RESET_WORD.equals(console.readLine("Type " + RESET_WORD + " to make a new key: ", null).trim())) {
                console.println("Nothing was changed.");
                return;
            }
        }
        // reports a missing key and a backend that openHAB cannot write to
        manager.resetKey();
        console.println("Made the new key " + manager.getKeyState().keyId() + ". Run 'openhab:secrets " + RECOVERY
                + "' and keep its recovery key offline. Then encrypt your values again now: a Thing that runs keeps its old"
                + " value only until it restarts.");
    }

    private static String ids(Set<SecretShape> shapes) {
        return shapes.stream().sorted().map(SecretShape::getId).collect(Collectors.joining(", "));
    }
}
