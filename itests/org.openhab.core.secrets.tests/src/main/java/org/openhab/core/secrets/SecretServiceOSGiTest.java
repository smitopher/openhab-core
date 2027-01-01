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

import java.time.Duration;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.openhab.core.config.core.Configuration;
import org.openhab.core.config.core.variable.ConfigurationResolver;
import org.openhab.core.config.core.variable.VariableResolutionException;
import org.openhab.core.config.core.variable.VariableResolutionException.Reason;
import org.openhab.core.test.java.JavaOSGiTest;

/**
 * Tests that <code>${SECRET:}</code> and <code>${ENCRYPTED:}</code> references resolve through provider services in
 * an OSGi runtime.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
public class SecretServiceOSGiTest extends JavaOSGiTest {

    private static final String TARGET = "binding:type:thing";

    private @NonNullByDefault({}) ConfigurationResolver configurationResolver;
    private @NonNullByDefault({}) SecretService secretService;
    private final List<String> notifications = new CopyOnWriteArrayList<>();
    private final Consumer<String> listener = notifications::add;

    @BeforeEach
    public void setUp() {
        configurationResolver = getService(ConfigurationResolver.class);
        secretService = getService(SecretService.class);
        assertNotNull(configurationResolver);
        assertNotNull(secretService);
        configurationResolver.addChangeListener(listener);
    }

    @AfterEach
    public void tearDown() {
        configurationResolver.removeChangeListener(listener);
    }

    private Reason failure(Configuration raw) {
        return assertThrows(VariableResolutionException.class, () -> configurationResolver.resolve(raw, TARGET))
                .getReason();
    }

    @Test
    public void secretReferenceWaitsForProvider() {
        Configuration raw = new Configuration(Map.of("password", "${SECRET:pw}"));

        assertEquals(Reason.UNAVAILABLE, failure(raw));

        registerService(new SecretProvider() {
            @Override
            public String getId() {
                return "store";
            }

            @Override
            public Set<SecretShape> getShapes() {
                return Set.of(SecretShape.VALUE);
            }

            @Override
            public Optional<Secret> get(String name) {
                return "pw".equals(name) ? Optional.of(Secret.of("s3cr3t".toCharArray())) : Optional.empty();
            }

            @Override
            public Collection<SecretInfo> list() {
                return List.of(new SecretInfo("pw", null));
            }
        }, SecretProvider.class.getName());

        waitForAssert(() -> assertEquals(Set.of("store"), secretService.getSecretProviderIds()));
        assertEquals("s3cr3t", configurationResolver.resolve(raw, TARGET).get("password"));
        assertEquals(List.of("SECRET"), notifications);

        unregisterService(SecretProvider.class.getName());

        waitForAssert(() -> assertEquals(Reason.UNAVAILABLE, failure(raw)));
        assertEquals(List.of("SECRET", "SECRET"), notifications);
    }

    @Test
    public void encryptedReferenceIsBoundToParameter() throws SecretProviderException {
        registerService(new EncryptionProvider() {
            @Override
            public String getId() {
                return "vault";
            }

            @Override
            public Ciphertext encrypt(char[] plaintext, String context) {
                return new Ciphertext(new StringBuilder(new String(plaintext)).reverse() + "|" + context);
            }

            @Override
            public char[] decrypt(Ciphertext encrypted, String context) throws SecretProviderException {
                String ciphertext = encrypted.text();
                int separator = ciphertext.lastIndexOf('|');
                if (separator < 0 || !ciphertext.substring(separator + 1).equals(context)) {
                    throw new DecryptionException("wrong context");
                }
                return new StringBuilder(ciphertext.substring(0, separator)).reverse().toString().toCharArray();
            }
        }, EncryptionProvider.class.getName());
        waitForAssert(() -> assertEquals(Set.of("openhab", "vault"), secretService.getEncryptionProviderIds()));

        String reference = secretService.encrypt("vault", "s3cr3t".toCharArray(), TARGET + "/password");

        assertEquals("s3cr3t", configurationResolver.resolve(new Configuration(Map.of("password", reference)), TARGET)
                .get("password"));
        assertEquals(Reason.DECRYPTION_FAILED, failure(new Configuration(Map.of("token", reference))));

        // the provider of an add-on works next to the built-in one, and takes nothing over by itself
        assertEquals(Optional.of("openhab"), secretService.getDefaultEncryptionProviderId());
        encryptWithoutAnAddOn();

        unregisterService(EncryptionProvider.class.getName());
        waitForAssert(() -> assertEquals(Set.of("openhab"), secretService.getEncryptionProviderIds()));
        assertEquals(Reason.UNKNOWN_PROVIDER, failure(new Configuration(Map.of("password", reference))));
        encryptWithoutAnAddOn();
    }

    @Test
    public void encryptWithoutAnAddOn() throws SecretProviderException {
        waitForAssert(() -> assertEquals(Optional.of("openhab"), secretService.getDefaultEncryptionProviderId()));

        String reference = secretService.encrypt("openhab", "s3cr3t".toCharArray(), TARGET + "/password");

        assertEquals("s3cr3t", configurationResolver.resolve(new Configuration(Map.of("password", reference)), TARGET)
                .get("password"));
        assertEquals(Reason.DECRYPTION_FAILED, failure(new Configuration(Map.of("token", reference))));
    }

    @Test
    public void newKeyResolvesReferencesAgain() throws Exception {
        EncryptionKeyManager keyManager = getService(EncryptionKeyManager.class);
        assertNotNull(keyManager);
        secretService.encrypt("openhab", "s3cr3t".toCharArray(), TARGET + "/password");
        String before = keyManager.getKeyState().keyId();
        notifications.clear();

        keyManager.resetKey();

        assertNotEquals(before, keyManager.getKeyState().keyId());
        // the provider leaves and comes back
        waitForAssert(() -> assertEquals(List.of("ENCRYPTED", "ENCRYPTED"), notifications));
    }

    @Test
    public void usersOfALeaseAreNamedWhenItsValuesChange() {
        AtomicInteger logins = new AtomicInteger();
        registerService(new SecretProvider() {
            @Override
            public String getId() {
                return "store";
            }

            @Override
            public Set<SecretShape> getShapes() {
                return Set.of(SecretShape.LOGIN);
            }

            @Override
            public Set<SecretShape> getLeasedShapes() {
                return Set.of(SecretShape.LOGIN);
            }

            @Override
            public Optional<Secret> get(String name) {
                int number = logins.incrementAndGet();
                // the first login ends soon, the second one stays
                return Optional.of(new Secret(
                        Map.of("username", ("user" + number).toCharArray(), "password", ("pw" + number).toCharArray()),
                        new SecretLease("lease" + number, Duration.ofSeconds(number == 1 ? 6 : 3600), false)));
            }

            @Override
            public Collection<SecretInfo> list() {
                return List.of();
            }
        }, SecretProvider.class.getName());
        waitForAssert(() -> assertEquals(Set.of("store"), secretService.getSecretProviderIds()));
        List<Set<String>> changes = new CopyOnWriteArrayList<>();
        Consumer<Set<String>> valueListener = changes::add;
        configurationResolver.addValueListener(valueListener);
        try {
            Configuration raw = new Configuration(
                    Map.of("user", "${SECRET:db#username}", "password", "${SECRET:db#password}"));
            assertEquals(Map.of("user", "user1", "password", "pw1"),
                    configurationResolver.resolve(raw, TARGET).getProperties());

            waitForAssert(() -> assertEquals(List.of(Set.of(TARGET)), changes), 30000, 100);

            assertEquals(Map.of("user", "user2", "password", "pw2"),
                    configurationResolver.resolve(raw, TARGET).getProperties());
        } finally {
            configurationResolver.removeValueListener(valueListener);
            configurationResolver.release(TARGET);
        }
    }
}
