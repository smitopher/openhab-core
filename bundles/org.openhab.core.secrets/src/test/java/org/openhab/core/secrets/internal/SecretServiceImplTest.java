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
package org.openhab.core.secrets.internal;

import static org.junit.jupiter.api.Assertions.*;

import java.net.URI;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.openhab.core.config.core.ParameterOption;
import org.openhab.core.config.core.variable.VariableContext;
import org.openhab.core.config.core.variable.VariableResolutionException;
import org.openhab.core.config.core.variable.VariableResolutionException.Reason;
import org.openhab.core.config.core.variable.VariableResolver;
import org.openhab.core.secrets.Ciphertext;
import org.openhab.core.secrets.DecryptionException;
import org.openhab.core.secrets.EncryptionProvider;
import org.openhab.core.secrets.Secret;
import org.openhab.core.secrets.SecretInfo;
import org.openhab.core.secrets.SecretProvider;
import org.openhab.core.secrets.SecretProviderException;
import org.openhab.core.secrets.SecretShape;
import org.osgi.framework.Constants;

/**
 * Tests for {@link SecretServiceImpl}, {@link SecretVariableResolver} and {@link EncryptedVariableResolver}.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
public class SecretServiceImplTest {

    private static final VariableContext CONTEXT = new VariableContext("binding:type:thing", "password");

    private final SecretServiceImpl secretService = new SecretServiceImpl();
    private final List<String> notifications = new CopyOnWriteArrayList<>();
    private long nextServiceId = 1;

    private static class MapSecretProvider implements SecretProvider {
        private final String id;
        private final Map<String, String> values;
        private final List<char[]> returned = new ArrayList<>();
        private boolean available = true;

        MapSecretProvider(String id, Map<String, String> values) {
            this.id = id;
            this.values = values;
        }

        @Override
        public String getId() {
            return id;
        }

        @Override
        public Optional<Secret> get(String name) throws SecretProviderException {
            if (!available) {
                throw new SecretProviderException("sealed");
            }
            String value = values.get(name);
            if (value == null) {
                return Optional.empty();
            }
            char[] chars = value.toCharArray();
            returned.add(chars);
            return Optional.of(Secret.of(chars));
        }

        @Override
        public Set<SecretShape> getShapes() {
            return Set.of(SecretShape.VALUE);
        }

        @Override
        public Collection<SecretInfo> list() {
            return values.keySet().stream().map(name -> new SecretInfo(name, null)).toList();
        }
    }

    /**
     * Encrypts by reversing the plaintext and appending the context.
     */
    private static class ReversingEncryptionProvider implements EncryptionProvider {
        private final String id;
        private final List<char[]> returned = new ArrayList<>();
        private @Nullable String ciphertextOverride;
        private boolean available = true;

        ReversingEncryptionProvider(String id) {
            this.id = id;
        }

        @Override
        public String getId() {
            return id;
        }

        @Override
        public Ciphertext encrypt(char[] plaintext, String context) throws SecretProviderException {
            String override = ciphertextOverride;
            return new Ciphertext(
                    override != null ? override : new StringBuilder(new String(plaintext)).reverse() + "|" + context);
        }

        @Override
        public char[] decrypt(Ciphertext encrypted, String context) throws SecretProviderException {
            String ciphertext = encrypted.text();
            if (!available) {
                throw new SecretProviderException("unreachable");
            }
            int separator = ciphertext.lastIndexOf('|');
            if (separator < 0 || !ciphertext.substring(separator + 1).equals(context)) {
                throw new DecryptionException("wrong context");
            }
            char[] plaintext = new StringBuilder(ciphertext.substring(0, separator)).reverse().toString().toCharArray();
            returned.add(plaintext);
            return plaintext;
        }
    }

    @BeforeEach
    public void setUp() {
        secretService.activate(Map.of());
        secretService.addListener(SecretServiceImpl.SECRET_NAMESPACE, () -> notifications.add("SECRET"));
        secretService.addListener(SecretServiceImpl.ENCRYPTED_NAMESPACE, () -> notifications.add("ENCRYPTED"));
    }

    private Map<String, Object> add(SecretProvider provider) {
        Map<String, Object> properties = Map.of(Constants.SERVICE_ID, nextServiceId++);
        secretService.addSecretProvider(provider, properties);
        return properties;
    }

    private Map<String, Object> add(EncryptionProvider provider) {
        Map<String, Object> properties = Map.of(Constants.SERVICE_ID, nextServiceId++);
        secretService.addEncryptionProvider(provider, properties);
        return properties;
    }

    private Reason secretFailure(String expression) {
        return assertThrows(VariableResolutionException.class, () -> secretService.resolveSecret(expression, CONTEXT))
                .getReason();
    }

    private Reason decryptFailure(String expression) {
        return assertThrows(VariableResolutionException.class, () -> secretService.decrypt(expression, CONTEXT))
                .getReason();
    }

    private void configureDefault(@Nullable String providerId) {
        Map<String, Object> config = new HashMap<>();
        if (providerId != null) {
            config.put(SecretServiceImpl.CONFIG_DEFAULT_PROVIDER, providerId);
        }
        secretService.modified(config);
    }

    @Test
    public void onlyProviderIsDefault() {
        add(new MapSecretProvider("store", Map.of("pw", "s3cr3t")));

        assertEquals("s3cr3t", secretService.resolveSecret("pw", CONTEXT));
        assertEquals(Optional.of("store"), secretService.getDefaultSecretProviderId());
    }

    @Test
    public void firstSlashEndsProviderId() {
        add(new MapSecretProvider("store", Map.of("home/livingroom", "s3cr3t")));

        assertEquals("s3cr3t", secretService.resolveSecret("store/home/livingroom", CONTEXT));
        assertEquals(Reason.UNKNOWN_PROVIDER, secretFailure("home/livingroom"));
    }

    @Test
    public void withoutProvidersReferenceIsUnavailable() {
        assertEquals(Reason.UNAVAILABLE, secretFailure("pw"));
        assertEquals(Reason.UNKNOWN_PROVIDER, secretFailure("store/pw"));
        assertEquals(Optional.empty(), secretService.getDefaultSecretProviderId());
    }

    @Test
    public void severalProvidersNeedConfiguredDefault() {
        add(new MapSecretProvider("first", Map.of("pw", "one")));
        add(new MapSecretProvider("second", Map.of("pw", "two")));

        assertEquals(Reason.NO_DEFAULT_PROVIDER, secretFailure("pw"));
        assertEquals(Optional.empty(), secretService.getDefaultSecretProviderId());
        assertEquals("one", secretService.resolveSecret("first/pw", CONTEXT));

        configureDefault("second");

        assertEquals("two", secretService.resolveSecret("pw", CONTEXT));
        assertEquals(Optional.of("second"), secretService.getDefaultSecretProviderId());
    }

    @Test
    public void missingConfiguredDefaultDoesNotFallBack() {
        add(new MapSecretProvider("store", Map.of("pw", "s3cr3t")));
        configureDefault("other");

        assertEquals(Reason.UNKNOWN_PROVIDER, secretFailure("pw"));
        assertEquals(Optional.of("other"), secretService.getDefaultSecretProviderId());
    }

    @Test
    public void missingSecretAndOutageAreDistinct() {
        MapSecretProvider provider = new MapSecretProvider("store", Map.of("pw", "s3cr3t"));
        add(provider);

        assertEquals(Reason.NOT_FOUND, secretFailure("other"));

        provider.available = false;

        assertEquals(Reason.UNAVAILABLE, secretFailure("pw"));
    }

    @Test
    public void outageDoesNotFallBackToOtherProvider() {
        MapSecretProvider first = new MapSecretProvider("first", Map.of("pw", "one"));
        add(first);
        MapSecretProvider second = new MapSecretProvider("second", Map.of("pw", "two"));
        add(second);
        configureDefault("first");
        first.available = false;

        assertEquals(Reason.UNAVAILABLE, secretFailure("pw"));
        assertEquals(Reason.UNAVAILABLE, secretFailure("first/pw"));
        assertTrue(second.returned.isEmpty());
    }

    @Test
    public void malformedSecretReferences() {
        add(new MapSecretProvider("store", Map.of("pw", "s3cr3t")));

        assertEquals(Reason.MALFORMED, secretFailure("/pw"));
        assertEquals(Reason.MALFORMED, secretFailure("store/"));
        assertEquals(Reason.MALFORMED, secretFailure("Store/pw"));
    }

    private static class LoginProvider extends MapSecretProvider {
        private @Nullable String requested;
        private char[] password = {};

        LoginProvider(String id) {
            super(id, Map.of());
        }

        @Override
        public Set<SecretShape> getShapes() {
            return Set.of(SecretShape.LOGIN, SecretShape.FIELDS);
        }

        @Override
        public Optional<Secret> get(String name) {
            requested = name;
            password = "s3cr3t".toCharArray();
            return Optional.of(Secret.ofLogin("iot".toCharArray(), password));
        }
    }

    @Test
    public void aReferenceSelectsAField() {
        LoginProvider provider = new LoginProvider("store");
        add(provider);

        assertEquals("iot", secretService.resolveSecret("router#username", CONTEXT));
        assertEquals("s3cr3t", secretService.resolveSecret("store/home/router#password", CONTEXT));
        // the provider never sees the field, and the other values are cleared too
        assertEquals("home/router", provider.requested);
        assertArrayEquals(new char[6], provider.password);
    }

    @Test
    public void aMissingFieldIsNotAMissingSecret() {
        add(new LoginProvider("store"));

        assertEquals(Reason.NO_SUCH_FIELD, secretFailure("router#token"));
        assertEquals(Reason.NO_SUCH_FIELD, secretFailure("router"));
    }

    @Test
    public void malformedFields() {
        add(new LoginProvider("store"));

        for (String expression : List.of("router#", "#username", "store/#username", "router#a#b")) {
            assertEquals(Reason.MALFORMED, secretFailure(expression), expression);
        }
    }

    @Test
    public void reportsTheShapesOfEachProvider() {
        add(new MapSecretProvider("store", Map.of()));
        add(new LoginProvider("logins"));

        assertEquals(
                Map.of("store", Set.of(SecretShape.VALUE), "logins", Set.of(SecretShape.LOGIN, SecretShape.FIELDS)),
                secretService.getSecretShapes());
    }

    @Test
    public void returnedValueIsCleared() {
        MapSecretProvider provider = new MapSecretProvider("store", Map.of("pw", "s3cr3t"));
        add(provider);

        secretService.resolveSecret("pw", CONTEXT);

        assertArrayEquals(new char[6], provider.returned.getFirst());
    }

    @Test
    public void invalidProviderIdIsIgnored() {
        MapSecretProvider provider = new MapSecretProvider("Bad/Id", Map.of("pw", "s3cr3t"));
        Map<String, Object> properties = add(provider);

        assertEquals(Reason.UNAVAILABLE, secretFailure("pw"));
        assertTrue(secretService.getSecretProviderIds().isEmpty());
        assertTrue(notifications.isEmpty());

        secretService.removeSecretProvider(provider, properties);
        // The ignored provider's unbind is not kept, so a later bind with the same service ID is not dropped
        secretService.addSecretProvider(new MapSecretProvider("store", Map.of("pw", "s3cr3t")), properties);

        assertEquals("s3cr3t", secretService.resolveSecret("pw", CONTEXT));
    }

    @Test
    public void duplicateIdIsIgnoredUntilFirstProviderLeaves() {
        MapSecretProvider first = new MapSecretProvider("store", Map.of("pw", "one"));
        MapSecretProvider second = new MapSecretProvider("store", Map.of("pw", "two"));
        Map<String, Object> firstProperties = add(first);
        Map<String, Object> secondProperties = add(second);

        assertEquals("one", secretService.resolveSecret("pw", CONTEXT));
        assertEquals(List.of("SECRET"), notifications);

        secretService.removeSecretProvider(first, firstProperties);

        assertEquals("two", secretService.resolveSecret("pw", CONTEXT));
        assertEquals(List.of("SECRET", "SECRET"), notifications);

        secretService.removeSecretProvider(second, secondProperties);

        assertEquals(Reason.UNAVAILABLE, secretFailure("pw"));
        assertEquals(List.of("SECRET", "SECRET", "SECRET"), notifications);
    }

    @Test
    public void removingDuplicateDoesNotNotify() {
        add(new MapSecretProvider("store", Map.of("pw", "one")));
        MapSecretProvider second = new MapSecretProvider("store", Map.of("pw", "two"));
        Map<String, Object> secondProperties = add(second);

        secretService.removeSecretProvider(second, secondProperties);

        assertEquals("one", secretService.resolveSecret("pw", CONTEXT));
        assertEquals(List.of("SECRET"), notifications);
    }

    @Test
    public void unbindBeforeBindDropsProvider() {
        MapSecretProvider provider = new MapSecretProvider("store", Map.of("pw", "s3cr3t"));
        Map<String, Object> properties = Map.of(Constants.SERVICE_ID, 42L);

        secretService.removeSecretProvider(provider, properties);
        secretService.addSecretProvider(provider, properties);

        assertTrue(secretService.getSecretProviderIds().isEmpty());
        assertTrue(notifications.isEmpty());
    }

    @Test
    public void defaultChangeNotifiesSecretListeners() {
        configureDefault("store");
        configureDefault(" store ");
        configureDefault("");

        assertEquals(List.of("SECRET", "SECRET"), notifications);
    }

    @Test
    public void encryptAndDecryptForSameParameter() throws SecretProviderException {
        ReversingEncryptionProvider provider = new ReversingEncryptionProvider("vault");
        add(provider);

        String reference = secretService.encrypt("vault", "s3cr3t".toCharArray(), CONTEXT.encryptionContext());

        assertEquals("${ENCRYPTED:vault/t3rc3s|binding:type:thing/password}", reference);
        String expression = reference.substring("${ENCRYPTED:".length(), reference.length() - 1);
        assertEquals("s3cr3t", secretService.decrypt(expression, CONTEXT));
        assertArrayEquals(new char[6], provider.returned.getFirst());
        assertEquals(Reason.DECRYPTION_FAILED,
                assertThrows(VariableResolutionException.class,
                        () -> secretService.decrypt(expression, new VariableContext("binding:type:copy", "password")))
                        .getReason());
    }

    @Test
    public void decryptFailures() {
        ReversingEncryptionProvider provider = new ReversingEncryptionProvider("vault");
        add(provider);

        assertEquals(Reason.MALFORMED, decryptFailure("ciphertext"));
        assertEquals(Reason.MALFORMED, decryptFailure("vault/"));
        assertEquals(Reason.MALFORMED, decryptFailure("/ciphertext"));
        assertEquals(Reason.UNKNOWN_PROVIDER, decryptFailure("other/ciphertext"));

        provider.available = false;

        assertEquals(Reason.UNAVAILABLE, decryptFailure("vault/ciphertext"));
    }

    @Test
    public void encryptRefusesUnknownProviderAndUnusableCiphertext() {
        ReversingEncryptionProvider provider = new ReversingEncryptionProvider("vault");
        add(provider);

        assertThrows(SecretProviderException.class,
                () -> secretService.encrypt("other", "s3cr3t".toCharArray(), "context"));
        for (String ciphertext : List.of("", "a}b", "a${b")) {
            provider.ciphertextOverride = ciphertext;
            assertThrows(SecretProviderException.class,
                    () -> secretService.encrypt("vault", "s3cr3t".toCharArray(), "context"));
        }
    }

    @Test
    public void encryptionProviderChangesNotifyEncryptedListeners() {
        ReversingEncryptionProvider provider = new ReversingEncryptionProvider("vault");
        Map<String, Object> properties = add(provider);

        assertEquals(Set.of("vault"), secretService.getEncryptionProviderIds());

        secretService.removeEncryptionProvider(provider, properties);

        assertEquals(List.of("ENCRYPTED", "ENCRYPTED"), notifications);
        assertTrue(secretService.getEncryptionProviderIds().isEmpty());
    }

    @Test
    public void defaultProviderOptionsAreSorted() {
        add(new MapSecretProvider("zeta", Map.of()));
        add(new MapSecretProvider("alpha", Map.of()));

        Collection<ParameterOption> options = secretService.getParameterOptions(
                URI.create(SecretServiceImpl.CONFIG_URI), SecretServiceImpl.CONFIG_DEFAULT_PROVIDER, null, null);

        assertNotNull(options);
        assertEquals(List.of("alpha", "zeta"), options.stream().map(ParameterOption::getValue).toList());
        assertNull(secretService.getParameterOptions(URI.create("system:other"),
                SecretServiceImpl.CONFIG_DEFAULT_PROVIDER, null, null));
    }

    @Test
    public void defaultEncryptionProviderIsTheConfiguredOrTheBuiltInOne() {
        assertEquals(Optional.empty(), secretService.getDefaultEncryptionProviderId());
        add(new ReversingEncryptionProvider("openbao"));
        assertEquals(Optional.empty(), secretService.getDefaultEncryptionProviderId());
        add(new ReversingEncryptionProvider("openhab"));
        assertEquals(Optional.of("openhab"), secretService.getDefaultEncryptionProviderId());

        notifications.clear();
        secretService.modified(Map.of(SecretServiceImpl.CONFIG_DEFAULT_ENCRYPTION_PROVIDER, " openbao "));

        assertEquals(Optional.of("openbao"), secretService.getDefaultEncryptionProviderId());
        assertEquals(Optional.empty(), secretService.getDefaultSecretProviderId());
        // no reference depends on this setting, so nothing resolves again
        assertEquals(List.of(), notifications);

        Collection<ParameterOption> options = secretService.getParameterOptions(
                URI.create(SecretServiceImpl.CONFIG_URI), SecretServiceImpl.CONFIG_DEFAULT_ENCRYPTION_PROVIDER, null,
                null);
        assertNotNull(options);
        assertEquals(List.of("openbao", "openhab"), options.stream().map(ParameterOption::getValue).toList());
    }

    @Test
    public void reportsTheChoiceToEncryptPasswords() {
        assertEquals(Optional.empty(), secretService.isPasswordEncryptionEnabled());
        for (Object on : List.of("on", "ON", true)) {
            secretService.modified(Map.of(SecretServiceImpl.CONFIG_PASSWORD_ENCRYPTION, on));
            assertEquals(Optional.of(true), secretService.isPasswordEncryptionEnabled());
        }
        for (Object off : List.of("off", false)) {
            secretService.modified(Map.of(SecretServiceImpl.CONFIG_PASSWORD_ENCRYPTION, off));
            assertEquals(Optional.of(false), secretService.isPasswordEncryptionEnabled());
        }
        secretService.modified(Map.of(SecretServiceImpl.CONFIG_PASSWORD_ENCRYPTION, "maybe"));
        assertEquals(Optional.empty(), secretService.isPasswordEncryptionEnabled());
    }

    @Test
    public void resolversDelegateToService() {
        add(new MapSecretProvider("store", Map.of("pw", "s3cr3t")));
        ReversingEncryptionProvider encryptionProvider = new ReversingEncryptionProvider("vault");
        add(encryptionProvider);
        VariableResolver secretResolver = new SecretVariableResolver(secretService);
        VariableResolver encryptedResolver = new EncryptedVariableResolver(secretService);
        List<String> resolverNotifications = new CopyOnWriteArrayList<>();
        Runnable secretListener = () -> resolverNotifications.add("SECRET");
        Runnable encryptedListener = () -> resolverNotifications.add("ENCRYPTED");
        secretResolver.addChangeListener(secretListener);
        encryptedResolver.addChangeListener(encryptedListener);

        assertEquals("SECRET", secretResolver.getNamespace());
        assertEquals("ENCRYPTED", encryptedResolver.getNamespace());
        assertEquals("s3cr3t", secretResolver.resolve("pw", CONTEXT));
        assertEquals("s3cr3t", encryptedResolver.resolve("vault/t3rc3s|binding:type:thing/password", CONTEXT));

        add(new MapSecretProvider("other", Map.of()));
        add(new ReversingEncryptionProvider("other"));
        secretResolver.removeChangeListener(secretListener);
        encryptedResolver.removeChangeListener(encryptedListener);
        add(new MapSecretProvider("third", Map.of()));

        assertEquals(List.of("SECRET", "ENCRYPTED"), resolverNotifications);
    }
}
