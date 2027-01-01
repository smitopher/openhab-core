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

import java.net.URI;
import java.time.InstantSource;
import java.util.Arrays;
import java.util.Collection;
import java.util.Locale;
import java.util.Map;
import java.util.Map.Entry;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.CopyOnWriteArraySet;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.openhab.core.common.ThreadPoolManager;
import org.openhab.core.config.core.ConfigOptionProvider;
import org.openhab.core.config.core.ConfigurableService;
import org.openhab.core.config.core.ParameterOption;
import org.openhab.core.config.core.variable.VariableContext;
import org.openhab.core.config.core.variable.VariableResolutionException;
import org.openhab.core.config.core.variable.VariableResolutionException.Reason;
import org.openhab.core.secrets.Ciphertext;
import org.openhab.core.secrets.DecryptionException;
import org.openhab.core.secrets.EncryptionProvider;
import org.openhab.core.secrets.Secret;
import org.openhab.core.secrets.SecretProvider;
import org.openhab.core.secrets.SecretProviderException;
import org.openhab.core.secrets.SecretService;
import org.openhab.core.secrets.SecretShape;
import org.openhab.core.secrets.internal.ProviderRegistrations.BindResult;
import org.osgi.framework.Constants;
import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Deactivate;
import org.osgi.service.component.annotations.Modified;
import org.osgi.service.component.annotations.Reference;
import org.osgi.service.component.annotations.ReferenceCardinality;
import org.osgi.service.component.annotations.ReferencePolicy;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Collects the secret and encryption providers, and resolves <code>${SECRET:}</code> and <code>${ENCRYPTED:}</code>
 * references for {@link SecretVariableResolver} and {@link EncryptedVariableResolver}.
 * <p>
 * A reference always goes to exactly one provider. When that provider has no value or is not available, the reference
 * fails, and no other provider is asked.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
@Component(service = { SecretService.class, SecretServiceImpl.class,
        ConfigOptionProvider.class }, configurationPid = SecretServiceImpl.CONFIGURATION_PID, //
        property = Constants.SERVICE_PID + "=" + SecretServiceImpl.CONFIGURATION_PID)
@ConfigurableService(category = "system", label = "Secrets", description_uri = SecretServiceImpl.CONFIG_URI)
public class SecretServiceImpl implements SecretService, ConfigOptionProvider {

    public static final String CONFIGURATION_PID = "org.openhab.secrets";
    static final String CONFIG_URI = "system:secrets";
    static final String CONFIG_DEFAULT_PROVIDER = "defaultProvider";
    static final String CONFIG_DEFAULT_ENCRYPTION_PROVIDER = "defaultEncryptionProvider";

    static final String CONFIG_PASSWORD_ENCRYPTION = "passwordEncryption";
    static final String BUILT_IN_PROVIDER = "openhab";

    static final String SECRET_NAMESPACE = "SECRET";
    static final String ENCRYPTED_NAMESPACE = "ENCRYPTED";

    private static final Pattern PROVIDER_ID_PATTERN = Pattern.compile("[a-z0-9][a-z0-9_-]*");
    private static final String THREAD_POOL_NAME = "secrets";
    private static final Pattern FIELD_PATTERN = Pattern.compile("[^#/]+");

    private final Logger logger = LoggerFactory.getLogger(SecretServiceImpl.class);

    private final ProviderRegistrations<SecretProvider> secretProviders = new ProviderRegistrations<>();
    private final ProviderRegistrations<EncryptionProvider> encryptionProviders = new ProviderRegistrations<>();
    private final Set<Runnable> secretListeners = new CopyOnWriteArraySet<>();
    private final Set<Runnable> encryptedListeners = new CopyOnWriteArraySet<>();
    private final Set<Consumer<Set<String>>> valueListeners = new CopyOnWriteArraySet<>();
    private final SecretLeases leases;

    private volatile @Nullable String configuredDefaultProvider;
    private volatile @Nullable String configuredDefaultEncryptionProvider;
    private volatile @Nullable String passwordEncryption;

    public SecretServiceImpl() {
        this((task, delay) -> ThreadPoolManager.getScheduledPool(THREAD_POOL_NAME).schedule(task, delay.toMillis(),
                TimeUnit.MILLISECONDS), InstantSource.system());
    }

    SecretServiceImpl(SecretLeases.Scheduler scheduler, InstantSource clock) {
        leases = new SecretLeases(secretProviders::get,
                users -> valueListeners.forEach(listener -> listener.accept(users)), scheduler, clock);
    }

    @Activate
    protected void activate(@Nullable Map<String, Object> config) {
        modified(config);
    }

    @Deactivate
    protected void deactivate() {
        leases.close();
    }

    @Modified
    protected void modified(@Nullable Map<String, Object> config) {
        configuredDefaultEncryptionProvider = setting(config, CONFIG_DEFAULT_ENCRYPTION_PROVIDER);
        passwordEncryption = setting(config, CONFIG_PASSWORD_ENCRYPTION);
        String configured = setting(config, CONFIG_DEFAULT_PROVIDER);
        String previous = configuredDefaultProvider;
        configuredDefaultProvider = configured;
        if (!Objects.equals(configured, previous)) {
            notifyListeners(secretListeners);
        }
    }

    private static @Nullable String setting(@Nullable Map<String, Object> config, String name) {
        if (config != null && config.get(name) instanceof Object value) {
            String trimmed = value.toString().trim();
            return trimmed.isEmpty() ? null : trimmed;
        }
        return null;
    }

    @Reference(cardinality = ReferenceCardinality.MULTIPLE, policy = ReferencePolicy.DYNAMIC)
    protected void addSecretProvider(SecretProvider provider, Map<String, Object> properties) {
        String id = provider.getId();
        add(secretProviders, provider, id, properties, "secret", secretListeners);
        refreshLeases(id);
    }

    protected void removeSecretProvider(SecretProvider provider, Map<String, Object> properties) {
        remove(secretProviders, properties, secretListeners);
        // another provider with the same id can take over
        refreshLeases(provider.getId());
    }

    private void refreshLeases(String providerId) {
        SecretProvider active = secretProviders.get(providerId);
        if (active != null) {
            leases.providerAdded(active, providerId);
        }
    }

    @Reference(cardinality = ReferenceCardinality.MULTIPLE, policy = ReferencePolicy.DYNAMIC)
    protected void addEncryptionProvider(EncryptionProvider provider, Map<String, Object> properties) {
        add(encryptionProviders, provider, provider.getId(), properties, "encryption", encryptedListeners);
    }

    protected void removeEncryptionProvider(EncryptionProvider provider, Map<String, Object> properties) {
        remove(encryptionProviders, properties, encryptedListeners);
    }

    private <P> void add(ProviderRegistrations<P> registrations, P provider, String id, Map<String, Object> properties,
            String kind, Set<Runnable> listeners) {
        String className = Objects.requireNonNull(provider).getClass().getName();
        if (!(properties.get(Constants.SERVICE_ID) instanceof Long serviceId)) {
            logger.warn("Ignoring {} provider '{}' without a service ID", kind, className);
            return;
        }
        if (!PROVIDER_ID_PATTERN.matcher(id).matches()) {
            logger.warn("Ignoring {} provider '{}' with the invalid id '{}'", kind, className, id);
            registrations.ignore(serviceId);
            return;
        }
        BindResult result = registrations.add(serviceId, id, provider);
        if (result == BindResult.DUPLICATE) {
            logger.warn("Ignoring {} provider '{}', because a provider with the id '{}' is already registered", kind,
                    className, id);
        } else if (result == BindResult.ACTIVE) {
            notifyListeners(listeners);
        }
    }

    private <P> void remove(ProviderRegistrations<P> registrations, Map<String, Object> properties,
            Set<Runnable> listeners) {
        if (properties.get(Constants.SERVICE_ID) instanceof Long serviceId && registrations.remove(serviceId) != null) {
            notifyListeners(listeners);
        }
    }

    private void notifyListeners(Set<Runnable> listeners) {
        listeners.forEach(Runnable::run);
    }

    void addListener(String namespace, Runnable listener) {
        listenersFor(namespace).add(listener);
    }

    void removeListener(String namespace, Runnable listener) {
        listenersFor(namespace).remove(listener);
    }

    void addValueListener(Consumer<Set<String>> listener) {
        valueListeners.add(listener);
    }

    void removeValueListener(Consumer<Set<String>> listener) {
        valueListeners.remove(listener);
    }

    /**
     * Ends the use of the secrets that were resolved for an entity.
     */
    void release(String targetUID) {
        leases.release(targetUID);
    }

    private Set<Runnable> listenersFor(String namespace) {
        return SECRET_NAMESPACE.equals(namespace) ? secretListeners : encryptedListeners;
    }

    @Override
    public Set<String> getSecretProviderIds() {
        return Set.copyOf(secretProviders.getActive().keySet());
    }

    @Override
    public Map<String, Set<SecretShape>> getSecretShapes() {
        return shapes(SecretProvider::getShapes);
    }

    @Override
    public Map<String, Set<SecretShape>> getLeasedSecretShapes() {
        return shapes(SecretProvider::getLeasedShapes);
    }

    private Map<String, Set<SecretShape>> shapes(Function<SecretProvider, Set<SecretShape>> supported) {
        return secretProviders.getActive().entrySet().stream().collect(
                Collectors.toUnmodifiableMap(Entry::getKey, entry -> Set.copyOf(supported.apply(entry.getValue()))));
    }

    @Override
    public Set<String> getEncryptionProviderIds() {
        return Set.copyOf(encryptionProviders.getActive().keySet());
    }

    @Override
    public Optional<String> getDefaultSecretProviderId() {
        return defaultId(configuredDefaultProvider, secretProviders.getActive().keySet());
    }

    @Override
    public Optional<String> getDefaultEncryptionProviderId() {
        String configured = configuredDefaultEncryptionProvider;
        if (configured != null) {
            return Optional.of(configured);
        }
        return encryptionProviders.get(BUILT_IN_PROVIDER) == null ? Optional.empty() : Optional.of(BUILT_IN_PROVIDER);
    }

    @Override
    public Optional<Boolean> isPasswordEncryptionEnabled() {
        String choice = passwordEncryption;
        if (choice == null) {
            return Optional.empty();
        }
        // "on" and "off" are booleans for some editors of configuration files
        return switch (choice.toLowerCase(Locale.ROOT)) {
            case "on", "true" -> Optional.of(true);
            case "off", "false" -> Optional.of(false);
            default -> Optional.empty();
        };
    }

    private static Optional<String> defaultId(@Nullable String configured, Set<String> ids) {
        if (configured != null) {
            return Optional.of(configured);
        }
        return ids.size() == 1 ? Optional.of(ids.iterator().next()) : Optional.empty();
    }

    @Override
    public String encrypt(String providerId, char[] plaintext, String context) throws SecretProviderException {
        EncryptionProvider provider = encryptionProviders.get(providerId);
        if (provider == null) {
            throw new SecretProviderException("No encryption provider with the id '" + providerId + "'");
        }
        try {
            return "${" + ENCRYPTED_NAMESPACE + ":" + providerId + "/" + provider.encrypt(plaintext, context).text()
                    + "}";
        } catch (IllegalArgumentException e) {
            throw new SecretProviderException(
                    "Encryption provider '" + providerId + "' returned a ciphertext that is not usable in a reference");
        }
    }

    /**
     * Resolves the expression of a <code>${SECRET:}</code> reference.
     *
     * @param expression <code>name</code> or <code>provider/name</code>, and optionally <code>#field</code>
     * @param context the parameter that contains the reference
     * @return the value
     * @throws VariableResolutionException if the reference cannot be resolved
     */
    String resolveSecret(String expression, VariableContext context) throws VariableResolutionException {
        Map<String, SecretProvider> providers = secretProviders.getActive();
        String providerId;
        String name;
        // The first slash always ends the provider id, so a name with a slash needs the provider id
        int slash = expression.indexOf('/');
        if (slash >= 0) {
            providerId = expression.substring(0, slash);
            name = expression.substring(slash + 1);
            if (!PROVIDER_ID_PATTERN.matcher(providerId).matches() || name.isEmpty()) {
                throw new VariableResolutionException(Reason.MALFORMED, SECRET_NAMESPACE, expression, context);
            }
        } else {
            name = expression;
            providerId = defaultProviderId(providers, expression, context);
        }
        // The field has no slash, so a name with a slash and a field is not ambiguous
        int hash = name.indexOf('#');
        String field = hash < 0 ? null : name.substring(hash + 1);
        if (hash >= 0) {
            name = name.substring(0, hash);
        }
        if (name.isEmpty() || field != null && !FIELD_PATTERN.matcher(field).matches()) {
            throw new VariableResolutionException(Reason.MALFORMED, SECRET_NAMESPACE, expression, context);
        }
        SecretProvider provider = providers.get(providerId);
        if (provider == null) {
            throw new VariableResolutionException(Reason.UNKNOWN_PROVIDER, SECRET_NAMESPACE, expression, context);
        }
        Optional<Secret> found;
        try {
            found = leases.get(provider, providerId, name, context.targetUID());
        } catch (SecretProviderException e) {
            logger.debug("Secret provider '{}' is not available: {}", providerId, e.getMessage());
            throw new VariableResolutionException(Reason.UNAVAILABLE, SECRET_NAMESPACE, expression, context);
        }
        if (found.isEmpty()) {
            throw new VariableResolutionException(Reason.NOT_FOUND, SECRET_NAMESPACE, expression, context);
        }
        try (Secret secret = found.get()) {
            Optional<char[]> value = field == null ? secret.get() : secret.get(field);
            if (value.isEmpty()) {
                logger.debug("The secret '{}' of the provider '{}' has the fields {}", name, providerId,
                        new TreeSet<>(secret.getFieldNames()));
                throw new VariableResolutionException(Reason.NO_SUCH_FIELD, SECRET_NAMESPACE, expression, context);
            }
            return toStringAndClear(value.get());
        }
    }

    private String defaultProviderId(Map<String, SecretProvider> providers, String expression,
            VariableContext context) {
        String configured = configuredDefaultProvider;
        if (configured != null) {
            return configured;
        }
        if (providers.size() == 1) {
            return providers.keySet().iterator().next();
        }
        // Without providers, the reference waits for a secrets add-on
        throw new VariableResolutionException(providers.isEmpty() ? Reason.UNAVAILABLE : Reason.NO_DEFAULT_PROVIDER,
                SECRET_NAMESPACE, expression, context);
    }

    /**
     * Decrypts the expression of an <code>${ENCRYPTED:}</code> reference.
     *
     * @param expression <code>provider/ciphertext</code>
     * @param context the parameter that contains the reference. Its encryption context is passed to the provider.
     * @return the plaintext
     * @throws VariableResolutionException if the reference cannot be resolved
     */
    String decrypt(String expression, VariableContext context) throws VariableResolutionException {
        int slash = expression.indexOf('/');
        String providerId = slash < 0 ? "" : expression.substring(0, slash);
        String ciphertext = expression.substring(slash + 1);
        if (!PROVIDER_ID_PATTERN.matcher(providerId).matches() || ciphertext.isEmpty() || ciphertext.contains("${")) {
            throw new VariableResolutionException(Reason.MALFORMED, ENCRYPTED_NAMESPACE, expression, context);
        }
        EncryptionProvider provider = encryptionProviders.get(providerId);
        if (provider == null) {
            throw new VariableResolutionException(Reason.UNKNOWN_PROVIDER, ENCRYPTED_NAMESPACE, expression, context);
        }
        char[] plaintext;
        try {
            plaintext = provider.decrypt(new Ciphertext(ciphertext), context.encryptionContext());
        } catch (DecryptionException e) {
            logger.debug("Encryption provider '{}' cannot decrypt the value of '{}': {}", providerId,
                    context.encryptionContext(), e.getMessage());
            throw new VariableResolutionException(Reason.DECRYPTION_FAILED, ENCRYPTED_NAMESPACE, expression, context);
        } catch (SecretProviderException e) {
            logger.debug("Encryption provider '{}' is not available: {}", providerId, e.getMessage());
            throw new VariableResolutionException(Reason.UNAVAILABLE, ENCRYPTED_NAMESPACE, expression, context);
        }
        return toStringAndClear(plaintext);
    }

    private static String toStringAndClear(char[] value) {
        try {
            return new String(value);
        } finally {
            Arrays.fill(value, '\0');
        }
    }

    @Override
    public @Nullable Collection<ParameterOption> getParameterOptions(URI uri, String param, @Nullable String context,
            @Nullable Locale locale) {
        if (!CONFIG_URI.equals(uri.toString())) {
            return null;
        }
        return switch (param) {
            case CONFIG_DEFAULT_PROVIDER -> options(secretProviders.getActive().keySet());
            case CONFIG_DEFAULT_ENCRYPTION_PROVIDER -> options(encryptionProviders.getActive().keySet());
            default -> null;
        };
    }

    private static Collection<ParameterOption> options(Set<String> ids) {
        return new TreeSet<>(ids).stream().map(id -> new ParameterOption(id, id)).toList();
    }
}
