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
package org.openhab.core.thing.internal;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import java.lang.reflect.Method;
import java.math.BigDecimal;
import java.net.URI;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.Consumer;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.InOrder;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.mockito.junit.jupiter.MockitoSettings;
import org.mockito.quality.Strictness;
import org.openhab.core.common.SafeCaller;
import org.openhab.core.common.SafeCallerBuilder;
import org.openhab.core.config.core.ConfigDescriptionBuilder;
import org.openhab.core.config.core.ConfigDescriptionParameter;
import org.openhab.core.config.core.ConfigDescriptionParameter.Type;
import org.openhab.core.config.core.ConfigDescriptionParameterBuilder;
import org.openhab.core.config.core.ConfigDescriptionRegistry;
import org.openhab.core.config.core.Configuration;
import org.openhab.core.config.core.validation.ConfigDescriptionValidator;
import org.openhab.core.config.core.validation.ConfigValidationException;
import org.openhab.core.config.core.validation.ConfigValidationMessage;
import org.openhab.core.config.core.variable.ConfigurationResolver;
import org.openhab.core.config.core.variable.VariableResolutionException;
import org.openhab.core.config.core.variable.VariableResolutionException.Reason;
import org.openhab.core.events.EventPublisher;
import org.openhab.core.i18n.TranslationProvider;
import org.openhab.core.service.ReadyService;
import org.openhab.core.storage.Storage;
import org.openhab.core.storage.StorageService;
import org.openhab.core.test.java.JavaTest;
import org.openhab.core.thing.ChannelUID;
import org.openhab.core.thing.Thing;
import org.openhab.core.thing.ThingStatus;
import org.openhab.core.thing.ThingStatusDetail;
import org.openhab.core.thing.ThingStatusInfo;
import org.openhab.core.thing.ThingTypeUID;
import org.openhab.core.thing.ThingUID;
import org.openhab.core.thing.binding.ThingHandler;
import org.openhab.core.thing.binding.ThingHandlerFactory;
import org.openhab.core.thing.binding.builder.ChannelBuilder;
import org.openhab.core.thing.binding.builder.ThingBuilder;
import org.openhab.core.thing.i18n.ThingStatusInfoI18nLocalizationService;
import org.openhab.core.thing.internal.ThingTracker.ThingTrackerEvent;
import org.openhab.core.thing.internal.update.ThingUpdateInstructionReader;
import org.openhab.core.thing.link.ItemChannelLinkRegistry;
import org.openhab.core.thing.type.ChannelGroupTypeRegistry;
import org.openhab.core.thing.type.ChannelTypeRegistry;
import org.openhab.core.thing.type.ThingType;
import org.openhab.core.thing.type.ThingTypeRegistry;
import org.openhab.core.util.BundleResolver;
import org.osgi.framework.Bundle;
import org.osgi.framework.BundleContext;

/**
 * @author Simon Kaufmann - Initial contribution
 * @author Christopher Smith - Tests for effective configuration
 * @author Christopher Smith - Tests for Things that wait for their references
 */
@ExtendWith(MockitoExtension.class)
@MockitoSettings(strictness = Strictness.LENIENT)
@NonNullByDefault
public class ThingManagerImplTest extends JavaTest {

    private static final URI CONFIG_DESCRIPTION_URI = URI.create("thing-type:test:thing");
    private static final ThingUID THING_UID = new ThingUID("test", "thing");
    private static final ThingUID PENDING_THING_UID = new ThingUID("test", "type", "thing");

    private @Mock @NonNullByDefault({}) ChannelGroupTypeRegistry channelGroupTypeRegistryMock;
    private @Mock @NonNullByDefault({}) ChannelTypeRegistry channelTypeRegistryMock;
    private @Mock @NonNullByDefault({}) CommunicationManager communicationManagerMock;
    private @Mock @NonNullByDefault({}) EventPublisher eventPublisherMock;
    private @Mock @NonNullByDefault({}) ConfigDescriptionRegistry configDescriptionRegistryMock;
    private @Mock @NonNullByDefault({}) ConfigDescriptionValidator configDescriptionValidatorMock;
    private @Mock @NonNullByDefault({}) ConfigurationResolver configurationResolverMock;
    private @Mock @NonNullByDefault({}) ItemChannelLinkRegistry itemChannelLinkRegistryMock;
    private @Mock @NonNullByDefault({}) ThingTypeRegistry thingTypeRegistryMock;
    private @Mock @NonNullByDefault({}) ReadyService readyServiceMock;
    private @Mock @NonNullByDefault({}) SafeCaller safeCallerMock;
    private @Mock @NonNullByDefault({}) Storage<Object> storageMock;
    private @Mock @NonNullByDefault({}) StorageService storageServiceMock;
    private @Mock @NonNullByDefault({}) Thing thingMock;
    private @Mock @NonNullByDefault({}) ThingRegistryImpl thingRegistryMock;
    private @Mock @NonNullByDefault({}) BundleResolver bundleResolverMock;
    private @Mock @NonNullByDefault({}) ThingUpdateInstructionReader thingUpdateInstructionReaderMock;
    private @Mock @NonNullByDefault({}) TranslationProvider translationProviderMock;
    private @Mock @NonNullByDefault({}) BundleContext bundleContextMock;
    private @Mock @NonNullByDefault({}) ThingType thingTypeMock;

    private @Nullable ThingHandlerFactory thingHandlerFactory;

    // This class is final so it cannot be mocked
    private final ThingStatusInfoI18nLocalizationService thingStatusInfoI18nLocalizationService = new ThingStatusInfoI18nLocalizationService();

    @BeforeEach
    public void setup() {
        when(thingMock.getUID()).thenReturn(new ThingUID("test", "thing"));
        when(thingMock.getConfiguration()).thenReturn(new Configuration());
        when(thingMock.getStatusInfo())
                .thenReturn(new ThingStatusInfo(ThingStatus.UNINITIALIZED, ThingStatusDetail.NONE, null));
        when(thingTypeMock.getConfigDescriptionURI()).thenReturn(null);
        when(thingTypeRegistryMock.getThingType(any())).thenReturn(thingTypeMock);
    }

    private ThingManagerImpl createThingManager() {
        return new ThingManagerImpl(channelGroupTypeRegistryMock, channelTypeRegistryMock, communicationManagerMock,
                configDescriptionRegistryMock, configDescriptionValidatorMock, configurationResolverMock,
                eventPublisherMock, itemChannelLinkRegistryMock, readyServiceMock, safeCallerMock, storageServiceMock,
                thingRegistryMock, thingStatusInfoI18nLocalizationService, thingTypeRegistryMock,
                thingUpdateInstructionReaderMock, bundleResolverMock, translationProviderMock, bundleContextMock);
    }

    private static NoClassDefFoundError missingFactoryDependency() {
        NoClassDefFoundError error = new NoClassDefFoundError("javax/activation/CommandMap");
        error.setStackTrace(new StackTraceElement[0]);
        return error;
    }

    @SuppressWarnings("unchecked")
    private void stubSuccessfulInitialization(Thing thing, ThingHandler handler) {
        SafeCallerBuilder<ThingHandler> safeCallerBuilderMock = mock(SafeCallerBuilder.class);
        when(safeCallerBuilderMock.onTimeout(any())).thenReturn(safeCallerBuilderMock);
        when(safeCallerBuilderMock.onException(any())).thenReturn(safeCallerBuilderMock);
        when(safeCallerBuilderMock.build()).thenReturn(handler);
        when(safeCallerMock.create(eq(handler), eq(ThingHandler.class))).thenReturn(safeCallerBuilderMock);
        when(handler.getThing()).thenReturn(thing);
        when(thing.getHandler()).thenReturn(handler);
        when(thingTypeMock.getSupportedBridgeTypeUIDs()).thenReturn(List.of());
    }

    @Test
    public void thingHandlerFactoryLifecycle() {
        ThingHandlerFactory mockFactory1 = mock(ThingHandlerFactory.class);
        ThingHandlerFactory mockFactory2 = mock(ThingHandlerFactory.class);
        when(storageServiceMock.getStorage(any(), any())).thenReturn(storageMock);
        when(storageMock.get(any())).thenReturn(null);

        ThingManagerImpl thingManager = createThingManager();

        thingManager.thingAdded(thingMock, ThingTrackerEvent.THING_ADDED);

        thingManager.addThingHandlerFactory(mockFactory1);
        verify(mockFactory1, atLeastOnce()).supportsThingType(any());
        thingManager.removeThingHandlerFactory(mockFactory1);

        thingManager.addThingHandlerFactory(mockFactory2);
        verify(mockFactory2, atLeastOnce()).supportsThingType(any());
        thingManager.removeThingHandlerFactory(mockFactory2);
    }

    @Test
    public void setEnabledWithUnknownThingUID() throws Exception {
        ThingUID unknownUID = new ThingUID("someBundle", "someType", "someID");

        when(storageServiceMock.getStorage(eq("thing_status_storage"), any(ClassLoader.class))).thenReturn(storageMock);

        ThingManagerImpl thingManager = createThingManager();

        thingManager.setEnabled(unknownUID, true);
        verify(storageMock).remove(eq(unknownUID.getAsString()));

        thingManager.setEnabled(unknownUID, false);
        verify(storageMock).put(eq(unknownUID.getAsString()), eq(""));
    }

    @Test
    public void isEnabledWithUnknownThingUIDAndNullStorage() throws Exception {
        ThingUID unknownUID = new ThingUID("someBundle", "someType", "someID");

        when(storageServiceMock.getStorage(eq("thing_status_storage"), any(ClassLoader.class))).thenReturn(storageMock);

        ThingManagerImpl thingManager = createThingManager();

        assertTrue(thingManager.isEnabled(unknownUID));
    }

    @Test
    public void isEnabledWithUnknownThingUIDAndNonNullStorage() throws Exception {
        ThingUID unknownUID = new ThingUID("someBundle", "someType", "someID");

        when(storageMock.containsKey(unknownUID.getAsString())).thenReturn(false);
        when(storageServiceMock.getStorage(eq("thing_status_storage"), any(ClassLoader.class))).thenReturn(storageMock);

        ThingManagerImpl thingManager = createThingManager();

        assertTrue(thingManager.isEnabled(unknownUID));

        when(storageMock.containsKey(unknownUID.getAsString())).thenReturn(true);
        when(storageServiceMock.getStorage(eq("thing_status_storage"), any(ClassLoader.class))).thenReturn(storageMock);

        assertFalse(thingManager.isEnabled(unknownUID));
    }

    @Test
    public void removingNonExistingThingLogsError() {
        setupInterceptedLogger(ThingManagerImpl.class, LogLevel.DEBUG);

        ThingManagerImpl thingManager = createThingManager();

        thingManager.thingRemoved(thingMock, ThingTrackerEvent.THING_REMOVED);

        stopInterceptedLogger(ThingManagerImpl.class);
        assertLogMessage(ThingManagerImpl.class, LogLevel.ERROR,
                "Trying to remove thing 'test::thing', but is not tracked by ThingManager. This is a bug.");
    }

    @Test
    public void addingExistingThingLogsError() {
        when(storageServiceMock.getStorage(any(), any())).thenReturn(storageMock);
        when(storageMock.get(any())).thenReturn(null);

        setupInterceptedLogger(ThingManagerImpl.class, LogLevel.DEBUG);

        ThingManagerImpl thingManager = createThingManager();

        thingManager.thingAdded(thingMock, ThingTrackerEvent.THING_ADDED);
        thingManager.thingAdded(thingMock, ThingTrackerEvent.THING_ADDED);

        stopInterceptedLogger(ThingManagerImpl.class);
        assertLogMessage(ThingManagerImpl.class, LogLevel.ERROR,
                "A thing with UID 'test::thing' is already tracked by ThingManager. This is a bug.");
    }

    @Test
    public void handlerFactoryThrowingErrorDoesNotPropagate() {
        when(storageServiceMock.getStorage(any(), any())).thenReturn(storageMock);
        when(storageMock.get(any())).thenReturn(null);

        ThingManagerImpl thingManager = createThingManager();

        ThingHandlerFactory brokenFactory = mock(ThingHandlerFactory.class);
        when(brokenFactory.supportsThingType(any())).thenReturn(true);
        when(brokenFactory.registerHandler(any())).thenAnswer(invocation -> {
            throw missingFactoryDependency();
        });

        thingManager.addThingHandlerFactory(brokenFactory);
        assertDoesNotThrow(() -> thingManager.thingAdded(thingMock, ThingTrackerEvent.THING_ADDED));

        verify(brokenFactory, atLeastOnce()).registerHandler(any());
        // the failure must be isolated to the thing's status instead of escaping
        ArgumentCaptor<ThingStatusInfo> statusInfoCaptor = ArgumentCaptor.forClass(ThingStatusInfo.class);
        verify(thingMock, atLeastOnce()).setStatusInfo(statusInfoCaptor.capture());
        assertEquals(ThingStatusDetail.HANDLER_REGISTERING_ERROR, statusInfoCaptor.getValue().getStatusDetail());
    }

    @Test
    public void factoryWithThrowingSupportsThingTypeIsSkipped() {
        when(storageServiceMock.getStorage(any(), any())).thenReturn(storageMock);
        when(storageMock.get(any())).thenReturn(null);

        ThingManagerImpl thingManager = createThingManager();

        ThingHandlerFactory brokenFactory = mock(ThingHandlerFactory.class);
        when(brokenFactory.supportsThingType(any())).thenAnswer(invocation -> {
            throw missingFactoryDependency();
        });

        ThingHandlerFactory goodFactory = mock(ThingHandlerFactory.class);
        when(goodFactory.supportsThingType(any())).thenReturn(true);
        ThingHandler handlerMock = mock(ThingHandler.class);
        when(goodFactory.registerHandler(any())).thenReturn(handlerMock);
        stubSuccessfulInitialization(thingMock, handlerMock);

        thingManager.addThingHandlerFactory(brokenFactory);
        thingManager.addThingHandlerFactory(goodFactory);

        assertDoesNotThrow(() -> thingManager.thingAdded(thingMock, ThingTrackerEvent.THING_ADDED));
        verify(goodFactory, atLeastOnce()).registerHandler(any());
    }

    @Test
    public void addThingHandlerFactoryContinuesAfterError() {
        when(storageServiceMock.getStorage(any(), any())).thenReturn(storageMock);
        when(storageMock.get(any())).thenReturn(null);

        ThingManagerImpl thingManager = createThingManager();

        Thing thing2 = mock(Thing.class);
        when(thing2.getUID()).thenReturn(new ThingUID("test", "thing2"));
        when(thing2.getStatusInfo())
                .thenReturn(new ThingStatusInfo(ThingStatus.UNINITIALIZED, ThingStatusDetail.NONE, null));

        ThingHandlerFactory factory = mock(ThingHandlerFactory.class);
        when(factory.supportsThingType(any())).thenReturn(true);
        ThingHandler handlerMock = mock(ThingHandler.class);
        when(factory.registerHandler(any())).thenAnswer(invocation -> {
            Thing thing = invocation.getArgument(0);
            if (thing.getUID().equals(thing2.getUID())) {
                return handlerMock;
            }
            throw missingFactoryDependency();
        });
        stubSuccessfulInitialization(thing2, handlerMock);

        thingManager.thingAdded(thingMock, ThingTrackerEvent.THING_ADDED);
        thingManager.thingAdded(thing2, ThingTrackerEvent.THING_ADDED);

        assertDoesNotThrow(() -> thingManager.addThingHandlerFactory(factory));
        // both things were processed although the registration of the first one failed with an Error
        verify(factory, atLeastOnce()).registerHandler(thingMock);
        verify(factory, atLeastOnce()).registerHandler(thing2);
    }

    @Test
    public void prerequisiteCheckSurvivesErrorFromBrokenHandlerFactory() throws Exception {
        when(storageServiceMock.getStorage(any(), any())).thenReturn(storageMock);
        when(storageMock.get(any())).thenReturn(null);

        ThingTypeUID brokenTypeUID = new ThingTypeUID("test", "broken");
        ThingTypeUID goodTypeUID = new ThingTypeUID("test", "good");
        when(thingMock.getThingTypeUID()).thenReturn(brokenTypeUID);

        // initially the thing types are not in the registry, so both things are not ready
        when(thingTypeRegistryMock.getThingType(any())).thenReturn(null);

        ThingManagerImpl thingManager = createThingManager();

        ThingHandlerFactory brokenFactory = mock(ThingHandlerFactory.class);
        when(brokenFactory.supportsThingType(eq(brokenTypeUID))).thenReturn(true);
        when(brokenFactory.registerHandler(any())).thenAnswer(invocation -> {
            throw missingFactoryDependency();
        });

        Thing thing2 = mock(Thing.class);
        when(thing2.getUID()).thenReturn(new ThingUID("test", "thing2"));
        when(thing2.getThingTypeUID()).thenReturn(goodTypeUID);
        when(thing2.getStatusInfo())
                .thenReturn(new ThingStatusInfo(ThingStatus.UNINITIALIZED, ThingStatusDetail.NONE, null));

        ThingHandlerFactory goodFactory = mock(ThingHandlerFactory.class);
        when(goodFactory.supportsThingType(eq(goodTypeUID))).thenReturn(true);
        ThingHandler handlerMock = mock(ThingHandler.class);
        when(goodFactory.registerHandler(any())).thenReturn(handlerMock);
        stubSuccessfulInitialization(thing2, handlerMock);

        thingManager.thingAdded(thingMock, ThingTrackerEvent.THING_ADDED);
        thingManager.thingAdded(thing2, ThingTrackerEvent.THING_ADDED);
        thingManager.addThingHandlerFactory(brokenFactory);
        thingManager.addThingHandlerFactory(goodFactory);

        // now the thing types arrive, so both things become ready
        when(thingTypeRegistryMock.getThingType(any())).thenReturn(thingTypeMock);

        Method checkMethod = ThingManagerImpl.class.getDeclaredMethod("checkMissingPrerequisites");
        checkMethod.setAccessible(true);
        // an escaping Error here would cancel the periodically executed prerequisite check permanently
        checkMethod.invoke(thingManager);

        verify(brokenFactory, atLeastOnce()).registerHandler(thingMock);
        // the thing with the good factory was still processed although the broken one failed first
        verify(goodFactory, atLeastOnce()).registerHandler(thing2);
    }

    @Test
    public void replacingThingWithWrongUIDLogsError() {
        when(storageServiceMock.getStorage(any(), any())).thenReturn(storageMock);
        when(storageMock.get(any())).thenReturn(null);

        Thing thingMock2 = mock(Thing.class);

        when(thingMock2.getUID()).thenReturn(new ThingUID("test", "thing2"));
        when(thingMock2.getStatusInfo())
                .thenReturn(new ThingStatusInfo(ThingStatus.UNINITIALIZED, ThingStatusDetail.NONE, null));

        setupInterceptedLogger(ThingManagerImpl.class, LogLevel.DEBUG);

        ThingManagerImpl thingManager = createThingManager();

        thingManager.thingAdded(thingMock, ThingTrackerEvent.THING_ADDED);
        thingManager.thingUpdated(thingMock2, thingMock, ThingTrackerEvent.THING_ADDED);

        stopInterceptedLogger(ThingManagerImpl.class);
        assertLogMessage(ThingManagerImpl.class, LogLevel.ERROR,
                "Thing 'test::thing2' is different from thing tracked by ThingManager. This is a bug.");
    }

    @Test
    public void resolveEffectiveConfigurationNormalizesAndValidatesResolvedValues() {
        ThingManagerImpl thingManager = createThingManager();
        mockConfigDescription(ConfigDescriptionParameterBuilder.create("port", Type.INTEGER).build(),
                ConfigDescriptionParameterBuilder.create("host", Type.TEXT).build());
        Configuration raw = new Configuration(Map.of("port", "${SECRET:port}", "host", "example.org"));
        when(configurationResolverMock.resolve(raw, THING_UID.toString()))
                .thenReturn(new Configuration(Map.of("port", "8080", "host", "example.org")));

        Configuration effective = thingManager.resolveEffectiveConfiguration(thingTypeMock, THING_UID, raw);

        assertEquals(new BigDecimal(8080), effective.get("port"));
        assertEquals("example.org", effective.get("host"));
        assertEquals("${SECRET:port}", raw.get("port"));
        verify(configDescriptionValidatorMock).validate(effective.getProperties(), CONFIG_DESCRIPTION_URI);
    }

    @Test
    public void resolveEffectiveConfigurationSkipsResolverWithoutReferences() {
        ThingManagerImpl thingManager = createThingManager();
        mockConfigDescription(ConfigDescriptionParameterBuilder.create("host", Type.TEXT).build());
        Configuration raw = new Configuration(Map.of("host", "example.org"));

        Configuration effective = thingManager.resolveEffectiveConfiguration(thingTypeMock, THING_UID, raw);

        assertEquals(raw.getProperties(), effective.getProperties());
        verify(configurationResolverMock, never()).resolve(any(), any());
        verify(configDescriptionValidatorMock).validate(effective.getProperties(), CONFIG_DESCRIPTION_URI);
    }

    @Test
    public void resolveEffectiveConfigurationPassesResolutionFailures() {
        ThingManagerImpl thingManager = createThingManager();
        Configuration raw = new Configuration(Map.of("token", "${SECRET:token}"));
        VariableResolutionException failure = new VariableResolutionException(Reason.NOT_FOUND, "SECRET", "token");
        when(configurationResolverMock.resolve(raw, THING_UID.toString())).thenThrow(failure);

        VariableResolutionException exception = assertThrows(VariableResolutionException.class,
                () -> thingManager.resolveEffectiveConfiguration(thingTypeMock, THING_UID, raw));

        assertSame(failure, exception);
        verifyNoInteractions(configDescriptionValidatorMock);
    }

    @Test
    public void resolveEffectiveConfigurationKeepsResolvedValuesOutOfValidationMessages() {
        ThingManagerImpl thingManager = createThingManager();
        when(bundleContextMock.getBundle()).thenReturn(mock(Bundle.class));
        mockConfigDescription(
                ConfigDescriptionParameterBuilder.create("token", Type.TEXT).withPattern("[0-9]+").build(),
                ConfigDescriptionParameterBuilder.create("host", Type.TEXT).withPattern("[a-z.]+").build());
        Configuration raw = new Configuration(Map.of("token", "${SECRET:token}", "host", "EXAMPLE"));
        when(configurationResolverMock.resolve(raw, THING_UID.toString()))
                .thenReturn(new Configuration(Map.of("token", "s3cr3t-value", "host", "EXAMPLE")));
        doThrow(new ConfigValidationException(mock(Bundle.class), translationProviderMock,
                List.of(new ConfigValidationMessage("token", "The value {0} does not match the pattern {1}.",
                        "pattern_violated", "s3cr3t-value", "[0-9]+"),
                        new ConfigValidationMessage("host", "The value {0} does not match the pattern {1}.",
                                "pattern_violated", "EXAMPLE", "[a-z.]+"))))
                .when(configDescriptionValidatorMock).validate(any(), eq(CONFIG_DESCRIPTION_URI));

        ConfigValidationException exception = assertThrows(ConfigValidationException.class,
                () -> thingManager.resolveEffectiveConfiguration(thingTypeMock, THING_UID, raw));

        assertEquals(Map.of("token", "reference_value_invalid", "host", "value_invalid"),
                exception.getValidationMessageKeys());
        assertEquals(Map.of("token", "The resolved value of the reference is not valid (pattern_violated).", "host",
                "The value is not valid (pattern_violated)."), exception.getValidationMessages());
    }

    @Test
    public void resolveEffectiveConfigurationKeepsMessagesWithoutReferencedKeys() {
        ThingManagerImpl thingManager = createThingManager();
        mockConfigDescription(
                ConfigDescriptionParameterBuilder.create("host", Type.TEXT).withPattern("[a-z.]+").build());
        Configuration raw = new Configuration(Map.of("host", "EXAMPLE"));
        ConfigValidationException failure = new ConfigValidationException(mock(Bundle.class), translationProviderMock,
                List.of(new ConfigValidationMessage("host", "The value {0} does not match the pattern {1}.",
                        "pattern_violated", "EXAMPLE", "[a-z.]+")));
        doThrow(failure).when(configDescriptionValidatorMock).validate(any(), eq(CONFIG_DESCRIPTION_URI));

        ConfigValidationException exception = assertThrows(ConfigValidationException.class,
                () -> thingManager.resolveEffectiveConfiguration(thingTypeMock, THING_UID, raw));

        assertSame(failure, exception);
    }

    @Test
    public void resolveEffectiveConfigurationWithoutConfigDescriptionOnlyResolves() {
        ThingManagerImpl thingManager = createThingManager();
        Configuration raw = new Configuration(Map.of("port", "${SECRET:port}"));
        when(configurationResolverMock.resolve(raw, THING_UID.toString()))
                .thenReturn(new Configuration(Map.of("port", "8080")));

        Configuration effective = thingManager.resolveEffectiveConfiguration(null, THING_UID, raw);

        assertEquals("8080", effective.get("port"));
        verifyNoInteractions(configDescriptionValidatorMock);
    }

    private void mockConfigDescription(ConfigDescriptionParameter... parameters) {
        when(thingTypeMock.getConfigDescriptionURI()).thenReturn(CONFIG_DESCRIPTION_URI);
        when(configDescriptionRegistryMock.getConfigDescription(CONFIG_DESCRIPTION_URI)).thenReturn(
                ConfigDescriptionBuilder.create(CONFIG_DESCRIPTION_URI).withParameters(List.of(parameters)).build());
    }

    private Thing thingWithReference(String reference) {
        return ThingBuilder.create(new ThingTypeUID("test", "type"), THING_UID.getId())
                .withConfiguration(new Configuration(Map.of("token", reference))).build();
    }

    private ThingManagerImpl createThingManagerWithStorage() {
        when(storageServiceMock.getStorage(any(), any())).thenReturn(storageMock);
        return createThingManager();
    }

    @SuppressWarnings("unchecked")
    private ThingHandler addWithHandler(ThingManagerImpl thingManager, Thing thing) {
        when(thingTypeMock.getSupportedBridgeTypeUIDs()).thenReturn(List.of());
        ThingHandler handler = mock(ThingHandler.class);
        when(handler.getThing()).thenReturn(thing);
        ThingHandlerFactory factory = mock(ThingHandlerFactory.class);
        thingHandlerFactory = factory;
        when(factory.supportsThingType(any())).thenReturn(true);
        when(factory.registerHandler(any())).thenReturn(handler);
        when(safeCallerMock.create(any(), any())).thenAnswer(invocation -> {
            SafeCallerBuilder<Object> safeCallerBuilderMock = mock(SafeCallerBuilder.class);
            when(safeCallerBuilderMock.onTimeout(any())).thenReturn(safeCallerBuilderMock);
            when(safeCallerBuilderMock.onException(any())).thenReturn(safeCallerBuilderMock);
            when(safeCallerBuilderMock.build()).thenReturn(invocation.getArgument(0));
            return safeCallerBuilderMock;
        });
        thingManager.addThingHandlerFactory(factory);
        thingManager.thingAdded(thing, ThingTrackerEvent.THING_ADDED);
        return handler;
    }

    @SuppressWarnings("unchecked")
    private Consumer<String> referencesChangedListener() {
        ArgumentCaptor<Consumer<String>> captor = ArgumentCaptor.forClass(Consumer.class);
        verify(configurationResolverMock).addChangeListener(captor.capture());
        return captor.getValue();
    }

    @Test
    public void thingWaitsForUnavailableReference() {
        when(configurationResolverMock.resolve(any(), any()))
                .thenThrow(new VariableResolutionException(Reason.UNAVAILABLE, "SECRET", "token"));
        ThingManagerImpl thingManager = createThingManagerWithStorage();
        Thing thing = thingWithReference("${SECRET:token}");

        ThingHandler handler = addWithHandler(thingManager, thing);

        assertEquals(ThingStatus.UNINITIALIZED, thing.getStatus());
        assertEquals(ThingStatusDetail.HANDLER_CONFIGURATION_PENDING, thing.getStatusInfo().getStatusDetail());
        String description = thing.getStatusInfo().getDescription();
        assertNotNull(description);
        assertTrue(description.contains("${SECRET:token}"), description);
        verify(handler, never()).initialize();
        assertEquals(Duration.ofSeconds(10), thingManager.getResolutionRetryDelay(PENDING_THING_UID));
    }

    @Test
    public void thingWithMalformedReferenceIsNotRetried() {
        when(configurationResolverMock.resolve(any(), any()))
                .thenThrow(new VariableResolutionException(Reason.MALFORMED, "SECRET", "token"));
        ThingManagerImpl thingManager = createThingManagerWithStorage();
        Thing thing = thingWithReference("${SECRET:token}");

        addWithHandler(thingManager, thing);

        assertEquals(ThingStatusDetail.HANDLER_CONFIGURATION_PENDING, thing.getStatusInfo().getStatusDetail());
        assertNull(thingManager.getResolutionRetryDelay(PENDING_THING_UID));
    }

    @Test
    public void thingWithFailedEnvReferenceIsInitialized() {
        when(configurationResolverMock.resolve(any(), any()))
                .thenThrow(new VariableResolutionException(Reason.NOT_FOUND, "ENV", "MISSING"));
        ThingManagerImpl thingManager = createThingManagerWithStorage();
        Thing thing = thingWithReference("${ENV:MISSING}");

        ThingHandler handler = addWithHandler(thingManager, thing);

        verify(handler).initialize();
        assertNull(thingManager.getResolutionRetryDelay(PENDING_THING_UID));
    }

    @Test
    public void waitingThingIsInitializedWhenReferencesChange() {
        when(configurationResolverMock.resolve(any(), any()))
                .thenThrow(new VariableResolutionException(Reason.NO_RESOLVER, "SECRET", "token"));
        ThingManagerImpl thingManager = createThingManagerWithStorage();
        Thing thing = thingWithReference("${SECRET:token}");
        ThingHandler handler = addWithHandler(thingManager, thing);
        verify(handler, never()).initialize();
        Consumer<String> listener = referencesChangedListener();

        reset(configurationResolverMock);
        when(configurationResolverMock.resolve(any(), any()))
                .thenReturn(new Configuration(Map.of("token", "resolved-token")));
        listener.accept("SECRET");

        verify(handler, timeout(10000)).initialize();
        waitForAssert(() -> assertNull(thingManager.getResolutionRetryDelay(PENDING_THING_UID)));
    }

    @Test
    public void retryDelayDoublesWhileReferenceStaysUnavailable() {
        when(configurationResolverMock.resolve(any(), any()))
                .thenThrow(new VariableResolutionException(Reason.UNAVAILABLE, "SECRET", "token"));
        ThingManagerImpl thingManager = createThingManagerWithStorage();
        addWithHandler(thingManager, thingWithReference("${SECRET:token}"));
        Consumer<String> listener = referencesChangedListener();

        listener.accept("SECRET");
        waitForAssert(
                () -> assertEquals(Duration.ofSeconds(20), thingManager.getResolutionRetryDelay(PENDING_THING_UID)));
        listener.accept("SECRET");
        waitForAssert(
                () -> assertEquals(Duration.ofSeconds(40), thingManager.getResolutionRetryDelay(PENDING_THING_UID)));
    }

    @Test
    public void handlerWithUnresolvableConfigurationIsHeld() {
        when(configurationResolverMock.resolve(any(), any()))
                .thenReturn(new Configuration(Map.of("token", "resolved-token")));
        ThingManagerImpl thingManager = createThingManagerWithStorage();
        Thing thing = thingWithReference("${SECRET:token}");
        ThingHandler handler = addWithHandler(thingManager, thing);
        verify(handler).initialize();

        reset(configurationResolverMock);
        when(configurationResolverMock.resolve(any(), any()))
                .thenThrow(new VariableResolutionException(Reason.UNAVAILABLE, "SECRET", "token"));
        thingManager.handlerConfigurationUnresolvable(thing);

        assertEquals(ThingStatus.UNINITIALIZED, thing.getStatus());
        assertEquals(ThingStatusDetail.HANDLER_CONFIGURATION_PENDING, thing.getStatusInfo().getStatusDetail());
        assertEquals(Duration.ofSeconds(10), thingManager.getResolutionRetryDelay(PENDING_THING_UID));
        verify(handler, times(1)).initialize();
    }

    @Test
    public void handlerWithResolvableConfigurationIsInitializedAgain() {
        when(configurationResolverMock.resolve(any(), any()))
                .thenReturn(new Configuration(Map.of("token", "resolved-token")));
        ThingManagerImpl thingManager = createThingManagerWithStorage();
        Thing thing = thingWithReference("${SECRET:token}");
        ThingHandler handler = addWithHandler(thingManager, thing);

        thingManager.handlerConfigurationUnresolvable(thing);

        verify(handler, times(2)).initialize();
        assertNull(thingManager.getResolutionRetryDelay(PENDING_THING_UID));
    }

    @Test
    public void removedThingStopsWaiting() {
        when(configurationResolverMock.resolve(any(), any()))
                .thenThrow(new VariableResolutionException(Reason.UNAVAILABLE, "SECRET", "token"));
        ThingManagerImpl thingManager = createThingManagerWithStorage();
        Thing thing = thingWithReference("${SECRET:token}");
        addWithHandler(thingManager, thing);

        thingManager.thingRemoved(thing, ThingTrackerEvent.THING_REMOVED);

        assertNull(thingManager.getResolutionRetryDelay(PENDING_THING_UID));
    }

    @Test
    public void deactivateStopsListeningAndWaiting() {
        when(configurationResolverMock.resolve(any(), any()))
                .thenThrow(new VariableResolutionException(Reason.UNAVAILABLE, "SECRET", "token"));
        ThingManagerImpl thingManager = createThingManagerWithStorage();
        addWithHandler(thingManager, thingWithReference("${SECRET:token}"));
        Consumer<String> listener = referencesChangedListener();

        thingManager.deactivate();

        verify(configurationResolverMock).removeChangeListener(listener);
        assertNull(thingManager.getResolutionRetryDelay(PENDING_THING_UID));
    }

    @SuppressWarnings("unchecked")
    private Consumer<Set<String>> valuesChangedListener() {
        ArgumentCaptor<Consumer<Set<String>>> captor = ArgumentCaptor.forClass(Consumer.class);
        verify(configurationResolverMock).addValueListener(captor.capture());
        return captor.getValue();
    }

    private ThingHandler replaceHandlerOnNextRegistration(Thing thing) {
        ThingHandler next = mock(ThingHandler.class);
        when(next.getThing()).thenReturn(thing);
        ThingHandlerFactory factory = Objects.requireNonNull(thingHandlerFactory);
        when(factory.registerHandler(any())).thenReturn(next);
        return next;
    }

    @Test
    public void thingWithANewValueGetsANewHandler() {
        when(configurationResolverMock.resolve(any(), any()))
                .thenReturn(new Configuration(Map.of("token", "first-token")));
        ThingManagerImpl thingManager = createThingManagerWithStorage();
        Thing thing = thingWithReference("${SECRET:token}");
        ThingHandler handler = addWithHandler(thingManager, thing);
        ThingHandler next = replaceHandlerOnNextRegistration(thing);
        Consumer<Set<String>> listener = valuesChangedListener();

        listener.accept(Set.of("test:type:other", "test:type:thing:child"));
        listener.accept(Set.of(PENDING_THING_UID.toString()));

        verify(next, timeout(10000)).initialize();
        verify(handler, times(1)).dispose();
        verify(next, never()).dispose();
        assertSame(next, thing.getHandler());
    }

    @Test
    public void thingIsAffectedByANewValueOfItsChannel() {
        ThingManagerImpl thingManager = createThingManagerWithStorage();
        ChannelUID channelUID = new ChannelUID(PENDING_THING_UID, "channel");
        Thing thing = ThingBuilder.create(new ThingTypeUID("test", "type"), THING_UID.getId())
                .withChannel(ChannelBuilder.create(channelUID).build()).build();
        ThingHandler handler = addWithHandler(thingManager, thing);
        ThingHandler next = replaceHandlerOnNextRegistration(thing);

        valuesChangedListener().accept(Set.of(channelUID.toString()));

        verify(next, timeout(10000)).initialize();
        verify(handler).dispose();
    }

    @Test
    public void removedThingReleasesItsValues() {
        when(configurationResolverMock.resolve(any(), any()))
                .thenReturn(new Configuration(Map.of("token", "first-token")));
        ThingManagerImpl thingManager = createThingManagerWithStorage();
        Thing thing = thingWithReference("${SECRET:token}");
        addWithHandler(thingManager, thing);
        verify(configurationResolverMock, never()).release(any());

        thingManager.thingRemoved(thing, ThingTrackerEvent.THING_REMOVED);

        verify(configurationResolverMock).release(PENDING_THING_UID.toString());
    }

    @Test
    public void updatedThingReleasesItsValuesBeforeItResolvesAgain() {
        when(configurationResolverMock.resolve(any(), any()))
                .thenReturn(new Configuration(Map.of("token", "first-token")));
        ThingManagerImpl thingManager = createThingManagerWithStorage();
        Thing thing = thingWithReference("${SECRET:token}");
        ThingHandler handler = addWithHandler(thingManager, thing);
        thing.setStatusInfo(new ThingStatusInfo(ThingStatus.ONLINE, ThingStatusDetail.NONE, null));
        Thing updated = thingWithReference("${SECRET:other}");
        updated.setStatusInfo(thing.getStatusInfo());

        thingManager.thingUpdated(thing, updated, ThingTrackerEvent.THING_UPDATED);

        verify(handler).thingUpdated(updated);
        InOrder inOrder = inOrder(configurationResolverMock);
        inOrder.verify(configurationResolverMock).resolve(thing.getConfiguration(), PENDING_THING_UID.toString());
        inOrder.verify(configurationResolverMock).release(PENDING_THING_UID.toString());
        inOrder.verify(configurationResolverMock).resolve(updated.getConfiguration(), PENDING_THING_UID.toString());
    }
}
