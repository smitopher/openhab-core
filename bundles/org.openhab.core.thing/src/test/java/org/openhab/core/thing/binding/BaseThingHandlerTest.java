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
package org.openhab.core.thing.binding;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyMap;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;

import java.math.BigDecimal;
import java.util.List;
import java.util.Map;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.parallel.Execution;
import org.junit.jupiter.api.parallel.ExecutionMode;
import org.junit.jupiter.api.parallel.ResourceAccessMode;
import org.junit.jupiter.api.parallel.ResourceLock;
import org.openhab.core.config.core.ConfigUtil;
import org.openhab.core.config.core.Configuration;
import org.openhab.core.config.core.validation.ConfigValidationException;
import org.openhab.core.config.core.validation.ConfigValidationMessage;
import org.openhab.core.config.core.variable.VariableResolutionException;
import org.openhab.core.config.core.variable.VariableResolutionException.Reason;
import org.openhab.core.thing.Channel;
import org.openhab.core.thing.ChannelUID;
import org.openhab.core.thing.Thing;
import org.openhab.core.thing.ThingStatus;
import org.openhab.core.thing.ThingStatusDetail;
import org.openhab.core.thing.ThingStatusInfo;
import org.openhab.core.thing.ThingTypeUID;
import org.openhab.core.thing.ThingUID;
import org.openhab.core.thing.binding.builder.ChannelBuilder;
import org.openhab.core.thing.binding.builder.ThingBuilder;
import org.openhab.core.types.Command;
import org.osgi.framework.Bundle;
import org.slf4j.LoggerFactory;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;

/**
 * Tests for {@link BaseThingHandler}.
 *
 * @author Florian Hotze - Initial contribution
 * @author Christopher Smith - Tests that configuration logs show keys only
 * @author Christopher Smith - Tests for resolution through the framework
 * @author Christopher Smith - Tests that saved configurations keep variable references
 * @author Christopher Smith - Tests for resolved channel configurations
 */
@Execution(ExecutionMode.SAME_THREAD)
@ResourceLock(value = "org.openhab.core.config.core.ConfigUtil", mode = ResourceAccessMode.READ_WRITE)
@NonNullByDefault
class BaseThingHandlerTest {

    private static final ThingTypeUID THING_TYPE_UID = new ThingTypeUID("test:type");
    private static final ThingUID THING_UID = new ThingUID(THING_TYPE_UID, "thing");

    private @NonNullByDefault({}) ThingHandlerCallback callback;
    private @NonNullByDefault({}) TestThingHandler handler;
    private @NonNullByDefault({}) ListAppender<ILoggingEvent> logAppender;

    private static class TestThingHandler extends BaseThingHandler {
        public TestThingHandler(Thing thing) {
            super(thing);
        }

        @Override
        public void handleCommand(ChannelUID channelUID, Command command) {
        }

        private int initializeCount;

        @Override
        public void initialize() {
            initializeCount++;
        }

        public void replaceThing(Thing thing) {
            setThing(thing);
        }
    }

    private static class ConfigUtilAccessor extends ConfigUtil {
        static void setEnv(Map<String, String> values) {
            setEnvProvider(values::get);
        }

        static void resetEnv() {
            setEnvProvider(System::getenv);
        }
    }

    @BeforeEach
    public void setup() throws Exception {
        callback = mock(ThingHandlerCallback.class);
        Thing thing = ThingBuilder.create(THING_TYPE_UID, THING_UID.getId())
                .withConfiguration(new Configuration(Map.of("p1", "${ENV:VAR}", "p2", "${ENV:FOO}"))).build();
        handler = new TestThingHandler(thing);
        handler.setCallback(callback);

        ConfigUtilAccessor.setEnv(Map.of("VAR", "resolved-var", "FOO", "resolved-foo", "BAR", "resolved-bar"));

        logAppender = new ListAppender<>();
        logAppender.start();
        ((Logger) LoggerFactory.getLogger(BaseThingHandler.class)).addAppender(logAppender);
    }

    @AfterEach
    public void tearDown() throws Exception {
        ((Logger) LoggerFactory.getLogger(BaseThingHandler.class)).detachAppender(logAppender);
        ConfigUtilAccessor.resetEnv();
    }

    private static final String PLAIN_VALUE = "plain-value-must-not-be-logged";

    private Configuration configWithUnresolvableVariable() {
        return new Configuration(Map.of("p1", "${ENV:MISSING}", "p2", PLAIN_VALUE));
    }

    private ConfigValidationException validationExceptionWithValue() {
        return new ConfigValidationException(mock(Bundle.class), null, List.of(new ConfigValidationMessage("p2",
                "The value {0} does not match the pattern.", "pattern_violated", PLAIN_VALUE)));
    }

    private void assertLoggedMessageKey() {
        assertTrue(
                logAppender.list.stream().anyMatch(event -> event.getFormattedMessage().contains("pattern_violated")),
                "Expected the message key in the log");
    }

    private void assertLoggedKeysWithoutValues() {
        List<String> messages = logAppender.list.stream().map(ILoggingEvent::getFormattedMessage).toList();
        assertFalse(messages.isEmpty(), "Expected a log message");
        messages.forEach(message -> {
            assertTrue(message.contains("p2"), message);
            assertFalse(message.contains(PLAIN_VALUE), message);
        });
    }

    @Test
    public void testGetConfigLogsKeysOnlyWhenResolutionFails() {
        TestThingHandler newHandler = new TestThingHandler(
                handler.editThing().withConfiguration(configWithUnresolvableVariable()).build());

        newHandler.getConfig();

        assertLoggedKeysWithoutValues();
    }

    @Test
    public void testSetThingLogsKeysOnlyWhenResolutionFails() {
        handler.replaceThing(handler.editThing().withConfiguration(configWithUnresolvableVariable()).build());

        assertLoggedKeysWithoutValues();
    }

    @Test
    public void testUpdateThingLogsKeysOnlyWhenResolutionFails() {
        handler.updateThing(handler.editThing().withConfiguration(configWithUnresolvableVariable()).build());

        assertLoggedKeysWithoutValues();
        verify(callback, never()).thingUpdated(any());
    }

    @Test
    public void testUpdateThingLogsKeysOnlyWhenValidationFails() {
        doThrow(validationExceptionWithValue()).when(callback).validateConfigurationParameters(any(Thing.class),
                anyMap());

        handler.updateThing(handler.editThing()
                .withConfiguration(new Configuration(Map.of("p1", "value", "p2", PLAIN_VALUE))).build());

        assertLoggedKeysWithoutValues();
        assertLoggedMessageKey();
        verify(callback, never()).thingUpdated(any());
    }

    private Thing thingWithChannelConfiguration(Configuration channelConfiguration) {
        Channel channel = ChannelBuilder.create(new ChannelUID(THING_UID, "channel"))
                .withConfiguration(channelConfiguration).build();
        return handler.editThing().withChannel(channel).build();
    }

    @Test
    public void testUpdateThingLogsChannelAndKeysOnlyWhenChannelValidationFails() {
        doThrow(validationExceptionWithValue()).when(callback).validateConfigurationParameters(any(Channel.class),
                anyMap());

        handler.updateThing(thingWithChannelConfiguration(new Configuration(Map.of("p2", PLAIN_VALUE))));

        assertLoggedKeysWithoutValues();
        assertLoggedMessageKey();
        assertTrue(logAppender.list.getFirst().getFormattedMessage().contains("test:type:thing:channel"));
        verify(callback, never()).thingUpdated(any());
    }

    @Test
    public void testUpdateConfigurationLogsKeysOnlyWhenResolutionFails() {
        handler.updateConfiguration(configWithUnresolvableVariable());

        assertLoggedKeysWithoutValues();
        verify(callback, never()).thingUpdated(any());
    }

    @Test
    public void testUpdateConfigurationLogsKeysOnlyWhenValidationFails() {
        doThrow(validationExceptionWithValue()).when(callback).validateConfigurationParameters(any(Thing.class),
                anyMap());

        handler.updateConfiguration(new Configuration(Map.of("p1", "value", "p2", PLAIN_VALUE)));

        assertLoggedKeysWithoutValues();
        assertLoggedMessageKey();
        verify(callback, never()).thingUpdated(any());
    }

    @Test
    public void testGetConfig() {
        Configuration config = handler.getConfig();
        assertEquals("resolved-var", config.get("p1"));
        assertEquals("resolved-foo", config.get("p2"));
    }

    public static class ConfigClass {
        public String p1 = "";
        public String p2 = "";
    }

    @Test
    public void testGetConfigAs() {
        ConfigClass config = handler.getConfig().as(ConfigClass.class);
        assertEquals("resolved-var", config.p1);
        assertEquals("resolved-foo", config.p2);
    }

    @Test
    public void testResolvedConfigAfterThingUpdate() {
        // Notify the handler: Thing updated with new configuration
        Thing thing = handler.editThing()
                .withConfiguration(new Configuration(Map.of("p1", "${ENV:FOO}", "p2", "${ENV:BAR}"))).build();
        handler.thingUpdated(thing);

        assertEquals("resolved-foo", handler.getConfig().get("p1"));
        assertEquals("resolved-bar", handler.getConfig().get("p2"));
    }

    @Test
    public void testResolvedConfigAfterSetThing() {
        handler.getConfig();
        Thing thing = handler.editThing()
                .withConfiguration(new Configuration(Map.of("p1", "${ENV:FOO}", "p2", "${ENV:BAR}"))).build();

        handler.replaceThing(thing);

        assertEquals("resolved-foo", handler.getConfig().get("p1"));
        assertEquals("resolved-bar", handler.getConfig().get("p2"));
    }

    @Test
    public void testResolvedConfigAfterUpdateThing() {
        // Action: Update the Thing with new configuration
        Thing newThing = ThingBuilder.create(THING_TYPE_UID, THING_UID.getId())
                .withConfiguration(new Configuration(Map.of("p1", "${ENV:FOO}", "p2", "${ENV:BAR}"))).build();
        handler.updateThing(newThing);

        assertEquals("resolved-foo", handler.getConfig().get("p1"));
        assertEquals("resolved-bar", handler.getConfig().get("p2"));
    }

    @Test
    public void testResolvedConfigAfterConfigurationUpdate() {
        // Action: Update the configuration
        Configuration newConfig = new Configuration(Map.of("p1", "${ENV:FOO}", "p2", "${ENV:BAR}"));
        handler.updateConfiguration(newConfig);

        assertEquals("resolved-foo", handler.getConfig().get("p1"));
        assertEquals("resolved-bar", handler.getConfig().get("p2"));
    }

    @Test
    public void testHandleConfigurationUpdate() {
        handler.handleConfigurationUpdate(Map.of("p1", "${ENV:VAR}_suffix"));

        assertEquals("resolved-var_suffix", handler.getConfig().get("p1"));
        assertEquals("resolved-foo", handler.getConfig().get("p2"));
    }

    @Test
    public void testUpdateStatusDerivesStatusFromDetail() {
        Map<ThingStatusDetail, ThingStatus> expectedStatuses = Map.ofEntries(
                Map.entry(ThingStatusDetail.NOT_YET_READY, ThingStatus.UNINITIALIZED),
                Map.entry(ThingStatusDetail.HANDLER_MISSING_ERROR, ThingStatus.UNINITIALIZED),
                Map.entry(ThingStatusDetail.HANDLER_REGISTERING_ERROR, ThingStatus.UNINITIALIZED),
                Map.entry(ThingStatusDetail.HANDLER_INITIALIZING_ERROR, ThingStatus.UNINITIALIZED),
                Map.entry(ThingStatusDetail.HANDLER_CONFIGURATION_PENDING, ThingStatus.UNINITIALIZED),
                Map.entry(ThingStatusDetail.BRIDGE_UNINITIALIZED, ThingStatus.UNINITIALIZED),
                Map.entry(ThingStatusDetail.DISABLED, ThingStatus.UNINITIALIZED),
                Map.entry(ThingStatusDetail.CONFIGURATION_PENDING, ThingStatus.ONLINE),
                Map.entry(ThingStatusDetail.COMMUNICATION_ERROR, ThingStatus.OFFLINE),
                Map.entry(ThingStatusDetail.CONFIGURATION_ERROR, ThingStatus.OFFLINE),
                Map.entry(ThingStatusDetail.AUTHORIZATION_PENDING, ThingStatus.OFFLINE),
                Map.entry(ThingStatusDetail.BRIDGE_OFFLINE, ThingStatus.OFFLINE),
                Map.entry(ThingStatusDetail.FIRMWARE_UPDATING, ThingStatus.OFFLINE),
                Map.entry(ThingStatusDetail.DUTY_CYCLE, ThingStatus.OFFLINE),
                Map.entry(ThingStatusDetail.GONE, ThingStatus.OFFLINE));

        expectedStatuses.forEach((detail, status) -> {
            handler.updateStatus(detail, "description");
            verify(callback).statusUpdated(handler.getThing(), new ThingStatusInfo(status, detail, "description"));
            clearInvocations(callback);
        });
    }

    @Test
    public void testUpdateStatusRejectsNoneDetail() {
        assertThrows(IllegalArgumentException.class, () -> handler.updateStatus(ThingStatusDetail.NONE, "description"));
        assertThrows(IllegalArgumentException.class,
                () -> handler.updateStatus(ThingStatusDetail.ONLINE.NONE, "description"));
        assertThrows(IllegalArgumentException.class,
                () -> handler.updateStatus(ThingStatusDetail.OFFLINE.NONE, "description"));
        verifyNoInteractions(callback);
    }

    @Test
    public void testUpdateStatusWithoutDetail() {
        handler.updateStatus(ThingStatus.ONLINE);

        verify(callback).statusUpdated(handler.getThing(),
                new ThingStatusInfo(ThingStatus.ONLINE, ThingStatusDetail.NONE, null));
    }

    @Test
    public void testUpdateStatusWithoutDetailWithDescription() {
        handler.updateStatus(ThingStatus.ONLINE, "online description");
        handler.updateStatus(ThingStatus.OFFLINE, "offline description");

        verify(callback).statusUpdated(handler.getThing(),
                new ThingStatusInfo(ThingStatus.ONLINE, ThingStatusDetail.NONE, "online description"));
        verify(callback).statusUpdated(handler.getThing(),
                new ThingStatusInfo(ThingStatus.OFFLINE, ThingStatusDetail.NONE, "offline description"));
    }

    @Test
    @SuppressWarnings("removal")
    public void testLegacyUpdateStatusPreservesDescriptionWithoutDetail() {
        handler.updateStatus(ThingStatus.ONLINE, ThingStatusDetail.NONE, "legacy description");

        verify(callback).statusUpdated(handler.getThing(),
                new ThingStatusInfo(ThingStatus.ONLINE, ThingStatusDetail.NONE, "legacy description"));
    }

    private TestThingHandler handlerWith(Map<String, Object> configuration) {
        Thing thing = ThingBuilder.create(THING_TYPE_UID, THING_UID.getId())
                .withConfiguration(new Configuration(configuration)).build();
        TestThingHandler subject = new TestThingHandler(thing);
        subject.setCallback(callback);
        return subject;
    }

    private static VariableResolutionException unavailable(String namespace, String expression) {
        return new VariableResolutionException(Reason.UNAVAILABLE, namespace, expression);
    }

    @Test
    public void testGetConfigResolvesThroughCallback() {
        TestThingHandler subject = handlerWith(Map.of("token", "${SECRET:token}", "port", "${ENV:PORT}"));
        when(callback.resolveConfiguration(eq(subject.getThing()), any(Configuration.class)))
                .thenReturn(new Configuration(Map.of("token", "resolved-token", "port", new BigDecimal(8080))));

        assertEquals("resolved-token", subject.getConfig().get("token"));
        assertEquals(new BigDecimal(8080), subject.getConfig().get("port"));
        assertEquals("${SECRET:token}", subject.getThing().getConfiguration().get("token"));
        // the resolved configuration is cached
        verify(callback, times(1)).resolveConfiguration(any(Thing.class), any(Configuration.class));
    }

    @Test
    public void testGetConfigIsResolvedAgainAfterDirectThingAssignment() {
        TestThingHandler subject = handlerWith(Map.of("token", "${SECRET:token}"));
        when(callback.resolveConfiguration(any(Thing.class), any(Configuration.class)))
                .thenReturn(new Configuration(Map.of("token", "first")));
        assertEquals("first", subject.getConfig().get("token"));

        // some add-ons assign the field in thingUpdated() instead of calling setThing()
        subject.thing = subject.editThing().withConfiguration(new Configuration(Map.of("token", "${SECRET:other}")))
                .build();
        when(callback.resolveConfiguration(any(Thing.class), any(Configuration.class)))
                .thenReturn(new Configuration(Map.of("token", "second")));

        assertEquals("second", subject.getConfig().get("token"));
    }

    @Test
    public void testGetConfigWithoutReferencesDoesNotCallCallback() {
        TestThingHandler subject = handlerWith(Map.of("host", "example.org"));

        assertEquals("example.org", subject.getConfig().get("host"));
        verifyNoInteractions(callback);
    }

    @Test
    public void testGetConfigThrowsWhenSecretCannotBeResolved() {
        TestThingHandler subject = handlerWith(Map.of("token", "${SECRET:token}"));
        when(callback.resolveConfiguration(any(Thing.class), any(Configuration.class)))
                .thenThrow(unavailable("SECRET", "token"));

        assertThrows(VariableResolutionException.class, subject::getConfig);
        // the failure is not cached, so a later call can succeed
        reset(callback);
        when(callback.resolveConfiguration(any(Thing.class), any(Configuration.class)))
                .thenReturn(new Configuration(Map.of("token", "resolved-token")));
        assertEquals("resolved-token", subject.getConfig().get("token"));
    }

    @Test
    public void testGetConfigThrowsWhenResolvedValueIsInvalid() {
        TestThingHandler subject = handlerWith(Map.of("token", "${SECRET:token}"));
        when(callback.resolveConfiguration(any(Thing.class), any(Configuration.class)))
                .thenThrow(validationExceptionWithValue());

        assertThrows(ConfigValidationException.class, subject::getConfig);
    }

    @Test
    public void testGetConfigKeepsRawConfigWhenOnlyEnvFails() {
        TestThingHandler subject = handlerWith(Map.of("p1", "${ENV:MISSING}", "p2", PLAIN_VALUE));
        when(callback.resolveConfiguration(any(Thing.class), any(Configuration.class)))
                .thenThrow(unavailable("ENV", "MISSING"));

        assertEquals("${ENV:MISSING}", subject.getConfig().get("p1"));
        assertLoggedKeysWithoutValues();
    }

    @Test
    public void testGetConfigWarnsOncePerConfigurationWhenEnvFails() {
        TestThingHandler subject = handlerWith(Map.of("p1", "${ENV:MISSING}"));
        when(callback.resolveConfiguration(any(Thing.class), any(Configuration.class)))
                .thenThrow(unavailable("ENV", "MISSING"));

        subject.getConfig();
        subject.getConfig();
        assertEquals(1, warnings());

        subject.thing = subject.editThing().withConfiguration(new Configuration(Map.of("p1", "${ENV:OTHER}"))).build();
        subject.getConfig();
        assertEquals(2, warnings());
    }

    private long warnings() {
        return logAppender.list.stream().filter(event -> event.getLevel() == Level.WARN).count();
    }

    @Test
    public void testGetConfigThrowsWhenEnvFailsNextToSecret() {
        TestThingHandler subject = handlerWith(Map.of("p1", "${ENV:MISSING}", "token", "${SECRET:token}"));
        when(callback.resolveConfiguration(any(Thing.class), any(Configuration.class)))
                .thenThrow(unavailable("ENV", "MISSING"));

        assertThrows(VariableResolutionException.class, subject::getConfig);
    }

    @Test
    public void testGetConfigWithoutCallbackRejectsSecret() {
        Thing thing = ThingBuilder.create(THING_TYPE_UID, THING_UID.getId())
                .withConfiguration(new Configuration(Map.of("token", "${SECRET:token}"))).build();
        TestThingHandler subject = new TestThingHandler(thing);

        VariableResolutionException exception = assertThrows(VariableResolutionException.class, subject::getConfig);
        assertEquals(Reason.NO_RESOLVER, exception.getReason());
    }

    @Test
    public void testUpdateConfigurationKeepsReferenceWhenSecretIsUnavailable() {
        TestThingHandler subject = handlerWith(Map.of("host", "example.org"));
        when(callback.resolveConfiguration(any(Thing.class), any(Configuration.class)))
                .thenThrow(unavailable("SECRET", "token"));

        subject.updateConfiguration(new Configuration(Map.of("host", "example.org", "token", "${SECRET:token}")));

        verify(callback).thingUpdated(subject.getThing());
        assertEquals("${SECRET:token}", subject.getThing().getConfiguration().get("token"));
        assertThrows(VariableResolutionException.class, subject::getConfig);
    }

    @Test
    public void testUpdateConfigurationBlockedWhenEnvFails() {
        TestThingHandler subject = handlerWith(Map.of("host", "example.org"));
        when(callback.resolveConfiguration(any(Thing.class), any(Configuration.class)))
                .thenThrow(unavailable("ENV", "MISSING"));

        subject.updateConfiguration(new Configuration(Map.of("host", "${ENV:MISSING}")));

        verify(callback, never()).thingUpdated(any());
        assertEquals("example.org", subject.getThing().getConfiguration().get("host"));
    }

    @Test
    public void testUpdateConfigurationWhileOldSecretIsUnavailable() {
        TestThingHandler subject = handlerWith(Map.of("token", "${SECRET:token}"));
        when(callback.resolveConfiguration(any(Thing.class), any(Configuration.class)))
                .thenThrow(unavailable("SECRET", "token"));

        subject.updateConfiguration(new Configuration(Map.of("host", "example.org")));

        verify(callback).thingUpdated(subject.getThing());
        assertEquals("example.org", subject.getConfig().get("host"));
    }

    @Test
    public void testHandleConfigurationUpdateRejectsInvalidResolvedValue() {
        TestThingHandler subject = handlerWith(Map.of("host", "example.org"));
        when(callback.resolveConfiguration(any(Thing.class), any(Configuration.class)))
                .thenThrow(validationExceptionWithValue());

        assertThrows(ConfigValidationException.class,
                () -> subject.handleConfigurationUpdate(Map.of("token", "${SECRET:token}")));
        verify(callback, never()).thingUpdated(any());
        verify(callback, never()).validateConfigurationParameters(any(Thing.class), anyMap());
    }

    @Test
    public void testHandleConfigurationUpdateAcceptsUnavailableSecret() {
        TestThingHandler subject = handlerWith(Map.of("host", "example.org"));
        when(callback.resolveConfiguration(any(Thing.class), any(Configuration.class)))
                .thenThrow(unavailable("SECRET", "token"));

        subject.handleConfigurationUpdate(Map.of("token", "${SECRET:token}"));

        verify(callback).thingUpdated(subject.getThing());
        assertEquals("${SECRET:token}", subject.getThing().getConfiguration().get("token"));
    }

    @Test
    public void testHandleConfigurationUpdateHandsOverUnresolvableConfiguration() {
        TestThingHandler subject = handlerWith(Map.of("host", "example.org"));
        subject.getThing().setStatusInfo(new ThingStatusInfo(ThingStatus.ONLINE, ThingStatusDetail.NONE, null));
        when(callback.resolveConfiguration(any(Thing.class), any(Configuration.class)))
                .thenThrow(unavailable("SECRET", "token"));

        subject.handleConfigurationUpdate(Map.of("token", "${SECRET:token}"));

        verify(callback).configurationUnresolvable(subject.getThing());
        assertEquals(0, subject.initializeCount);
        assertEquals("${SECRET:token}", subject.getThing().getConfiguration().get("token"));
    }

    @Test
    public void testHandleConfigurationUpdateReinitializesWithResolvableConfiguration() {
        TestThingHandler subject = handlerWith(Map.of("host", "example.org"));
        subject.getThing().setStatusInfo(new ThingStatusInfo(ThingStatus.ONLINE, ThingStatusDetail.NONE, null));
        when(callback.resolveConfiguration(any(Thing.class), any(Configuration.class)))
                .thenReturn(new Configuration(Map.of("host", "example.org", "token", "resolved-token")));

        subject.handleConfigurationUpdate(Map.of("token", "${SECRET:token}"));

        verify(callback, never()).configurationUnresolvable(any());
        assertEquals(1, subject.initializeCount);
    }

    @Test
    public void testUpdateThingResolvesChannelReferences() {
        TestThingHandler subject = handlerWith(Map.of("host", "example.org"));
        Channel channel = ChannelBuilder.create(new ChannelUID(THING_UID, "channel"))
                .withConfiguration(new Configuration(Map.of("key", "${SECRET:key}"))).build();
        Thing newThing = ThingBuilder.create(THING_TYPE_UID, THING_UID.getId())
                .withConfiguration(new Configuration(Map.of("host", "example.org"))).withChannel(channel).build();
        when(callback.resolveConfiguration(any(Channel.class), any(Configuration.class)))
                .thenReturn(new Configuration(Map.of("key", "resolved-key")));

        subject.updateThing(newThing);

        verify(callback).resolveConfiguration(channel, channel.getConfiguration());
        verify(callback, never()).validateConfigurationParameters(any(Channel.class), anyMap());
        verify(callback).thingUpdated(newThing);
    }

    private static final ChannelUID CHANNEL_UID = new ChannelUID(THING_UID, "channel");

    public static class ChannelTestConfig {
        public String key = "";
    }

    private TestThingHandler handlerWithChannel(Map<String, Object> channelConfiguration) {
        Channel channel = ChannelBuilder.create(CHANNEL_UID).withConfiguration(new Configuration(channelConfiguration))
                .build();
        Thing thing = ThingBuilder.create(THING_TYPE_UID, THING_UID.getId()).withChannel(channel).build();
        TestThingHandler subject = new TestThingHandler(thing);
        subject.setCallback(callback);
        return subject;
    }

    @Test
    public void testGetChannelConfigResolvesThroughCallback() {
        TestThingHandler subject = handlerWithChannel(Map.of("key", "${SECRET:key}"));
        when(callback.resolveConfiguration(any(Channel.class), any(Configuration.class)))
                .thenReturn(new Configuration(Map.of("key", "resolved-key")));

        assertEquals("resolved-key", subject.getChannelConfig(CHANNEL_UID).get("key"));
        assertEquals("resolved-key", subject.getChannelConfigAs(CHANNEL_UID, ChannelTestConfig.class).key);
        Channel channel = subject.getThing().getChannel(CHANNEL_UID);
        assertNotNull(channel);
        assertEquals("${SECRET:key}", channel.getConfiguration().get("key"));
        // the resolved configuration is cached
        verify(callback, times(1)).resolveConfiguration(any(Channel.class), any(Configuration.class));
    }

    @Test
    public void testGetChannelConfigWithoutReferencesDoesNotCallCallback() {
        TestThingHandler subject = handlerWithChannel(Map.of("key", "value"));

        assertEquals("value", subject.getChannelConfig(CHANNEL_UID).get("key"));
        verifyNoInteractions(callback);
    }

    @Test
    public void testGetChannelConfigRejectsUnknownChannel() {
        TestThingHandler subject = handlerWithChannel(Map.of("key", "value"));

        assertThrows(IllegalArgumentException.class,
                () -> subject.getChannelConfig(new ChannelUID(THING_UID, "unknown")));
    }

    @Test
    public void testGetChannelConfigThrowsWhenSecretCannotBeResolved() {
        TestThingHandler subject = handlerWithChannel(Map.of("key", "${SECRET:key}"));
        when(callback.resolveConfiguration(any(Channel.class), any(Configuration.class)))
                .thenThrow(unavailable("SECRET", "key"));

        assertThrows(VariableResolutionException.class, () -> subject.getChannelConfig(CHANNEL_UID));
        // the failure is not cached, so a later call can succeed
        reset(callback);
        when(callback.resolveConfiguration(any(Channel.class), any(Configuration.class)))
                .thenReturn(new Configuration(Map.of("key", "resolved-key")));
        assertEquals("resolved-key", subject.getChannelConfig(CHANNEL_UID).get("key"));
    }

    @Test
    public void testGetChannelConfigKeepsRawConfigWhenOnlyEnvFails() {
        TestThingHandler subject = handlerWithChannel(Map.of("key", "${ENV:MISSING}"));
        when(callback.resolveConfiguration(any(Channel.class), any(Configuration.class)))
                .thenThrow(unavailable("ENV", "MISSING"));

        assertEquals("${ENV:MISSING}", subject.getChannelConfig(CHANNEL_UID).get("key"));
    }

    @Test
    public void testGetChannelConfigWarnsOncePerConfigurationWhenEnvFails() {
        TestThingHandler subject = handlerWithChannel(Map.of("key", "${ENV:MISSING}"));
        when(callback.resolveConfiguration(any(Channel.class), any(Configuration.class)))
                .thenThrow(unavailable("ENV", "MISSING"));

        subject.getChannelConfig(CHANNEL_UID);
        subject.getChannelConfig(CHANNEL_UID);
        assertEquals(1, warnings());

        subject.thing = withChannelConfiguration(subject, new Configuration(Map.of("key", "${ENV:OTHER}")));
        subject.getChannelConfig(CHANNEL_UID);
        assertEquals(2, warnings());
    }

    @Test
    public void testGetChannelConfigIsResolvedAgainAfterThingChange() {
        TestThingHandler subject = handlerWithChannel(Map.of("key", "${SECRET:key}"));
        when(callback.resolveConfiguration(any(Channel.class), any(Configuration.class)))
                .thenReturn(new Configuration(Map.of("key", "first")));
        assertEquals("first", subject.getChannelConfig(CHANNEL_UID).get("key"));

        Channel changed = ChannelBuilder.create(CHANNEL_UID)
                .withConfiguration(new Configuration(Map.of("key", "${SECRET:other}"))).build();
        subject.replaceThing(subject.editThing().withoutChannel(CHANNEL_UID).withChannel(changed).build());
        when(callback.resolveConfiguration(any(Channel.class), any(Configuration.class)))
                .thenReturn(new Configuration(Map.of("key", "second")));

        assertEquals("second", subject.getChannelConfig(CHANNEL_UID).get("key"));
    }

    @Test
    public void testGetChannelConfigIsResolvedAgainAfterDirectThingAssignment() {
        TestThingHandler subject = handlerWithChannel(Map.of("key", "${SECRET:key}"));
        when(callback.resolveConfiguration(any(Channel.class), any(Configuration.class)))
                .thenReturn(new Configuration(Map.of("key", "first")));
        assertEquals("first", subject.getChannelConfig(CHANNEL_UID).get("key"));

        // some add-ons assign the field in thingUpdated() instead of calling setThing()
        subject.thing = withChannelConfiguration(subject, new Configuration(Map.of("key", "${SECRET:other}")));
        when(callback.resolveConfiguration(any(Channel.class), any(Configuration.class)))
                .thenReturn(new Configuration(Map.of("key", "second")));

        assertEquals("second", subject.getChannelConfig(CHANNEL_UID).get("key"));
    }

    @Test
    public void testGetChannelConfigIsResolvedAgainAfterUpdateThing() {
        TestThingHandler subject = handlerWithChannel(Map.of("key", "${SECRET:key}"));
        when(callback.resolveConfiguration(any(Channel.class), any(Configuration.class)))
                .thenReturn(new Configuration(Map.of("key", "first")));
        assertEquals("first", subject.getChannelConfig(CHANNEL_UID).get("key"));

        subject.updateThing(withChannelConfiguration(subject, new Configuration(Map.of("key", "${SECRET:other}"))));
        when(callback.resolveConfiguration(any(Channel.class), any(Configuration.class)))
                .thenReturn(new Configuration(Map.of("key", "second")));

        assertEquals("${SECRET:other}", storedChannelValue(subject, "key"));
        assertEquals("second", subject.getChannelConfig(CHANNEL_UID).get("key"));
    }

    @Test
    public void testUpdateConfigurationKeepsReferencesOfResolvedValues() {
        TestThingHandler subject = handlerWith(
                Map.of("token", "${SECRET:token}", "port", "${ENV:PORT}", "host", "example.org"));
        when(callback.resolveConfiguration(any(Thing.class), any(Configuration.class))).thenReturn(new Configuration(
                Map.of("token", "resolved-token", "port", new BigDecimal(8080), "host", "example.org")));

        Configuration configuration = subject.getConfig();
        configuration.put("host", "example.com");
        configuration.put("port", 8080);
        subject.updateConfiguration(configuration);

        Configuration saved = subject.getThing().getConfiguration();
        assertEquals("${SECRET:token}", saved.get("token"));
        assertEquals("${ENV:PORT}", saved.get("port"));
        assertEquals("example.com", saved.get("host"));
        verify(callback).thingUpdated(subject.getThing());
    }

    @Test
    public void testUpdateConfigurationKeepsReferenceWithoutCachedResolution() {
        TestThingHandler subject = handlerWith(Map.of("url", "https://${ENV:HOST}/api"));
        when(callback.resolveConfiguration(any(Thing.class), any(Configuration.class)))
                .thenReturn(new Configuration(Map.of("url", "https://example.org/api")));

        subject.updateConfiguration(new Configuration(Map.of("url", "https://example.org/api")));

        assertEquals("https://${ENV:HOST}/api", subject.getThing().getConfiguration().get("url"));
    }

    @Test
    public void testUpdateConfigurationKeepsReferenceOfUnnormalizedValue() {
        // the callback mock does not resolve, so only ${ENV:} is resolved, to text
        ConfigUtilAccessor.setEnv(Map.of("PORT", "8080", "TLS", "true"));
        TestThingHandler subject = handlerWith(Map.of("port", "${ENV:PORT}", "tls", "${ENV:TLS}"));

        subject.updateConfiguration(new Configuration(Map.of("port", 8080, "tls", true)));

        assertEquals("${ENV:PORT}", subject.getThing().getConfiguration().get("port"));
        assertEquals("${ENV:TLS}", subject.getThing().getConfiguration().get("tls"));
    }

    @Test
    public void testUpdateConfigurationReplacesReferenceWithOtherValue() {
        TestThingHandler subject = handlerWith(Map.of("token", "${SECRET:token}"));
        when(callback.resolveConfiguration(any(Thing.class), any(Configuration.class)))
                .thenReturn(new Configuration(Map.of("token", "resolved-token")));

        subject.updateConfiguration(new Configuration(Map.of("token", "new-token")));

        assertEquals("new-token", subject.getThing().getConfiguration().get("token"));
    }

    @Test
    public void testUpdateConfigurationReplacesUnresolvableReference() {
        TestThingHandler subject = handlerWith(Map.of("token", "${SECRET:token}"));
        when(callback.resolveConfiguration(any(Thing.class), any(Configuration.class)))
                .thenThrow(unavailable("SECRET", "token"));

        subject.updateConfiguration(new Configuration(Map.of("token", "new-token")));

        assertEquals("new-token", subject.getThing().getConfiguration().get("token"));
    }

    @Test
    public void testUpdateConfigurationKeepsReferenceDuringOutage() {
        TestThingHandler subject = handlerWith(Map.of("token", "${SECRET:token}", "host", "example.org"));
        when(callback.resolveConfiguration(any(Thing.class), any(Configuration.class)))
                .thenReturn(new Configuration(Map.of("token", "resolved-token", "host", "example.org")))
                .thenThrow(unavailable("SECRET", "token"));

        // the handler reads its configuration once and saves it again and again
        Configuration configuration = subject.getConfig();
        for (String host : List.of("a.example.org", "b.example.org")) {
            configuration.put("host", host);
            subject.updateConfiguration(configuration);
            assertEquals("${SECRET:token}", subject.getThing().getConfiguration().get("token"));
            assertEquals(host, subject.getThing().getConfiguration().get("host"));
        }

        configuration.put("token", "new-token");
        subject.updateConfiguration(configuration);
        assertEquals("new-token", subject.getThing().getConfiguration().get("token"));
    }

    @Test
    public void testUpdateThingKeepsChannelReferenceDuringOutage() {
        TestThingHandler subject = handlerWithChannel(Map.of("key", "${SECRET:key}"));
        when(callback.resolveConfiguration(any(Channel.class), any(Configuration.class)))
                .thenReturn(new Configuration(Map.of("key", "resolved-key"))).thenThrow(unavailable("SECRET", "key"));

        Configuration configuration = subject.getChannelConfig(CHANNEL_UID);
        for (String added : List.of("1", "2")) {
            configuration.put("added", added);
            subject.updateThing(withChannelConfiguration(subject, configuration));
            assertEquals("${SECRET:key}", storedChannelValue(subject, "key"));
            assertEquals(added, storedChannelValue(subject, "added"));
        }
    }

    @Test
    public void testHandleConfigurationUpdateReplacesReferenceWithLiteral() {
        TestThingHandler subject = handlerWith(Map.of("token", "${SECRET:token}"));
        when(callback.resolveConfiguration(any(Thing.class), any(Configuration.class)))
                .thenReturn(new Configuration(Map.of("token", "resolved-token")));

        subject.handleConfigurationUpdate(Map.of("token", "new-token"));

        assertEquals("new-token", subject.getThing().getConfiguration().get("token"));
    }

    @Test
    public void testUpdateThingKeepsReferencesOfResolvedValues() {
        TestThingHandler subject = handlerWith(Map.of("token", "${SECRET:token}"));
        when(callback.resolveConfiguration(any(Thing.class), any(Configuration.class)))
                .thenReturn(new Configuration(Map.of("token", "resolved-token")));

        Thing newThing = subject.editThing().withConfiguration(subject.getConfig()).build();
        subject.updateThing(newThing);

        verify(callback).thingUpdated(newThing);
        assertEquals("${SECRET:token}", subject.getThing().getConfiguration().get("token"));
    }

    private static Thing withChannelConfiguration(TestThingHandler subject, Configuration configuration) {
        Channel channel = subject.getThing().getChannel(CHANNEL_UID);
        assertNotNull(channel);
        return subject.editThing().withoutChannel(CHANNEL_UID)
                .withChannel(ChannelBuilder.create(channel).withConfiguration(configuration).build()).build();
    }

    private static @Nullable Object storedChannelValue(TestThingHandler subject, String key) {
        Channel channel = subject.getThing().getChannel(CHANNEL_UID);
        assertNotNull(channel);
        return channel.getConfiguration().get(key);
    }

    @Test
    public void testUpdateThingKeepsChannelReferencesOfResolvedValues() {
        TestThingHandler subject = handlerWithChannel(Map.of("key", "${SECRET:key}", "port", "${ENV:PORT}"));
        when(callback.resolveConfiguration(any(Channel.class), any(Configuration.class)))
                .thenReturn(new Configuration(Map.of("key", "resolved-key", "port", new BigDecimal(8080))));

        Configuration configuration = subject.getChannelConfig(CHANNEL_UID);
        configuration.put("port", 8080);
        configuration.put("added", "value");
        Thing newThing = withChannelConfiguration(subject, configuration);
        subject.updateThing(newThing);

        verify(callback).thingUpdated(newThing);
        assertEquals("${SECRET:key}", storedChannelValue(subject, "key"));
        assertEquals("${ENV:PORT}", storedChannelValue(subject, "port"));
        assertEquals("value", storedChannelValue(subject, "added"));
    }

    @Test
    public void testUpdateThingKeepsChannelReferenceWithoutCachedResolution() {
        TestThingHandler subject = handlerWithChannel(Map.of("key", "${SECRET:key}"));
        when(callback.resolveConfiguration(any(Channel.class), any(Configuration.class)))
                .thenReturn(new Configuration(Map.of("key", "resolved-key")));

        subject.updateThing(withChannelConfiguration(subject, new Configuration(Map.of("key", "resolved-key"))));

        assertEquals("${SECRET:key}", storedChannelValue(subject, "key"));
    }

    @Test
    public void testUpdateThingReplacesChannelReferenceWithOtherValue() {
        TestThingHandler subject = handlerWithChannel(Map.of("key", "${SECRET:key}"));
        when(callback.resolveConfiguration(any(Channel.class), any(Configuration.class)))
                .thenReturn(new Configuration(Map.of("key", "resolved-key")));

        subject.updateThing(withChannelConfiguration(subject, new Configuration(Map.of("key", "new-key"))));

        assertEquals("new-key", storedChannelValue(subject, "key"));
    }

    @Test
    public void testUpdateThingStoresNewChannelAsPassed() {
        TestThingHandler subject = handlerWithChannel(Map.of("key", "value"));
        ChannelUID newChannelUID = new ChannelUID(THING_UID, "new");
        Thing newThing = subject.editThing().withChannel(ChannelBuilder.create(newChannelUID)
                .withConfiguration(new Configuration(Map.of("key", "literal"))).build()).build();

        subject.updateThing(newThing);

        Channel stored = subject.getThing().getChannel(newChannelUID);
        assertNotNull(stored);
        assertEquals("literal", stored.getConfiguration().get("key"));
        verify(callback, never()).resolveConfiguration(any(Channel.class), any(Configuration.class));
    }
}
