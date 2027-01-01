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

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.openhab.core.secrets.Secret;
import org.openhab.core.secrets.SecretInfo;
import org.openhab.core.secrets.SecretLease;
import org.openhab.core.secrets.SecretProvider;
import org.openhab.core.secrets.SecretProviderException;
import org.openhab.core.secrets.SecretShape;

/**
 * Tests for {@link SecretLeases}. The time is simulated.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
@Timeout(30)
class SecretLeasesTest {

    private static final Duration MINUTE = Duration.ofMinutes(1);
    private static final Duration GRACE = SecretLeases.GRACE.plusSeconds(1);

    /**
     * Runs tasks when their simulated time comes. Tasks without a delay run at once.
     */
    private static class Time implements SecretLeases.Scheduler {
        private record Task(Instant due, FutureTask<?> future) {
        }

        private final List<Task> tasks = new CopyOnWriteArrayList<>();
        private volatile Instant now = Instant.parse("2027-01-01T00:00:00Z");

        @Override
        public Future<?> schedule(Runnable task, Duration delay) {
            FutureTask<?> future = new FutureTask<>(task, null);
            if (delay.isZero()) {
                future.run();
            } else {
                tasks.add(new Task(now.plus(delay), future));
            }
            return future;
        }

        void advance(Duration duration) {
            Instant end = now.plus(duration);
            while (true) {
                tasks.removeIf(task -> task.future().isDone());
                Optional<Task> next = tasks.stream().filter(task -> !task.due().isAfter(end))
                        .min(Comparator.comparing(Task::due));
                if (next.isEmpty()) {
                    now = end;
                    return;
                }
                now = next.get().due();
                tasks.remove(next.get());
                next.get().future().run();
            }
        }

        long pending() {
            return tasks.stream().filter(task -> !task.future().isDone()).count();
        }
    }

    /**
     * Creates a new login for each read, as a database engine does.
     */
    private class Store implements SecretProvider {
        private final AtomicInteger reads = new AtomicInteger();
        private final List<String> calls = new CopyOnWriteArrayList<>();
        private final Set<String> open = new HashSet<>();
        private Duration duration = Duration.ofMinutes(60);
        private Duration renewed = Duration.ofMinutes(60);
        private boolean renewable = true;
        private boolean available = true;
        private boolean exists = true;
        private @Nullable String fixedPassword;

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

        private void requireAvailable() throws SecretProviderException {
            if (!available) {
                throw new SecretProviderException("sealed");
            }
        }

        @Override
        public Optional<Secret> get(String name) throws SecretProviderException {
            requireAvailable();
            if (!exists) {
                return Optional.empty();
            }
            int number = reads.incrementAndGet();
            calls.add("get");
            String password = fixedPassword;
            if (password != null) {
                return Optional
                        .of(new Secret(Map.of("username", "fixed".toCharArray(), "password", password.toCharArray()),
                                new SecretLease("", duration, false)));
            }
            open.add("lease" + number);
            return Optional.of(new Secret(
                    Map.of("username", ("user" + number).toCharArray(), "password", ("pw" + number).toCharArray()),
                    new SecretLease("lease" + number, duration, renewable)));
        }

        @Override
        public Optional<SecretLease> renew(SecretLease lease) throws SecretProviderException {
            requireAvailable();
            calls.add("renew " + lease.id());
            return renewed.isZero() ? Optional.empty() : Optional.of(new SecretLease(lease.id(), renewed, true));
        }

        @Override
        public void release(SecretLease lease) throws SecretProviderException {
            requireAvailable();
            calls.add("release " + lease.id());
            open.remove(lease.id());
        }

        @Override
        public Collection<SecretInfo> list() {
            return List.of();
        }
    }

    private final Time time = new Time();
    private final Store store = new Store();
    private volatile @Nullable SecretProvider registered = store;
    private final List<Set<String>> changes = new CopyOnWriteArrayList<>();
    private final SecretLeases leases = new SecretLeases(id -> registered, changes::add, time, () -> time.now);

    private String password(String user) throws SecretProviderException {
        return value("password", user);
    }

    private String value(String field, String user) throws SecretProviderException {
        SecretProvider provider = registered;
        assertNotNull(provider);
        try (Secret secret = leases.get(provider, "store", "login", user).orElseThrow()) {
            return new String(secret.get(field).orElseThrow());
        }
    }

    @Test
    void referencesShareOneLease() throws Exception {
        assertEquals("user1", value("username", "a"));
        assertEquals("pw1", value("password", "a"));
        assertEquals("pw1", password("b"));
        assertEquals(List.of("get"), store.calls);
    }

    @Test
    void threadsShareOneLease() throws Exception {
        ExecutorService executor = Executors.newFixedThreadPool(8);
        try {
            List<Callable<String>> calls = new ArrayList<>();
            for (int i = 0; i < 64; i++) {
                String user = "user" + i;
                calls.add(() -> password(user));
            }
            for (Future<String> result : executor.invokeAll(calls, 20, TimeUnit.SECONDS)) {
                assertEquals("pw1", result.get());
            }
        } finally {
            executor.shutdownNow();
        }
    }

    @Test
    void aLeaseIsRenewedAfterTwoThirdsOfItsTime() throws Exception {
        password("a");
        time.advance(Duration.ofMinutes(39));
        assertEquals(List.of("get"), store.calls);
        time.advance(MINUTE);
        assertEquals(List.of("get", "renew lease1"), store.calls);

        time.advance(Duration.ofHours(10));

        // a renewal is invisible to the users
        assertEquals("pw1", password("a"));
        assertEquals(List.of(), changes);
    }

    @Test
    void aNewSecretReplacesALeaseThatIsNotExtended() throws Exception {
        password("a");
        password("b");
        store.renewed = Duration.ofMinutes(29);

        time.advance(Duration.ofMinutes(40));

        assertEquals(List.of(Set.of("a", "b")), changes);
        assertEquals("pw2", password("a"));
        // the users have some time to change to the new login
        assertEquals(Set.of("lease1", "lease2"), store.open);
        time.advance(GRACE);
        assertEquals(Set.of("lease2"), store.open);
    }

    @Test
    void aLeaseThatEndedInTheStoreIsReplaced() throws Exception {
        password("a");
        store.renewed = Duration.ZERO;

        time.advance(Duration.ofMinutes(40));

        assertEquals(List.of(Set.of("a")), changes);
        assertEquals("pw2", password("a"));
    }

    @Test
    void aLeaseThatIsNotRenewableIsReplaced() throws Exception {
        store.renewable = false;
        password("a");

        time.advance(Duration.ofMinutes(40));

        assertEquals(List.of("get", "get"), store.calls);
        assertEquals(List.of(Set.of("a")), changes);
    }

    @Test
    void aFixedLoginRestartsItsUsersOnlyWithANewPassword() throws Exception {
        store.fixedPassword = "first";
        password("a");

        store.duration = Duration.ofMinutes(20);
        time.advance(Duration.ofMinutes(40));
        assertEquals(2, store.reads.get());
        assertEquals(List.of(), changes);

        // the store changes the password at the end of the time
        store.duration = Duration.ofMinutes(60);
        store.fixedPassword = "second";
        time.advance(Duration.ofMinutes(20));
        assertEquals(2, store.reads.get());
        time.advance(SecretLeases.SHORTEST_WAIT);
        assertEquals(3, store.reads.get());
        assertEquals(List.of(Set.of("a")), changes);
        assertEquals("second", password("a"));
    }

    @Test
    void anOutageDoesNotEndASecretBeforeItsLease() throws Exception {
        password("a");
        store.available = false;

        time.advance(Duration.ofMinutes(59));
        assertEquals("pw1", password("a"));

        store.available = true;
        time.advance(MINUTE);
        assertEquals("pw1", password("a"));
        assertEquals(List.of(), changes);
    }

    @Test
    void afterALongOutageTheUsersGetANewSecret() throws Exception {
        password("a");
        store.available = false;

        time.advance(Duration.ofHours(3));
        assertThrows(SecretProviderException.class, () -> password("b"));

        store.available = true;
        time.advance(SecretLeases.LONGEST_RETRY);
        assertEquals(List.of(Set.of("a")), changes);
        assertEquals("pw2", password("a"));
    }

    @Test
    void aStoreThatIsDownIsNotAskedAllTheTime() throws Exception {
        password("a");
        AtomicInteger attempts = new AtomicInteger();
        registered = new Store() {
            @Override
            public Optional<Secret> get(String name) throws SecretProviderException {
                attempts.incrementAndGet();
                throw new SecretProviderException("sealed");
            }
        };

        time.advance(Duration.ofHours(24));

        assertTrue(attempts.get() > 200, () -> attempts + " attempts");
        assertTrue(attempts.get() < 320, () -> attempts + " attempts");
    }

    @Test
    void aDeletedSecretStaysValidUntilItsLeaseEnds() throws Exception {
        store.renewable = false;
        password("a");
        store.exists = false;

        time.advance(Duration.ofMinutes(50));
        assertEquals("pw1", password("a"));
        time.advance(Duration.ofMinutes(10));
        assertEquals(Optional.empty(), leases.get(store, "store", "login", "a"));
    }

    @Test
    void aLeaseWithoutUsersIsReleased() throws Exception {
        password("a");
        password("b");
        leases.release("a");
        time.advance(GRACE);
        assertEquals(Set.of("lease1"), store.open);

        leases.release("b");
        // for example a Thing that restarts
        assertEquals("pw1", password("b"));
        time.advance(GRACE);
        assertEquals(Set.of("lease1"), store.open);

        leases.release("b");
        time.advance(GRACE);
        assertEquals(Set.of(), store.open);
        assertEquals(0, time.pending());

        assertEquals("pw2", password("b"));
    }

    @Test
    void anotherProviderServiceMeansNewSecrets() throws Exception {
        password("a");
        Store next = new Store();
        next.reads.set(10);

        registered = null;
        time.advance(MINUTE);
        registered = next;
        leases.providerAdded(next, "store");

        assertEquals(List.of(Set.of("a")), changes);
        assertEquals("pw11", password("a"));
        time.advance(GRACE);
        // the old service ended its leases itself
        assertEquals(List.of("get"), store.calls);
    }

    @Test
    void aProviderThatReturnsAfterTheLeaseEndedGivesNewSecrets() throws Exception {
        password("a");
        registered = null;
        time.advance(Duration.ofHours(2));
        assertEquals(0, time.pending());

        registered = store;
        leases.providerAdded(store, "store");

        assertEquals(List.of(Set.of("a")), changes);
        assertEquals("pw2", password("a"));
    }

    @Test
    void theSameProviderServiceKeepsItsLeases() throws Exception {
        password("a");

        leases.providerAdded(store, "store");

        assertEquals(List.of("get"), store.calls);
        assertEquals(List.of(), changes);
    }

    @Test
    void aProviderThatIsReadyAgainIsAskedAtOnce() throws Exception {
        password("a");
        store.available = false;
        time.advance(Duration.ofMinutes(45));
        store.available = true;

        leases.providerAdded(store, "store");

        assertEquals("renew lease1", store.calls.getLast());
    }

    @Test
    void veryLongAndVeryShortLeases() throws Exception {
        store.duration = Duration.ofSeconds(Long.MAX_VALUE / 4);
        store.renewable = false;
        password("a");
        time.advance(Duration.ofDays(30));
        assertEquals(1, store.reads.get());

        store.duration = Duration.ZERO;
        store.available = true;
        try (Secret secret = leases.get(store, "store", "other", "a").orElseThrow()) {
            assertNotNull(secret);
        }
        time.advance(MINUTE);
        assertTrue(store.reads.get() <= 14, () -> store.reads + " reads");
    }

    @Test
    void closeReleasesAllLeases() throws Exception {
        password("a");
        store.renewed = Duration.ofMinutes(1);
        time.advance(Duration.ofMinutes(40));
        assertEquals(Set.of("lease1", "lease2"), store.open);

        leases.close();

        assertEquals(Set.of(), store.open);
        assertThrows(SecretProviderException.class, () -> password("a"));
        time.advance(Duration.ofHours(1));
        assertEquals(2, store.reads.get());
    }

    @Test
    void closeDoesNotWaitForAStoreThatHangs() {
        SecretLeases hanging = new SecretLeases(id -> store, changes::add, (task, delay) -> new CompletableFuture<>(),
                () -> time.now);
        assertDoesNotThrow(() -> hanging.get(store, "store", "login", "a"));

        assertTimeoutPreemptively(Duration.ofSeconds(20), hanging::close);
    }

    @Test
    void callersCannotChangeTheKeptSecret() throws Exception {
        leases.get(store, "store", "login", "a").orElseThrow().close();

        assertEquals("pw1", password("a"));
    }

    @Test
    void aStoreWithoutLeasesIsAlwaysAsked() throws Exception {
        Store plain = new Store() {
            @Override
            public Set<SecretShape> getLeasedShapes() {
                return Set.of();
            }
        };

        leases.get(plain, "store", "login", "a");
        leases.get(plain, "store", "login", "a");

        assertEquals(List.of("get", "get"), plain.calls);
        assertEquals(0, time.pending());
    }
}
