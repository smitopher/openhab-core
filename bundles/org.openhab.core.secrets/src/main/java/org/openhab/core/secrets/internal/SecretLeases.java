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

import java.time.Duration;
import java.time.Instant;
import java.time.InstantSource;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.locks.Lock;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Consumer;
import java.util.function.Function;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.openhab.core.secrets.Secret;
import org.openhab.core.secrets.SecretLease;
import org.openhab.core.secrets.SecretProvider;
import org.openhab.core.secrets.SecretProviderException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Keeps the secrets with a lease. All references to one secret share one lease, because each read can create a new
 * login in the store, and because a user name and its password must belong together. The secrets are only in memory.
 * <p>
 * A lease is renewed after two thirds of its time. When the store does not extend it any more, the secret is read
 * again,
 * and the users of the old values are named to a listener. They can use the old values for {@link #GRACE} before the
 * old
 * lease is released. A lease without users is also released after this time.
 * <p>
 * Each secret has its own lock, which is held during the calls to the store. The listener is called without a lock.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
class SecretLeases {

    static final Duration GRACE = Duration.ofMinutes(1);
    static final Duration FIRST_RETRY = Duration.ofSeconds(10);
    static final Duration LONGEST_RETRY = Duration.ofMinutes(5);
    /** Keeps a store that returns very short leases from being asked all the time */
    static final Duration SHORTEST_WAIT = Duration.ofSeconds(5);
    private static final Duration LONGEST_WAIT = Duration.ofDays(1);
    private static final Duration LONGEST_LEASE = Duration.ofDays(36500);
    private static final long CLOSE_TIMEOUT_SECONDS = 5;

    /**
     * Runs a task after a delay, without blocking the caller.
     */
    @FunctionalInterface
    interface Scheduler {
        Future<?> schedule(Runnable task, Duration delay);
    }

    private record Key(String providerId, String name) {
    }

    /**
     * A secret with its lease. The fields without <code>volatile</code> are guarded by the lock.
     */
    private static class Entry {
        final Key key;
        final Lock lock = new ReentrantLock();
        final Set<String> users = ConcurrentHashMap.newKeySet();
        volatile Instant lastUse = Instant.MIN;
        /** <code>true</code> if the entry is no longer in the map */
        boolean removed;
        @Nullable
        Held held;
        @Nullable
        Future<?> timer;
        int failures;

        Entry(Key key) {
            this.key = key;
        }
    }

    /**
     * @param provider the service that returned the secret, because a lease does not outlive its service
     * @param firstDuration the duration before any renewal
     */
    private record Held(SecretProvider provider, Secret secret, SecretLease lease, Duration firstDuration,
            Instant end) {
    }

    private record Retired(String providerId, SecretProvider provider, SecretLease lease) {
    }

    private final Logger logger = LoggerFactory.getLogger(SecretLeases.class);

    private final Map<Key, Entry> entries = new ConcurrentHashMap<>();
    private final Set<Retired> retired = ConcurrentHashMap.newKeySet();
    private final Function<String, @Nullable SecretProvider> providers;
    private final Consumer<Set<String>> valueListener;
    private final Scheduler scheduler;
    private final InstantSource clock;
    private volatile boolean closed;

    /**
     * @param providers returns the registered provider with an id
     * @param valueListener gets the UIDs of the users whose values changed
     */
    SecretLeases(Function<String, @Nullable SecretProvider> providers, Consumer<Set<String>> valueListener,
            Scheduler scheduler, InstantSource clock) {
        this.providers = providers;
        this.valueListener = valueListener;
        this.scheduler = scheduler;
        this.clock = clock;
    }

    /**
     * Returns a secret of a provider. A secret with a lease is read from the provider only if it is not known yet.
     *
     * @param user the UID of the entity that uses the secret until {@link #release(String)}
     * @return the secret, which the caller closes
     */
    Optional<Secret> get(SecretProvider provider, String providerId, String name, String user)
            throws SecretProviderException {
        if (provider.getLeasedShapes().isEmpty()) {
            return provider.get(name);
        }
        Key key = new Key(providerId, name);
        while (true) {
            Entry entry = Objects.requireNonNull(entries.computeIfAbsent(key, Entry::new));
            Set<String> affected = Set.of();
            entry.lock.lock();
            try {
                if (entry.removed) {
                    continue;
                }
                Held held = entry.held;
                if (held == null || !isSameService(held.provider(), provider)
                        || !clock.instant().isBefore(held.end())) {
                    Optional<Secret> read;
                    try {
                        read = read(provider, name);
                    } catch (SecretProviderException | RuntimeException e) {
                        removeIfUnused(entry);
                        throw e;
                    }
                    if (read.isEmpty() || read.get().getLease().isEmpty()) {
                        if (held == null) {
                            removeIfUnused(entry);
                        }
                        return read;
                    }
                    affected = replace(entry, provider, read.get());
                    held = Objects.requireNonNull(entry.held);
                }
                entry.users.add(user);
                return Optional.of(copy(held.secret()));
            } finally {
                entry.lock.unlock();
                notifyUsers(affected);
            }
        }
    }

    private Optional<Secret> read(SecretProvider provider, String name) throws SecretProviderException {
        if (closed) {
            throw new SecretProviderException("The secrets service is stopped");
        }
        return provider.get(name);
    }

    /**
     * Compares the identity, because two services can be equal but have different leases.
     */
    @SuppressWarnings("PMD.CompareObjectsWithEquals")
    private static boolean isSameService(@Nullable SecretProvider first, SecretProvider second) {
        return first == second;
    }

    private static Secret copy(Secret secret) {
        Map<String, char[]> fields = new HashMap<>();
        secret.getFieldNames().forEach(name -> secret.get(name).ifPresent(value -> fields.put(name, value)));
        return new Secret(fields, secret.getLease().orElse(null));
    }

    private static boolean sameValues(Secret first, Secret second) {
        if (!first.getFieldNames().equals(second.getFieldNames())) {
            return false;
        }
        boolean same = true;
        for (String name : first.getFieldNames()) {
            char[] one = first.get(name).orElseThrow();
            char[] other = second.get(name).orElseThrow();
            same &= Arrays.equals(one, other);
            Arrays.fill(one, '\0');
            Arrays.fill(other, '\0');
        }
        return same;
    }

    /**
     * Takes over a secret that was read from the store. The caller holds the lock.
     *
     * @return the users that have other values
     */
    private Set<String> replace(Entry entry, SecretProvider provider, Secret secret) {
        SecretLease lease = secret.getLease().orElseThrow();
        Held previous = entry.held;
        entry.held = new Held(provider, secret, lease, lease.duration(), endOf(lease));
        entry.failures = 0;
        boolean same = previous != null && sameValues(previous.secret(), secret);
        if (previous != null) {
            previous.secret().close();
            if (isSameService(previous.provider(), provider) && !same) {
                retire(entry.key.providerId(), previous);
            }
        }
        // A store that returned the same values has no new ones before the end, so it is asked again after the end
        scheduleRefresh(entry, same ? lease.duration().plus(SHORTEST_WAIT) : twoThirds(lease.duration()));
        // without a previous secret, the users have values of a lease that ended
        return same ? Set.of() : Set.copyOf(entry.users);
    }

    private Instant endOf(SecretLease lease) {
        return clock.instant().plus(limited(lease.duration()));
    }

    /**
     * Stores can return durations that are only limited by their number format.
     */
    private static Duration limited(Duration duration) {
        return duration.compareTo(LONGEST_LEASE) > 0 ? LONGEST_LEASE : duration;
    }

    private static Duration twoThirds(Duration duration) {
        return duration.dividedBy(3).multipliedBy(2);
    }

    private void scheduleRefresh(Entry entry, Duration delay) {
        Future<?> previous = entry.timer;
        if (previous != null) {
            previous.cancel(false);
        }
        if (closed) {
            return;
        }
        Duration wait = delay.compareTo(SHORTEST_WAIT) < 0 ? SHORTEST_WAIT : delay;
        // the limit keeps the timer correct after the computer slept or its clock was changed
        entry.timer = scheduler.schedule(() -> refresh(entry), wait.compareTo(LONGEST_WAIT) > 0 ? LONGEST_WAIT : wait);
    }

    /**
     * Renews the lease of a secret, or reads the secret again.
     */
    private void refresh(Entry entry) {
        Set<String> affected = Set.of();
        entry.lock.lock();
        try {
            if (closed || entry.removed) {
                return;
            }
            Held held = entry.held;
            SecretProvider provider = providers.apply(entry.key.providerId());
            if (provider == null) {
                // A provider that comes back gets a refresh from providerAdded
                if (held != null && !clock.instant().isBefore(held.end())) {
                    held.secret().close();
                    entry.held = null;
                } else if (held != null) {
                    scheduleRefresh(entry, Duration.between(clock.instant(), held.end()));
                }
                return;
            }
            affected = refresh(entry, held, provider);
        } catch (SecretProviderException | RuntimeException e) {
            retry(entry, e);
        } finally {
            entry.lock.unlock();
            notifyUsers(affected);
        }
    }

    private Set<String> refresh(Entry entry, @Nullable Held held, SecretProvider provider)
            throws SecretProviderException {
        if (held != null && isSameService(held.provider(), provider) && clock.instant().isBefore(held.end())) {
            if (entry.failures == 0 && !isDue(held)) {
                scheduleRefresh(entry, untilRefresh(held));
                return Set.of();
            }
            if (held.lease().renewable()) {
                Optional<SecretLease> renewed = provider.renew(held.lease());
                if (renewed.isPresent()) {
                    SecretLease lease = renewed.get();
                    entry.held = new Held(provider, held.secret(), lease, held.firstDuration(), endOf(lease));
                    if (lease.duration().multipliedBy(2).compareTo(held.firstDuration()) >= 0) {
                        entry.failures = 0;
                        scheduleRefresh(entry, twoThirds(lease.duration()));
                        return Set.of();
                    }
                }
            }
        }
        Optional<Secret> read = read(provider, entry.key.name());
        if (read.isEmpty()) {
            throw new SecretProviderException("The secret does not exist any more");
        }
        if (read.get().getLease().isEmpty()) {
            read.get().close();
            throw new SecretProviderException("The secret has no lease any more");
        }
        return replace(entry, provider, read.get());
    }

    /**
     * Tells if the time to refresh came. It did not if a long wait was split.
     */
    private boolean isDue(Held held) {
        return untilRefresh(held).compareTo(SHORTEST_WAIT) <= 0;
    }

    private Duration untilRefresh(Held held) {
        Duration remaining = Duration.between(clock.instant(), held.end());
        return remaining.minus(limited(held.lease().duration()).dividedBy(3));
    }

    private void retry(Entry entry, Exception e) {
        Duration delay = FIRST_RETRY.multipliedBy(1L << Math.min(entry.failures, 5));
        if (delay.compareTo(LONGEST_RETRY) > 0) {
            delay = LONGEST_RETRY;
        }
        Held held = entry.held;
        if (held != null) {
            Duration remaining = Duration.between(clock.instant(), held.end());
            if (!remaining.isNegative() && !remaining.isZero() && remaining.dividedBy(2).compareTo(delay) < 0) {
                delay = remaining.dividedBy(2);
            }
        }
        // only the first failure of an outage is a warning
        if (entry.failures++ == 0) {
            logger.warn("Cannot renew the secret '{}' of the provider '{}': {}", entry.key.name(),
                    entry.key.providerId(), message(e));
        } else {
            logger.debug("Cannot renew the secret '{}' of the provider '{}': {}", entry.key.name(),
                    entry.key.providerId(), message(e));
        }
        scheduleRefresh(entry, delay);
    }

    private static String message(Exception e) {
        // other exceptions are bugs of a provider, and their message could contain a value
        return e instanceof SecretProviderException ? String.valueOf(e.getMessage()) : e.getClass().getName();
    }

    private void notifyUsers(Set<String> users) {
        if (!users.isEmpty() && !closed) {
            valueListener.accept(users);
        }
    }

    /**
     * Reads the secrets of a provider that appeared, if they came from another service or if they need it.
     */
    void providerAdded(SecretProvider provider, String providerId) {
        for (Entry entry : entries.values()) {
            if (entry.key.providerId().equals(providerId)) {
                scheduler.schedule(() -> refreshAfterReturn(entry, provider), Duration.ZERO);
            }
        }
    }

    private void refreshAfterReturn(Entry entry, SecretProvider provider) {
        entry.lock.lock();
        try {
            Held held = entry.held;
            if (held != null && isSameService(held.provider(), provider) && entry.failures == 0) {
                return;
            }
        } finally {
            entry.lock.unlock();
        }
        refresh(entry);
    }

    /**
     * Ends the use of all secrets by an entity. It can use them again with {@link #get}.
     */
    void release(String user) {
        for (Entry entry : entries.values()) {
            if (entry.users.remove(user) && entry.users.isEmpty()) {
                entry.lastUse = clock.instant();
                // a little later, because the timer and the clock can differ
                scheduler.schedule(() -> removeAfterGrace(entry), GRACE.plusSeconds(1));
            }
        }
    }

    private void removeAfterGrace(Entry entry) {
        entry.lock.lock();
        try {
            if (clock.instant().isBefore(entry.lastUse.plus(GRACE))) {
                // used and released again in the meantime, so a later task is scheduled
                return;
            }
            removeIfUnused(entry);
        } finally {
            entry.lock.unlock();
        }
    }

    private void removeIfUnused(Entry entry) {
        if (entry.removed || !entry.users.isEmpty()) {
            return;
        }
        entry.removed = true;
        entries.remove(entry.key, entry);
        Future<?> timer = entry.timer;
        if (timer != null) {
            timer.cancel(false);
        }
        Held held = entry.held;
        entry.held = null;
        if (held != null) {
            held.secret().close();
            releaseLease(new Retired(entry.key.providerId(), held.provider(), held.lease()));
        }
    }

    private void retire(String providerId, Held held) {
        if (held.lease().id().isEmpty() || !clock.instant().isBefore(held.end())) {
            return;
        }
        Retired lease = new Retired(providerId, held.provider(), held.lease());
        retired.add(lease);
        scheduler.schedule(() -> {
            if (retired.remove(lease)) {
                releaseLease(lease);
            }
        }, GRACE);
    }

    private void releaseLease(Retired lease) {
        // a provider that was unregistered ended its leases itself
        if (lease.lease().id().isEmpty() || !isSameService(providers.apply(lease.providerId()), lease.provider())) {
            return;
        }
        try {
            lease.provider().release(lease.lease());
        } catch (SecretProviderException | RuntimeException e) {
            logger.debug("Cannot release a lease, so it ends by itself: {}", message(e));
        }
    }

    /**
     * Releases all leases. This waits a few seconds at most, because a lease that is not released ends by itself.
     */
    void close() {
        closed = true;
        List<Future<?>> tasks = new ArrayList<>();
        for (Entry entry : entries.values()) {
            tasks.add(scheduler.schedule(() -> {
                entry.lock.lock();
                try {
                    entry.users.clear();
                    removeIfUnused(entry);
                } finally {
                    entry.lock.unlock();
                }
            }, Duration.ZERO));
        }
        for (Retired lease : Set.copyOf(retired)) {
            if (retired.remove(lease)) {
                tasks.add(scheduler.schedule(() -> releaseLease(lease), Duration.ZERO));
            }
        }
        await(tasks);
    }

    private void await(Collection<Future<?>> tasks) {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(CLOSE_TIMEOUT_SECONDS);
        for (Future<?> task : tasks) {
            try {
                task.get(Math.max(0, deadline - System.nanoTime()), TimeUnit.NANOSECONDS);
            } catch (TimeoutException e) {
                logger.debug("Not all leases were released in time, so they end by themselves");
                return;
            } catch (ExecutionException e) {
                logger.debug("Cannot release a lease: {}", String.valueOf(e.getCause()));
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            }
        }
    }
}
