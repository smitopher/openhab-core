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
package org.openhab.core.secrets.internal.platform;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;
import java.util.stream.Stream;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.openhab.core.secrets.PlatformKeyException;

/**
 * Moves the values that the <code>software</code> backend sealed to a hardware backend, so a user who started without
 * hardware does not have to enter the credentials again.
 * <p>
 * All backends keep their sealed values in the same directory, so the move works in steps that can repeat after a
 * crash:
 * <ol>
 * <li>Check that the software key opens every sealed value, so values of another backend are never moved.</li>
 * <li>Rename the directory to <code>&lt;directory&gt;-software</code>. The hardware backend then starts with an empty
 * directory.</li>
 * <li>Seal every value again with the hardware backend.</li>
 * <li>Delete the software key, and then the renamed directory.</li>
 * </ol>
 * If openHAB stops during step 3, the next start repeats step 3 from the renamed directory.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
final class SoftwareMigration {

    static final String MOVED_SUFFIX = "-software";

    private SoftwareMigration() {
    }

    /**
     * The result of {@link #run}.
     *
     * @param moved the number of values that the hardware backend sealed again
     * @param failure <code>null</code> if nothing was to move or the move worked, otherwise the reason why not
     * @param warning <code>null</code>, or the reason why values stay with the software key although the target
     *            backend can be used
     */
    record Result(int moved, @Nullable String failure, @Nullable String warning) {

        Result(int moved, @Nullable String failure) {
            this(moved, failure, null);
        }
    }

    /**
     * Moves the values if a software key exists. The target backend is connected afterwards, also when nothing was to
     * move.
     *
     * @param sealedDirectory the directory of the sealed values
     * @param softwareKeyDirectory the directory of the software key file
     * @param target the hardware backend, not connected yet
     */
    static Result run(Path sealedDirectory, Path softwareKeyDirectory, PlatformBackend target) {
        Path keyFile = softwareKeyDirectory.resolve(SoftwareBackend.KEY_FILE_NAME);
        Path movedDirectory = sealedDirectory.resolveSibling(sealedDirectory.getFileName() + MOVED_SUFFIX);
        try {
            if (!Files.exists(keyFile, LinkOption.NOFOLLOW_LINKS)) {
                // A crash after step 4 deleted the key leaves values that nothing can open
                deleteTree(movedDirectory);
                return new Result(0, null);
            }
            if (!target.isWritable()) {
                // A read-only backend reads only what root sealed for it, never the values in the sealed directory,
                // so the values of the software key are unused but do no harm
                return new Result(0, null, "The software key in " + softwareKeyDirectory + " and its sealed values in "
                        + sealedDirectory + " are not used: the backend '" + target.getBackendId()
                        + "' is read-only, so openHAB cannot move the values to it. If the software backend is no"
                        + " longer used, delete " + softwareKeyDirectory + " and " + sealedDirectory + ".");
            }
            if (!Files.exists(movedDirectory, LinkOption.NOFOLLOW_LINKS)
                    && Files.exists(sealedDirectory, LinkOption.NOFOLLOW_LINKS)) {
                String failure = checkSoftwareOpensAll(sealedDirectory, softwareKeyDirectory);
                if (failure != null) {
                    return new Result(0, failure);
                }
                Files.move(sealedDirectory, movedDirectory, StandardCopyOption.ATOMIC_MOVE);
            }
            int moved = sealAgain(movedDirectory, softwareKeyDirectory, target);
            deleteTree(softwareKeyDirectory);
            deleteTree(movedDirectory);
            return new Result(moved, null);
        } catch (IOException | PlatformKeyException e) {
            return new Result(0, "Cannot move the values of the software backend to the backend '"
                    + target.getBackendId() + "': " + Pkcs11Backend.describe(e));
        }
    }

    private static @Nullable String checkSoftwareOpensAll(Path directory, Path keyDirectory)
            throws IOException, PlatformKeyException {
        SoftwareBackend source = openSoftware(directory, keyDirectory);
        try {
            for (String name : PlatformFiles.listSealedValues(directory)) {
                try {
                    source.load(name).ifPresent(value -> Arrays.fill(value, (byte) 0));
                } catch (PlatformKeyException e) {
                    return "The software key exists, but it cannot open the sealed value '" + name + "' in " + directory
                            + ", so another backend sealed it. Delete " + keyDirectory + " if the software backend is"
                            + " no longer used.";
                }
            }
            return null;
        } finally {
            source.close();
        }
    }

    private static int sealAgain(Path movedDirectory, Path keyDirectory, PlatformBackend target)
            throws IOException, PlatformKeyException {
        String reason = target.getUnavailableReason();
        if (reason != null) {
            throw new PlatformKeyException(reason);
        }
        SoftwareBackend source = openSoftware(movedDirectory, keyDirectory);
        try {
            List<String> names = PlatformFiles.listSealedValues(movedDirectory);
            for (String name : names) {
                Optional<byte[]> value = source.load(name);
                if (value.isPresent()) {
                    byte[] plaintext = value.get();
                    try {
                        target.store(name, plaintext);
                    } finally {
                        Arrays.fill(plaintext, (byte) 0);
                    }
                }
            }
            return names.size();
        } finally {
            source.close();
        }
    }

    private static SoftwareBackend openSoftware(Path directory, Path keyDirectory) throws PlatformKeyException {
        SoftwareBackend source = new SoftwareBackend(SoftwareBackend.CONFIRMATION_WORD, directory, keyDirectory, false);
        String reason = source.getUnavailableReason();
        if (reason != null) {
            throw new PlatformKeyException(reason);
        }
        return source;
    }

    private static void deleteTree(Path directory) throws IOException {
        if (!Files.exists(directory, LinkOption.NOFOLLOW_LINKS)) {
            return;
        }
        // Children sort after their directory, so the reverse order deletes the files first
        List<Path> paths;
        try (Stream<Path> walk = Files.walk(directory)) {
            paths = walk.sorted(Comparator.reverseOrder()).toList();
        }
        for (Path path : paths) {
            Files.delete(path);
        }
    }
}
