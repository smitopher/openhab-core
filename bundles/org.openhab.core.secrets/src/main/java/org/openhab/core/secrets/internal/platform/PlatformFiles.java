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
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.channels.SeekableByteChannel;
import java.nio.file.AccessDeniedException;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryFlag;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.FileAttribute;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.nio.file.attribute.UserPrincipal;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.openhab.core.secrets.PlatformKeyException;
import org.slf4j.LoggerFactory;

/**
 * File helpers that the platform backends and the built-in encryption share.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
public final class PlatformFiles {

    // A name is also a file name, so it is limited to 255 characters
    private static final Pattern NAME_PATTERN = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._-]{0,254}");

    private PlatformFiles() {
    }

    static void checkName(String name) {
        if (!isValidName(name)) {
            throw new IllegalArgumentException("Invalid credential name '" + name + "'");
        }
    }

    static boolean isValidName(String name) {
        return NAME_PATTERN.matcher(name).matches();
    }

    /**
     * Counts the sealed values in a directory: the regular files with a valid name. Temporary files of
     * {@link #write(Path, String, byte[])} start with a dot, so they do not count.
     *
     * @return the number of sealed values, or 0 if the directory does not exist
     */
    static long countSealedValues(Path directory) throws IOException {
        return listSealedValues(directory).size();
    }

    /**
     * Lists the names of the sealed values in a directory, see {@link #countSealedValues(Path)}.
     *
     * @return the names, or an empty list if the directory does not exist
     */
    static List<String> listSealedValues(Path directory) throws IOException {
        if (!Files.isDirectory(directory, LinkOption.NOFOLLOW_LINKS)) {
            return List.of();
        }
        try (Stream<Path> files = Files.list(directory)) {
            return files.filter(path -> Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS))
                    .map(path -> String.valueOf(path.getFileName())).filter(PlatformFiles::isValidName).sorted()
                    .toList();
        }
    }

    /**
     * Reads a regular file without following links.
     */
    public static byte[] read(Path path, int maxSize) throws PlatformKeyException {
        try {
            BasicFileAttributes attributes = Files.readAttributes(path, BasicFileAttributes.class,
                    LinkOption.NOFOLLOW_LINKS);
            if (!attributes.isRegularFile()) {
                throw new PlatformKeyException("'" + path + "' is not a regular file");
            }
            try (SeekableByteChannel channel = Files.newByteChannel(path, StandardOpenOption.READ,
                    LinkOption.NOFOLLOW_LINKS)) {
                long size = channel.size();
                if (size > maxSize) {
                    throw new PlatformKeyException("'" + path + "' is larger than " + maxSize + " bytes");
                }
                byte[] content = new byte[(int) size];
                ByteBuffer buffer = ByteBuffer.wrap(content);
                int count;
                do {
                    count = channel.read(buffer);
                } while (count >= 0 && buffer.hasRemaining());
                if (buffer.hasRemaining()) {
                    byte[] shorter = Arrays.copyOf(content, buffer.position());
                    Arrays.fill(content, (byte) 0);
                    return shorter;
                }
                return content;
            }
        } catch (IOException e) {
            throw new PlatformKeyException("Cannot read '" + path + "'", e);
        }
    }

    /**
     * Checks the permissions that {@link #write(Path, String, byte[])} gives to a file.
     *
     * @return <code>false</code> if another account can have access to the file
     */
    public static boolean isOwnerOnly(Path path) throws PlatformKeyException {
        try {
            Set<String> views = path.getFileSystem().supportedFileAttributeViews();
            if (views.contains("posix")) {
                return PosixFilePermissions.fromString("rwx------")
                        .containsAll(Files.getPosixFilePermissions(path, LinkOption.NOFOLLOW_LINKS));
            }
            if (!views.contains("acl")) {
                return true;
            }
            UserPrincipal owner = Files.getOwner(path, LinkOption.NOFOLLOW_LINKS);
            return Files.getFileAttributeView(path, AclFileAttributeView.class, LinkOption.NOFOLLOW_LINKS).getAcl()
                    .stream().allMatch(entry -> owner.equals(entry.principal()));
        } catch (IOException e) {
            throw new PlatformKeyException("Cannot read the permissions of '" + path + "'", e);
        }
    }

    /**
     * Writes the blob to a temporary file, forces it to disk and renames it, so a crash or power loss never leaves a
     * partial blob.
     */
    public static void write(Path directory, String name, byte[] blob) throws PlatformKeyException {
        Set<String> views = FileSystems.getDefault().supportedFileAttributeViews();
        boolean posix = views.contains("posix");
        boolean acl = !posix && views.contains("acl");
        Path temporary = null;
        try {
            if (posix) {
                Set<PosixFilePermission> ownerOnly = PosixFilePermissions.fromString("rwx------");
                Files.createDirectories(directory, PosixFilePermissions.asFileAttribute(ownerOnly));
                // The directory may exist from an older installation or a restored backup
                Files.setPosixFilePermissions(directory, ownerOnly);
            } else {
                Files.createDirectories(directory);
            }
            // A valid name never starts with a dot, so the temporary file cannot replace another blob
            FileAttribute<?>[] attributes = posix
                    ? new FileAttribute<?>[] {
                            PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")) }
                    : new FileAttribute<?>[0];
            temporary = Files.createTempFile(directory, ".", ".tmp", attributes);
            if (acl) {
                // The new, empty file has the default owner of the account that runs openHAB. The directory can have
                // another owner, for example after a restore from a backup. For an elevated administrator, Windows
                // makes the Administrators group the default owner.
                UserPrincipal owner = Files.getOwner(temporary);
                restrictToOwner(temporary, owner);
                try {
                    restrictToOwner(directory, owner);
                    restrictExistingFiles(directory, owner);
                } catch (AccessDeniedException e) {
                    // An administrator restored the directory for the account of a service, which may write to it, but
                    // not change its permissions. The new file is protected nevertheless.
                    LoggerFactory.getLogger(PlatformFiles.class).warn(
                            "Cannot restrict the access to {}, because it belongs to another account. To protect the files that are already in it, make the account that runs openHAB their owner.",
                            directory);
                }
            }
            try (FileChannel channel = FileChannel.open(temporary, StandardOpenOption.WRITE)) {
                ByteBuffer buffer = ByteBuffer.wrap(blob);
                while (buffer.hasRemaining()) {
                    channel.write(buffer);
                }
                channel.force(true);
            }
            Files.move(temporary, directory.resolve(name), StandardCopyOption.ATOMIC_MOVE,
                    StandardCopyOption.REPLACE_EXISTING);
            temporary = null;
            forceDirectory(directory);
        } catch (IOException e) {
            throw new PlatformKeyException("Cannot write the sealed value '" + name + "' to " + directory, e);
        } finally {
            if (temporary != null) {
                try {
                    Files.deleteIfExists(temporary);
                } catch (IOException e) {
                    LoggerFactory.getLogger(PlatformFiles.class).debug("Cannot delete the temporary file '{}': {}",
                            temporary, e.getMessage());
                }
            }
        }
    }

    /**
     * Forces the rename to disk. Linux supports this, but some platforms cannot open a directory, and then the rename
     * reaches the disk with the next file system sync.
     */
    /**
     * Replaces the access control list of a file or directory on Windows with one entry that gives the owner full
     * access, like the POSIX permissions <code>rwx------</code>. A directory passes the entry to the files and
     * directories that are created in it. Windows does not apply the new list to files that already exist in a
     * directory.
     */
    static void restrictToOwner(Path path, UserPrincipal owner) throws IOException {
        if (!Files.getFileStore(path).supportsFileAttributeView(AclFileAttributeView.class)) {
            throw new IOException("'" + path + "' has no access control list");
        }
        AclFileAttributeView view = Files.getFileAttributeView(path, AclFileAttributeView.class,
                LinkOption.NOFOLLOW_LINKS);
        AclEntry.Builder entry = AclEntry.newBuilder().setType(AclEntryType.ALLOW).setPrincipal(owner)
                .setPermissions(EnumSet.allOf(AclEntryPermission.class));
        if (Files.isDirectory(path, LinkOption.NOFOLLOW_LINKS)) {
            entry.setFlags(AclEntryFlag.FILE_INHERIT, AclEntryFlag.DIRECTORY_INHERIT);
        }
        view.setAcl(List.of(entry.build()));
    }

    /**
     * Windows does not pass a new access control list of a directory to the files in it, and every account can open a
     * file by its path, so the files that already exist also get the restricted list.
     */
    private static void restrictExistingFiles(Path directory, UserPrincipal owner) throws IOException {
        try (Stream<Path> files = Files.list(directory)) {
            for (Path file : (Iterable<Path>) files.filter(path -> Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS))
                    .filter(path -> isValidName(String.valueOf(path.getFileName())))::iterator) {
                restrictToOwner(file, owner);
            }
        }
    }

    private static void forceDirectory(Path directory) {
        try (FileChannel channel = FileChannel.open(directory, StandardOpenOption.READ)) {
            channel.force(true);
        } catch (IOException e) {
            LoggerFactory.getLogger(PlatformFiles.class).debug("Cannot force the directory '{}' to disk: {}", directory,
                    e.getMessage());
        }
    }
}
