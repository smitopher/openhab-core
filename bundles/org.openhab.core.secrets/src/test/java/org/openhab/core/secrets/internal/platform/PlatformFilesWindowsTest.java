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

import static org.junit.jupiter.api.Assertions.*;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryFlag;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.UserPrincipal;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;
import org.openhab.core.secrets.PlatformKeyException;

/**
 * Tests the access control lists that {@link PlatformFiles#write} sets on Windows.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
@EnabledOnOs(OS.WINDOWS)
public class PlatformFilesWindowsTest {

    private static final String NAME = "org.openhab.secrets.openbao";

    private @TempDir @NonNullByDefault({}) Path tempDir;

    @Test
    public void restrictsTheDirectoryAndTheBlobToTheOwner() throws PlatformKeyException, IOException {
        Path directory = tempDir.resolve("platform");

        PlatformFiles.write(directory, NAME, new byte[] { 1, 2, 3 });
        PlatformFiles.write(directory, NAME, new byte[] { 4, 5 });

        UserPrincipal owner = Files.getOwner(directory.resolve(NAME));
        assertOwnerOnly(directory, owner, Set.of(AclEntryFlag.FILE_INHERIT, AclEntryFlag.DIRECTORY_INHERIT));
        assertOwnerOnly(directory.resolve(NAME), owner, Set.of());
        assertArrayEquals(new byte[] { 4, 5 }, Files.readAllBytes(directory.resolve(NAME)));
    }

    @Test
    public void restrictsADirectoryAndBlobsThatExist() throws PlatformKeyException, IOException {
        Path directory = Files.createDirectories(tempDir.resolve("platform"));
        Path existing = Files.write(directory.resolve("org.openhab.secrets.other"), new byte[] { 4 });
        UserPrincipal everyone = directory.getFileSystem().getUserPrincipalLookupService()
                .lookupPrincipalByGroupName("Everyone");
        addReadAccess(directory, everyone);
        addReadAccess(existing, everyone);

        PlatformFiles.write(directory, NAME, new byte[] { 1, 2, 3 });

        UserPrincipal owner = Files.getOwner(directory.resolve(NAME));
        assertOwnerOnly(directory, owner, Set.of(AclEntryFlag.FILE_INHERIT, AclEntryFlag.DIRECTORY_INHERIT));
        assertOwnerOnly(existing, owner, Set.of());
    }

    private static void addReadAccess(Path path, UserPrincipal principal) throws IOException {
        AclFileAttributeView view = Objects
                .requireNonNull(Files.getFileAttributeView(path, AclFileAttributeView.class));
        List<AclEntry> acl = new ArrayList<>(view.getAcl());
        acl.add(AclEntry.newBuilder().setType(AclEntryType.ALLOW).setPrincipal(principal)
                .setPermissions(AclEntryPermission.READ_DATA).build());
        view.setAcl(acl);
    }

    private static void assertOwnerOnly(Path path, UserPrincipal owner, Set<AclEntryFlag> flags) throws IOException {
        List<AclEntry> acl = Objects.requireNonNull(Files.getFileAttributeView(path, AclFileAttributeView.class))
                .getAcl();
        assertEquals(1, acl.size(), path + ": " + acl);
        AclEntry entry = acl.get(0);
        assertEquals(AclEntryType.ALLOW, entry.type());
        assertEquals(owner, entry.principal());
        assertEquals(EnumSet.allOf(AclEntryPermission.class), entry.permissions());
        assertEquals(flags, entry.flags());
    }
}
