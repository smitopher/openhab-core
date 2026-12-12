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
import java.nio.channels.SeekableByteChannel;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.Arrays;
import java.util.regex.Pattern;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.openhab.core.secrets.PlatformKeyException;

/**
 * File helpers that the platform backends share.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
final class PlatformFiles {

    // A name is also a file name, so it is limited to 255 characters
    private static final Pattern NAME_PATTERN = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._-]{0,254}");

    private PlatformFiles() {
    }

    static void checkName(String name) {
        if (!NAME_PATTERN.matcher(name).matches()) {
            throw new IllegalArgumentException("Invalid credential name '" + name + "'");
        }
    }

    /**
     * Reads a regular file without following links.
     */
    static byte[] read(Path path, int maxSize) throws PlatformKeyException {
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
}
