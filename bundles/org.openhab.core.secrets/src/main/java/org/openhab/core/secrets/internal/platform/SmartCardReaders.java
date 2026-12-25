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

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.slf4j.LoggerFactory;

import com.sun.jna.NativeLibrary;
import com.sun.jna.Pointer;
import com.sun.jna.ptr.IntByReference;
import com.sun.jna.ptr.PointerByReference;

/**
 * Lists the smart card readers of Windows and macOS through their PC/SC service. A USB security key with a smart card
 * function is such a reader.
 * <p>
 * It only asks for the names, so it never connects to a card. The JDK has <code>javax.smartcardio</code> for this, but
 * that keeps one connection to the service until openHAB stops, and Windows stops the service without a reader.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
final class SmartCardReaders {

    private static final int SCOPE_SYSTEM = 2;
    private static final int SUCCESS = 0;
    private static final int MAX_LENGTH = 64 * 1024;

    private SmartCardReaders() {
    }

    /**
     * @return the names, or an empty list if there is no reader, no service or no JNA
     */
    static List<String> list() {
        String os = String.valueOf(System.getProperty("os.name")).toLowerCase(Locale.ROOT);
        try {
            if (os.startsWith("windows")) {
                return Native.list("winscard", "SCardListReadersA");
            }
            return os.startsWith("mac") ? Native.list("PCSC", "SCardListReaders") : List.of();
        } catch (LinkageError e) {
            LoggerFactory.getLogger(SmartCardReaders.class).debug("Cannot list the smart card readers: {}",
                    e.toString());
            return List.of();
        }
    }

    /**
     * Splits the list of names, where a null byte ends each name and another one ends the list.
     */
    static List<String> parse(byte[] names, int length) {
        return Arrays
                .stream(new String(names, 0, Math.clamp(length, 0, names.length), StandardCharsets.UTF_8).split("\\00"))
                .filter(name -> !name.isBlank()).toList();
    }

    /** Refers to JNA, so that the other class loads on hosts without it */
    private static final class Native {

        static List<String> list(String libraryName, String listFunction) {
            NativeLibrary library = NativeLibrary.getInstance(libraryName);
            PointerByReference reference = new PointerByReference();
            if (call(library, "SCardEstablishContext", SCOPE_SYSTEM, null, null, reference) != SUCCESS) {
                return List.of();
            }
            Pointer context = reference.getValue();
            try {
                IntByReference length = new IntByReference();
                if (call(library, listFunction, context, null, null, length) != SUCCESS || length.getValue() <= 0
                        || length.getValue() > MAX_LENGTH) {
                    return List.of();
                }
                byte[] names = new byte[length.getValue()];
                return call(library, listFunction, context, null, names, length) == SUCCESS
                        ? parse(names, length.getValue())
                        : List.of();
            } finally {
                call(library, "SCardReleaseContext", context);
            }
        }

        private static int call(NativeLibrary library, String function, @Nullable Object... arguments) {
            return library.getFunction(function).invokeInt(arguments);
        }
    }
}
