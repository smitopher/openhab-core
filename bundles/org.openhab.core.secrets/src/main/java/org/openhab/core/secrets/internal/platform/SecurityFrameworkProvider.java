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
import java.security.GeneralSecurityException;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;

import com.sun.jna.Library;
import com.sun.jna.Native;
import com.sun.jna.NativeLibrary;
import com.sun.jna.Pointer;
import com.sun.jna.ptr.IntByReference;
import com.sun.jna.ptr.PointerByReference;

/**
 * Calls the Security framework of macOS through JNA to use P-256 keys in the Secure Enclave.
 * <p>
 * The keys are not permanent, so the framework adds no keychain item and needs no keychain entitlement. A key is
 * loaded again from its token object ID, the attribute <code>toid</code>. Without that attribute,
 * <code>SecKeyCreateWithData</code> creates a new key instead of loading one, so the caller must compare the public key
 * with the one that it expects.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
final class SecurityFrameworkProvider implements SecureEnclaveProvider {

    private static final int UTF8 = 0x08000100;
    private static final long CF_NUMBER_SINT32 = 3;
    private static final int P256_KEY_SIZE_IN_BITS = 256;
    // kSecAttrTokenOID is not exported, but its value is this attribute name
    private static final String TOKEN_OBJECT_ID_ATTRIBUTE = "toid";

    /**
     * The functions of the CoreFoundation framework. Every object that a <code>Create</code> or <code>Copy</code>
     * function returns is released with <code>CFRelease</code>.
     */
    interface CoreFoundation extends Library {
        Pointer CFDictionaryCreateMutable(@Nullable Pointer allocator, long capacity, Pointer keyCallBacks,
                Pointer valueCallBacks);

        void CFDictionarySetValue(Pointer dictionary, Pointer key, Pointer value);

        @Nullable
        Pointer CFDictionaryGetValue(Pointer dictionary, Pointer key);

        Pointer CFNumberCreate(@Nullable Pointer allocator, long type, IntByReference value);

        Pointer CFDataCreate(@Nullable Pointer allocator, byte[] bytes, long length);

        long CFDataGetLength(Pointer data);

        Pointer CFDataGetBytePtr(Pointer data);

        Pointer CFStringCreateWithCString(@Nullable Pointer allocator, String string, int encoding);

        boolean CFStringGetCString(Pointer string, byte[] buffer, long bufferSize, int encoding);

        long CFGetTypeID(Pointer object);

        long CFDataGetTypeID();

        long CFStringGetTypeID();

        @Nullable
        Pointer CFErrorCopyDescription(Pointer error);

        long CFErrorGetCode(Pointer error);

        void CFRelease(Pointer object);
    }

    /**
     * The functions of the Security framework.
     */
    interface Security extends Library {
        @Nullable
        Pointer SecKeyCreateRandomKey(Pointer parameters, PointerByReference error);

        @Nullable
        Pointer SecKeyCreateWithData(Pointer keyData, Pointer attributes, PointerByReference error);

        @Nullable
        Pointer SecKeyCopyAttributes(Pointer key);

        @Nullable
        Pointer SecKeyCopyPublicKey(Pointer key);

        @Nullable
        Pointer SecKeyCopyExternalRepresentation(Pointer key, PointerByReference error);

        @Nullable
        Pointer SecKeyCopyKeyExchangeResult(Pointer privateKey, Pointer algorithm, Pointer publicKey,
                Pointer parameters, PointerByReference error);
    }

    // Loads the frameworks on first use, so hosts without them can load this class
    private static final class Frameworks {
        static final CoreFoundation CF = Native.load("CoreFoundation", CoreFoundation.class);
        static final Security SECURITY = Native.load("Security", Security.class);
        static final NativeLibrary CF_LIBRARY = NativeLibrary.getInstance("CoreFoundation");
        static final NativeLibrary SECURITY_LIBRARY = NativeLibrary.getInstance("Security");
    }

    private final CoreFoundation cf = Frameworks.CF;
    private final Security security = Frameworks.SECURITY;
    private final Pointer keyCallBacks = Frameworks.CF_LIBRARY
            .getGlobalVariableAddress("kCFTypeDictionaryKeyCallBacks");
    private final Pointer valueCallBacks = Frameworks.CF_LIBRARY
            .getGlobalVariableAddress("kCFTypeDictionaryValueCallBacks");
    private final Pointer booleanFalse = cfConstant("kCFBooleanFalse");
    private final Pointer attrKeyType = secConstant("kSecAttrKeyType");
    private final Pointer keyTypeEc = secConstant("kSecAttrKeyTypeECSECPrimeRandom");
    private final Pointer attrKeySizeInBits = secConstant("kSecAttrKeySizeInBits");
    private final Pointer attrKeyClass = secConstant("kSecAttrKeyClass");
    private final Pointer keyClassPrivate = secConstant("kSecAttrKeyClassPrivate");
    private final Pointer keyClassPublic = secConstant("kSecAttrKeyClassPublic");
    private final Pointer attrTokenId = secConstant("kSecAttrTokenID");
    private final Pointer tokenIdSecureEnclave = secConstant("kSecAttrTokenIDSecureEnclave");
    private final Pointer privateKeyAttrs = secConstant("kSecPrivateKeyAttrs");
    private final Pointer attrIsPermanent = secConstant("kSecAttrIsPermanent");
    private final Pointer ecdhStandard = secConstant("kSecKeyAlgorithmECDHKeyExchangeStandard");

    private SecurityFrameworkProvider() {
    }

    /**
     * @throws UnsatisfiedLinkError if the frameworks or their constants are not available
     */
    static SecurityFrameworkProvider open() {
        return new SecurityFrameworkProvider();
    }

    @Override
    public Key createKey() throws GeneralSecurityException {
        Pointer privateAttributes = createDictionary();
        Pointer parameters = createDictionary();
        Pointer keySize = createNumber(P256_KEY_SIZE_IN_BITS);
        try {
            cf.CFDictionarySetValue(privateAttributes, attrIsPermanent, booleanFalse);
            cf.CFDictionarySetValue(parameters, attrKeyType, keyTypeEc);
            cf.CFDictionarySetValue(parameters, attrKeySizeInBits, keySize);
            cf.CFDictionarySetValue(parameters, attrTokenId, tokenIdSecureEnclave);
            cf.CFDictionarySetValue(parameters, privateKeyAttrs, privateAttributes);
            PointerByReference error = new PointerByReference();
            Pointer key = security.SecKeyCreateRandomKey(parameters, error);
            if (key == null) {
                throw failure("SecKeyCreateRandomKey", error);
            }
            return new SecKey(key);
        } finally {
            cf.CFRelease(keySize);
            cf.CFRelease(parameters);
            cf.CFRelease(privateAttributes);
        }
    }

    @Override
    public Key loadKey(byte[] tokenObjectId) throws GeneralSecurityException {
        Pointer attributes = createDictionary();
        Pointer keySize = createNumber(P256_KEY_SIZE_IN_BITS);
        Pointer objectIdKey = createString(TOKEN_OBJECT_ID_ATTRIBUTE);
        Pointer objectId = createData(tokenObjectId);
        try {
            cf.CFDictionarySetValue(attributes, attrTokenId, tokenIdSecureEnclave);
            cf.CFDictionarySetValue(attributes, attrKeyType, keyTypeEc);
            cf.CFDictionarySetValue(attributes, attrKeyClass, keyClassPrivate);
            cf.CFDictionarySetValue(attributes, attrKeySizeInBits, keySize);
            cf.CFDictionarySetValue(attributes, objectIdKey, objectId);
            PointerByReference error = new PointerByReference();
            Pointer key = security.SecKeyCreateWithData(objectId, attributes, error);
            if (key == null) {
                throw failure("SecKeyCreateWithData", error);
            }
            return new SecKey(key);
        } finally {
            cf.CFRelease(objectId);
            cf.CFRelease(objectIdKey);
            cf.CFRelease(keySize);
            cf.CFRelease(attributes);
        }
    }

    private final class SecKey implements Key {

        private @Nullable Pointer key;

        SecKey(Pointer key) {
            this.key = key;
        }

        @Override
        public String getTokenId() throws GeneralSecurityException {
            Pointer attributes = copyAttributes();
            try {
                Pointer value = cf.CFDictionaryGetValue(attributes, attrTokenId);
                if (value == null || cf.CFGetTypeID(value) != cf.CFStringGetTypeID()) {
                    throw new GeneralSecurityException("The key has no token ID");
                }
                return toJavaString(value);
            } finally {
                cf.CFRelease(attributes);
            }
        }

        @Override
        public byte[] getTokenObjectId() throws GeneralSecurityException {
            Pointer attributes = copyAttributes();
            Pointer objectIdKey = createString(TOKEN_OBJECT_ID_ATTRIBUTE);
            try {
                Pointer value = cf.CFDictionaryGetValue(attributes, objectIdKey);
                if (value == null || cf.CFGetTypeID(value) != cf.CFDataGetTypeID()) {
                    throw new GeneralSecurityException("The key has no token object ID");
                }
                return toBytes(value);
            } finally {
                cf.CFRelease(objectIdKey);
                cf.CFRelease(attributes);
            }
        }

        @Override
        public byte[] exportPublicKey() throws GeneralSecurityException {
            Pointer publicKey = security.SecKeyCopyPublicKey(requireKey());
            if (publicKey == null) {
                throw new GeneralSecurityException("The key has no public key");
            }
            try {
                PointerByReference error = new PointerByReference();
                Pointer data = security.SecKeyCopyExternalRepresentation(publicKey, error);
                if (data == null) {
                    throw failure("SecKeyCopyExternalRepresentation", error);
                }
                try {
                    return toBytes(data);
                } finally {
                    cf.CFRelease(data);
                }
            } finally {
                cf.CFRelease(publicKey);
            }
        }

        @Override
        public boolean canExportPrivateKey() {
            Pointer key = this.key;
            if (key == null) {
                return false;
            }
            PointerByReference error = new PointerByReference();
            Pointer data = security.SecKeyCopyExternalRepresentation(key, error);
            if (data != null) {
                cf.CFRelease(data);
                return true;
            }
            release(error);
            return false;
        }

        @Override
        public byte[] agreeRawSecret(byte[] otherPublicKey) throws GeneralSecurityException {
            Pointer attributes = createDictionary();
            Pointer keySize = createNumber(P256_KEY_SIZE_IN_BITS);
            Pointer keyData = createData(otherPublicKey);
            Pointer parameters = createDictionary();
            try {
                cf.CFDictionarySetValue(attributes, attrKeyType, keyTypeEc);
                cf.CFDictionarySetValue(attributes, attrKeyClass, keyClassPublic);
                cf.CFDictionarySetValue(attributes, attrKeySizeInBits, keySize);
                PointerByReference error = new PointerByReference();
                Pointer other = security.SecKeyCreateWithData(keyData, attributes, error);
                if (other == null) {
                    throw failure("SecKeyCreateWithData", error);
                }
                try {
                    Pointer secret = security.SecKeyCopyKeyExchangeResult(requireKey(), ecdhStandard, other, parameters,
                            error);
                    if (secret == null) {
                        throw failure("SecKeyCopyKeyExchangeResult", error);
                    }
                    try {
                        return toBytes(secret);
                    } finally {
                        cf.CFRelease(secret);
                    }
                } finally {
                    cf.CFRelease(other);
                }
            } finally {
                cf.CFRelease(parameters);
                cf.CFRelease(keyData);
                cf.CFRelease(keySize);
                cf.CFRelease(attributes);
            }
        }

        @Override
        public synchronized void close() {
            Pointer key = this.key;
            this.key = null;
            if (key != null) {
                cf.CFRelease(key);
            }
        }

        private Pointer copyAttributes() throws GeneralSecurityException {
            Pointer attributes = security.SecKeyCopyAttributes(requireKey());
            if (attributes == null) {
                throw new GeneralSecurityException("Cannot read the attributes of the key");
            }
            return attributes;
        }

        private synchronized Pointer requireKey() throws GeneralSecurityException {
            Pointer key = this.key;
            if (key == null) {
                throw new GeneralSecurityException("The key is closed");
            }
            return key;
        }
    }

    private Pointer createDictionary() {
        return cf.CFDictionaryCreateMutable(null, 0, keyCallBacks, valueCallBacks);
    }

    private Pointer createNumber(int value) {
        return cf.CFNumberCreate(null, CF_NUMBER_SINT32, new IntByReference(value));
    }

    private Pointer createData(byte[] bytes) {
        return cf.CFDataCreate(null, bytes, bytes.length);
    }

    private Pointer createString(String value) {
        return cf.CFStringCreateWithCString(null, value, UTF8);
    }

    private byte[] toBytes(Pointer data) {
        return cf.CFDataGetBytePtr(data).getByteArray(0, (int) cf.CFDataGetLength(data));
    }

    private String toJavaString(Pointer string) {
        byte[] buffer = new byte[1024];
        if (!cf.CFStringGetCString(string, buffer, buffer.length, UTF8)) {
            return "";
        }
        int end = 0;
        while (end < buffer.length && buffer[end] != 0) {
            end++;
        }
        return new String(buffer, 0, end, StandardCharsets.UTF_8);
    }

    private GeneralSecurityException failure(String function, PointerByReference error) {
        Pointer value = error.getValue();
        if (value == null) {
            return new GeneralSecurityException(function + " failed");
        }
        try {
            long code = cf.CFErrorGetCode(value);
            Pointer description = cf.CFErrorCopyDescription(value);
            String text = "";
            if (description != null) {
                text = ": " + toJavaString(description);
                cf.CFRelease(description);
            }
            return new GeneralSecurityException(function + " failed with error " + code + text);
        } finally {
            cf.CFRelease(value);
        }
    }

    private void release(PointerByReference error) {
        Pointer value = error.getValue();
        if (value != null) {
            cf.CFRelease(value);
        }
    }

    private static Pointer cfConstant(String name) {
        return Frameworks.CF_LIBRARY.getGlobalVariableAddress(name).getPointer(0);
    }

    private static Pointer secConstant(String name) {
        return Frameworks.SECURITY_LIBRARY.getGlobalVariableAddress(name).getPointer(0);
    }
}
