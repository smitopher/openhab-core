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

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.Map;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;

import com.sun.jna.Library;
import com.sun.jna.Native;
import com.sun.jna.Pointer;
import com.sun.jna.WString;
import com.sun.jna.ptr.IntByReference;
import com.sun.jna.ptr.PointerByReference;

/**
 * Calls <code>ncrypt.dll</code> through JNA to use the Microsoft Platform Crypto Provider, which keeps keys in the
 * TPM.
 * <p>
 * Keys are created in the key store of the current user, which is the account that runs openHAB. No call asks for user
 * interaction. The class never opens another provider.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
final class NcryptProvider implements CngProvider {

    static final String PLATFORM_CRYPTO_PROVIDER = "Microsoft Platform Crypto Provider";

    private static final int ERROR_SUCCESS = 0;
    private static final int NTE_BAD_KEYSET = 0x80090016;
    private static final int NCRYPT_SILENT_FLAG = 0x40;
    private static final int NCRYPT_PERSIST_FLAG = 0x80000000;
    private static final WString ECDH_P256 = new WString("ECDH_P256");
    private static final WString ECC_PUBLIC_BLOB = new WString("ECCPUBLICBLOB");
    private static final WString KDF_RAW_SECRET = new WString("TRUNCATE");
    private static final WString IMPL_TYPE_PROPERTY = new WString("Impl Type");
    private static final WString PLATFORM_TYPE_PROPERTY = new WString("PCP_PLATFORM_TYPE");
    private static final WString EXPORT_POLICY_PROPERTY = new WString("Export Policy");

    private static final Map<Integer, String> STATUS_NAMES = Map.ofEntries( //
            Map.entry(0x80090005, "NTE_BAD_DATA"), //
            Map.entry(0x80090009, "NTE_BAD_FLAGS"), //
            Map.entry(0x8009000F, "NTE_EXISTS"), //
            Map.entry(0x80090010, "NTE_PERM"), //
            Map.entry(0x80090011, "NTE_NOT_FOUND"), //
            Map.entry(NTE_BAD_KEYSET, "NTE_BAD_KEYSET"), //
            Map.entry(0x80090027, "NTE_INVALID_PARAMETER"), //
            Map.entry(0x80090029, "NTE_NOT_SUPPORTED"), //
            Map.entry(0x80090030, "NTE_DEVICE_NOT_READY"), //
            Map.entry(0x80290101, "TPM_E_PCP_DEVICE_NOT_READY"), //
            Map.entry(0x80284001, "TBS_E_TPM_NOT_FOUND"));

    /**
     * The functions of <code>ncrypt.dll</code>. Handles are <code>ULONG_PTR</code> values, which JNA passes as
     * pointers.
     */
    interface NCrypt extends Library {
        int NCryptOpenStorageProvider(PointerByReference phProvider, WString pszProviderName, int dwFlags);

        int NCryptOpenKey(Pointer hProvider, PointerByReference phKey, WString pszKeyName, int dwLegacyKeySpec,
                int dwFlags);

        int NCryptCreatePersistedKey(Pointer hProvider, PointerByReference phKey, WString pszAlgId, WString pszKeyName,
                int dwLegacyKeySpec, int dwFlags);

        int NCryptSetProperty(Pointer hObject, WString pszProperty, byte[] pbInput, int cbInput, int dwFlags);

        int NCryptGetProperty(Pointer hObject, WString pszProperty, byte @Nullable [] pbOutput, int cbOutput,
                IntByReference pcbResult, int dwFlags);

        int NCryptFinalizeKey(Pointer hKey, int dwFlags);

        int NCryptExportKey(Pointer hKey, @Nullable Pointer hExportKey, WString pszBlobType,
                @Nullable Pointer pParameterList, byte @Nullable [] pbOutput, int cbOutput, IntByReference pcbResult,
                int dwFlags);

        int NCryptImportKey(Pointer hProvider, @Nullable Pointer hImportKey, WString pszBlobType,
                @Nullable Pointer pParameterList, PointerByReference phKey, byte[] pbData, int cbData, int dwFlags);

        int NCryptSecretAgreement(Pointer hPrivKey, Pointer hPubKey, PointerByReference phAgreedSecret, int dwFlags);

        int NCryptDeriveKey(Pointer hSharedSecret, WString pwszKDF, @Nullable Pointer pParameterList,
                byte @Nullable [] pbDerivedKey, int cbDerivedKey, IntByReference pcbResult, int dwFlags);

        int NCryptFreeObject(Pointer hObject);
    }

    /**
     * Loads the library on first use, so that hosts other than Windows never try to load it.
     */
    private static final class Holder {
        static final NCrypt NCRYPT = Native.load("ncrypt", NCrypt.class);
    }

    /**
     * A failed CNG call, with its <code>SECURITY_STATUS</code>.
     */
    static final class NcryptException extends GeneralSecurityException {

        private static final long serialVersionUID = 1L;

        final int status;

        NcryptException(String function, int status) {
            super(function + " failed with " + describe(status));
            this.status = status;
        }
    }

    private final NCrypt ncrypt;
    private final Pointer provider;

    private NcryptProvider(NCrypt ncrypt, Pointer provider) {
        this.ncrypt = ncrypt;
        this.provider = provider;
    }

    /**
     * Opens the Microsoft Platform Crypto Provider. Call it through {@link CngBackend#openPlatformProvider()}, which
     * checks the host first.
     *
     * @throws GeneralSecurityException if the provider cannot be opened, for example because the host has no TPM
     */
    static NcryptProvider open() throws GeneralSecurityException {
        NCrypt ncrypt = Holder.NCRYPT;
        PointerByReference handle = new PointerByReference();
        check("NCryptOpenStorageProvider",
                ncrypt.NCryptOpenStorageProvider(handle, new WString(PLATFORM_CRYPTO_PROVIDER), 0));
        return new NcryptProvider(ncrypt, handle.getValue());
    }

    @Override
    public int getImplementationType() throws GeneralSecurityException {
        return getDword(provider, IMPL_TYPE_PROPERTY);
    }

    @Override
    public String getPlatformType() throws GeneralSecurityException {
        IntByReference size = new IntByReference();
        check("NCryptGetProperty(" + PLATFORM_TYPE_PROPERTY + ")",
                ncrypt.NCryptGetProperty(provider, PLATFORM_TYPE_PROPERTY, null, 0, size, NCRYPT_SILENT_FLAG));
        byte[] bytes = new byte[size.getValue()];
        check("NCryptGetProperty(" + PLATFORM_TYPE_PROPERTY + ")", ncrypt.NCryptGetProperty(provider,
                PLATFORM_TYPE_PROPERTY, bytes, bytes.length, size, NCRYPT_SILENT_FLAG));
        // A UTF-16LE string with a terminating null character
        String value = new String(bytes, 0, Math.min(size.getValue(), bytes.length), StandardCharsets.UTF_16LE);
        int end = value.indexOf('\0');
        return end < 0 ? value : value.substring(0, end);
    }

    @Override
    public @Nullable Key openKey(String name) throws GeneralSecurityException {
        PointerByReference handle = new PointerByReference();
        int status = ncrypt.NCryptOpenKey(provider, handle, new WString(name), 0, NCRYPT_SILENT_FLAG);
        if (status == NTE_BAD_KEYSET) {
            return null;
        }
        check("NCryptOpenKey", status);
        return new NcryptKey(handle.getValue());
    }

    @Override
    public Key createKey(String name) throws GeneralSecurityException {
        PointerByReference handle = new PointerByReference();
        check("NCryptCreatePersistedKey",
                ncrypt.NCryptCreatePersistedKey(provider, handle, ECDH_P256, new WString(name), 0, 0));
        NcryptKey key = new NcryptKey(handle.getValue());
        try {
            // Set before finalizing, when the TPM creates the key. The provider refuses the Key Usage property, but an
            // ECDH key can only be used for key agreement.
            setDword(key.handle, EXPORT_POLICY_PROPERTY, 0);
            check("NCryptFinalizeKey", ncrypt.NCryptFinalizeKey(key.handle, NCRYPT_SILENT_FLAG));
            return key;
        } catch (GeneralSecurityException | RuntimeException e) {
            key.close();
            throw e;
        }
    }

    @Override
    public void close() {
        ncrypt.NCryptFreeObject(provider);
    }

    private void setDword(Pointer object, WString property, int value) throws GeneralSecurityException {
        byte[] bytes = ByteBuffer.allocate(4).order(ByteOrder.LITTLE_ENDIAN).putInt(value).array();
        check("NCryptSetProperty(" + property + ")",
                ncrypt.NCryptSetProperty(object, property, bytes, bytes.length, NCRYPT_PERSIST_FLAG));
    }

    private int getDword(Pointer object, WString property) throws GeneralSecurityException {
        byte[] bytes = new byte[4];
        IntByReference size = new IntByReference();
        check("NCryptGetProperty(" + property + ")",
                ncrypt.NCryptGetProperty(object, property, bytes, bytes.length, size, NCRYPT_SILENT_FLAG));
        if (size.getValue() != 4) {
            throw new GeneralSecurityException("The property '" + property + "' has " + size.getValue() + " bytes");
        }
        return ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN).getInt();
    }

    private static void check(String function, int status) throws NcryptException {
        if (status != ERROR_SUCCESS) {
            throw new NcryptException(function, status);
        }
    }

    static String describe(int status) {
        String hex = String.format("0x%08X", status);
        String name = STATUS_NAMES.get(status);
        return name == null ? hex : name + " (" + hex + ")";
    }

    private final class NcryptKey implements Key {

        private final Pointer handle;
        private boolean closed;

        NcryptKey(Pointer handle) {
            this.handle = handle;
        }

        @Override
        public synchronized int getExportPolicy() throws GeneralSecurityException {
            return getDword(open(), EXPORT_POLICY_PROPERTY);
        }

        @Override
        public synchronized byte[] exportPublicBlob() throws GeneralSecurityException {
            Pointer key = open();
            IntByReference size = new IntByReference();
            check("NCryptExportKey",
                    ncrypt.NCryptExportKey(key, null, ECC_PUBLIC_BLOB, null, null, 0, size, NCRYPT_SILENT_FLAG));
            byte[] blob = new byte[size.getValue()];
            check("NCryptExportKey", ncrypt.NCryptExportKey(key, null, ECC_PUBLIC_BLOB, null, blob, blob.length, size,
                    NCRYPT_SILENT_FLAG));
            return Arrays.copyOf(blob, size.getValue());
        }

        @Override
        public synchronized byte[] agreeRawSecret(byte[] publicBlob) throws GeneralSecurityException {
            Pointer key = open();
            PointerByReference otherKey = new PointerByReference();
            check("NCryptImportKey", ncrypt.NCryptImportKey(provider, null, ECC_PUBLIC_BLOB, null, otherKey, publicBlob,
                    publicBlob.length, NCRYPT_SILENT_FLAG));
            try {
                PointerByReference secret = new PointerByReference();
                check("NCryptSecretAgreement",
                        ncrypt.NCryptSecretAgreement(key, otherKey.getValue(), secret, NCRYPT_SILENT_FLAG));
                try {
                    IntByReference size = new IntByReference();
                    check("NCryptDeriveKey",
                            ncrypt.NCryptDeriveKey(secret.getValue(), KDF_RAW_SECRET, null, null, 0, size, 0));
                    byte[] raw = new byte[size.getValue()];
                    int status = ncrypt.NCryptDeriveKey(secret.getValue(), KDF_RAW_SECRET, null, raw, raw.length, size,
                            0);
                    if (status != ERROR_SUCCESS) {
                        Arrays.fill(raw, (byte) 0);
                        throw new NcryptException("NCryptDeriveKey", status);
                    }
                    if (size.getValue() == raw.length) {
                        return raw;
                    }
                    byte[] shorter = Arrays.copyOf(raw, size.getValue());
                    Arrays.fill(raw, (byte) 0);
                    return shorter;
                } finally {
                    ncrypt.NCryptFreeObject(secret.getValue());
                }
            } finally {
                ncrypt.NCryptFreeObject(otherKey.getValue());
            }
        }

        private Pointer open() throws GeneralSecurityException {
            if (closed) {
                throw new GeneralSecurityException("The CNG key handle is closed");
            }
            return handle;
        }

        @Override
        public synchronized void close() {
            if (!closed) {
                closed = true;
                ncrypt.NCryptFreeObject(handle);
            }
        }
    }
}
