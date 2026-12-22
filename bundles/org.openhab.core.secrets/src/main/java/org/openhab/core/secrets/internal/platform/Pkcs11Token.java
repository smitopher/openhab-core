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
import java.nio.file.Path;
import java.security.AuthProvider;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.ProviderException;
import java.security.Security;
import java.security.UnrecoverableKeyException;
import java.security.cert.Certificate;
import java.security.interfaces.ECPublicKey;

import javax.crypto.KeyAgreement;
import javax.security.auth.login.LoginException;

import org.eclipse.jdt.annotation.NonNullByDefault;
import org.eclipse.jdt.annotation.Nullable;
import org.openhab.core.secrets.PlatformKeyException;
import org.slf4j.LoggerFactory;

/**
 * An EC key on a PKCS#11 token, used through the JDK's SunPKCS11 provider.
 * <p>
 * The provider instance is private to this class and is not added to the JVM's provider list. SunPKCS11 logs in to the
 * key store before it finds a private key, and YubiKey PIV and OpenSC tokens always require that login, so the token
 * needs a PIN.
 *
 * @author Christopher Smith - Initial contribution
 */
@NonNullByDefault
final class Pkcs11Token implements TokenKey {

    private static final String PROVIDER_NAME = "openHAB";

    private final Provider provider;
    private final PrivateKey privateKey;
    private final ECPublicKey publicKey;

    private Pkcs11Token(Provider provider, PrivateKey privateKey, ECPublicKey publicKey) {
        this.provider = provider;
        this.privateKey = privateKey;
        this.publicKey = publicKey;
    }

    /**
     * Loads the PKCS#11 library, logs in once with the PIN and finds the key.
     * <p>
     * A wrong PIN uses one of the token's PIN attempts, so this method never retries.
     *
     * @param library the PKCS#11 library of the token
     * @param slotListIndex the index of the token's slot
     * @param keyAlias the alias of the key and its certificate
     * @param pin the PIN. The caller clears the array.
     * @return the token key
     * @throws PlatformKeyException if the token or the key cannot be used
     */
    static Pkcs11Token open(Path library, int slotListIndex, String keyAlias, char[] pin) throws PlatformKeyException {
        String libraryName = library.toString();
        if (libraryName.chars().anyMatch(c -> c == '"' || c == '\\' || Character.isISOControl(c))) {
            throw new PlatformKeyException("The PKCS#11 library path '" + libraryName
                    + "' contains a quote, a backslash or a control character");
        }
        Provider base = Security.getProvider("SunPKCS11");
        if (base == null) {
            throw new PlatformKeyException("The JDK has no SunPKCS11 provider");
        }
        Provider provider;
        try {
            provider = base.configure(providerConfig(libraryName, slotListIndex));
        } catch (ProviderException | IllegalArgumentException e) {
            // the library gives no reliable reason: without access to pcscd, ykcs11 reports only CKR_DEVICE_ERROR
            throw new PlatformKeyException("Cannot use a token with the PKCS#11 library '" + libraryName
                    + "'. Check the path of the library, and that the token is plugged in. On Linux, the account that"
                    + " runs openHAB also needs access to the smart card service pcscd, usually through a polkit rule."
                    + " openHAB tries again only when it starts or when the configuration changes.", e);
        }

        try {
            KeyStore keyStore = KeyStore.getInstance("PKCS11", provider);
            keyStore.load(null, pin);
            Key key = keyStore.getKey(keyAlias, null);
            if (!(key instanceof PrivateKey privateKey)) {
                throw new PlatformKeyException("The token has no private key with the alias '" + keyAlias + "'");
            }
            if (!"EC".equals(privateKey.getAlgorithm())) {
                throw new PlatformKeyException("The key '" + keyAlias + "' is an " + privateKey.getAlgorithm()
                        + " key. The pkcs11 backend supports only EC keys.");
            }
            Certificate certificate = keyStore.getCertificate(keyAlias);
            if (certificate == null || !(certificate.getPublicKey() instanceof ECPublicKey publicKey)) {
                throw new PlatformKeyException("The token has no certificate with an EC public key for '" + keyAlias
                        + "'. The pkcs11 backend reads the public key from the certificate.");
            }
            return new Pkcs11Token(provider, privateKey, publicKey);
        } catch (IOException e) {
            logout(provider);
            if (hasCause(e, UnrecoverableKeyException.class)) {
                throw new PlatformKeyException("The token refused the PIN. Each failed login uses one PIN attempt, "
                        + "so openHAB tries again only when it starts or when the configuration changes.", e);
            }
            throw new PlatformKeyException("Cannot log in to the PKCS#11 token", e);
        } catch (PlatformKeyException e) {
            logout(provider);
            throw e;
        } catch (GeneralSecurityException e) {
            logout(provider);
            throw new PlatformKeyException("Cannot read the key '" + keyAlias + "' from the PKCS#11 token", e);
        }
    }

    /**
     * The SunPKCS11 configuration. ECDH on the token derives a secret key object, and SunPKCS11 then reads its value.
     * Some tokens, such as SoftHSM2, make derived keys sensitive by default, and then reading the value fails with
     * <code>CKR_ATTRIBUTE_SENSITIVE</code>. The configuration asks for readable derived secret keys. This does not
     * weaken the token key: the shared secret leaves the token anyway, because {@link EcdhEnvelope} runs HKDF in Java.
     *
     * @param libraryName the path of the PKCS#11 library, already checked for quotes and control characters
     */
    static String providerConfig(String libraryName, int slotListIndex) {
        return "--name = " + PROVIDER_NAME + "\nlibrary = \"" + libraryName + "\"\nslotListIndex = " + slotListIndex
                + "\nattributes(*, CKO_SECRET_KEY, *) = {\n  CKA_SENSITIVE = false\n  CKA_EXTRACTABLE = true\n}\n";
    }

    @Override
    public ECPublicKey getPublicKey() {
        return publicKey;
    }

    @Override
    public byte[] agree(ECPublicKey otherKey) throws GeneralSecurityException {
        try {
            KeyAgreement agreement = KeyAgreement.getInstance("ECDH", provider);
            agreement.init(privateKey);
            agreement.doPhase(otherKey, true);
            return agreement.generateSecret();
        } catch (ProviderException e) {
            // SunPKCS11 reports token failures, such as a removed token, as an unchecked exception
            throw new GeneralSecurityException("The PKCS#11 token cannot run ECDH", e);
        }
    }

    @Override
    public void close() {
        logout(provider);
    }

    private static void logout(Provider provider) {
        if (provider instanceof AuthProvider authProvider) {
            try {
                authProvider.logout();
            } catch (LoginException e) {
                LoggerFactory.getLogger(Pkcs11Token.class).debug("Logout from the PKCS#11 token failed: {}",
                        e.getMessage());
            }
        }
    }

    private static boolean hasCause(Throwable throwable, Class<? extends Throwable> type) {
        for (@Nullable
        Throwable cause = throwable; cause != null; cause = cause.getCause()) {
            if (type.isInstance(cause)) {
                return true;
            }
        }
        return false;
    }
}
