# [RFC] Secrets API

> **AI-drafted:** Claude wrote this RFC from my decisions, and I reviewed it. Skip it if you prefer not to read AI-drafted text. The short version: secret storage and encryption move to add-ons of a new `secrets` type, with OpenBao first, and openHAB stores no secret in plaintext.

## Summary

Configuration refers to a secret and does not contain the secret itself:

```text
${SECRET:livingroom}                  # value held by a secrets add-on
${ENCRYPTED:openbao/vault:v1:AbC...}  # ciphertext kept in the configuration, decrypted by a secrets add-on
```

Core supplies the references, the SPIs, masking in exports and a hardware-backed store for the credentials of the secrets add-on. Add-ons of a new `secrets` type store and encrypt the secrets. The first one is [OpenBao](https://openbao.org/), the open-source fork of HashiCorp Vault.

Phase 1 is code complete, with all four platform backends. Phase 2, the OpenBao add-on, is built, with an external and an embedded mode. In embedded mode the add-on runs its own OpenBao server, so a user needs no OpenBao administration. Since alpha 4, core finds the TPM or the Secure Enclave by itself and embedded mode is the default, so such a host needs no settings. Test releases passed on Linux with a physical TPM, on Windows 11 with a TPM, on an Apple Silicon Mac and in Docker. [Phasing](#phasing) lists the pull requests and the test results.

## Rules

1. **No plaintext secrets anywhere, no fallback.** Secret values exist in plaintext only in openHAB's memory at runtime. Nothing is stored, supplied or backed up in plaintext, including the credentials openHAB uses to reach the secrets store. A device PIN is the one exception: it unlocks a single hardware token and is useless without that token. On a host with a TPM and systemd, the TPM seals the PIN too, so no plaintext PIN file exists.
1. **Hardware where it cannot be avoided.** Unattended startup needs a key that is never stored in plaintext. Only hardware can hold such a key: a TPM, a USB token, a secure element or a Secure Enclave. A host without one of these cannot use the secrets API with a supported setup. On such a host, the `software` backend of core or SoftHSM2 can stand in for the hardware. Neither is supported, and [Platform support](#platform-support) explains what they do not protect. Core uses the `software` backend only after the user types a confirmation word, and it never chooses that backend by itself, so the backend is no fallback.
1. **Opt-in.** Existing configuration, including `${ENV:NAME}`, continues to work as before. A user who does not use the secrets API loses nothing.

## Related discussion

- #5771 (closed): keep `Configuration` raw for storage, REST and UI, and resolve it into effective configuration only when the framework gives it to handlers. This RFC follows that.
- #5753: secrets as `char[]`, and resolved values must stay contained. This RFC keeps both.
- #3289: a central key store with per-bundle isolation. The per-add-on store in section 5 can serve that work.

## Problem

Links point to the code at `ce0833e2f`.

| Area                         | Current behavior                                                                                                                                                                                                                                                                                                                                     |
| ---------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Marking sensitive parameters | `context="password"` ([`ConfigDescriptionParameter`](https://github.com/openhab/openhab-core/blob/ce0833e2f8b7f680f0d8d8a4da622a05f7d7cba8/bundles/org.openhab.core.config.core/src/main/java/org/openhab/core/config/core/ConfigDescriptionParameter.java#L337)) is a UI hint only.                                                                 |
| Persistence                  | Thing configuration is plaintext in `userdata/jsondb/` and its backups. Service configuration is plaintext in ConfigAdmin files.                                                                                                                                                                                                                     |
| REST and export              | `GET /rest/things`, [`/rest/services/{id}/config`](https://github.com/openhab/openhab-core/blob/ce0833e2f8b7f680f0d8d8a4da622a05f7d7cba8/bundles/org.openhab.core.io.rest.core/src/main/java/org/openhab/core/io/rest/core/internal/service/ConfigurableServiceResource.java#L209), the YAML/DSL export and the Inbox return passwords in plaintext. |
| Logs                         | `BaseThingHandler` warn logs print the full configuration ([L177](https://github.com/openhab/openhab-core/blob/ce0833e2f8b7f680f0d8d8a4da622a05f7d7cba8/bundles/org.openhab.core.thing/src/main/java/org/openhab/core/thing/binding/BaseThingHandler.java#L177), L591, L644).                                                                        |
| Encryption                   | The OAuth2 [`SymmetricKeyCipher`](https://github.com/openhab/openhab-core/blob/ce0833e2f8b7f680f0d8d8a4da622a05f7d7cba8/bundles/org.openhab.core.auth.oauth2client/src/main/java/org/openhab/core/auth/oauth2client/internal/cipher/SymmetricKeyCipher.java#L54-L57) uses AES-128-CBC with its key in plaintext next to the data.                    |
| External values              | [`ConfigUtil`](https://github.com/openhab/openhab-core/blob/ce0833e2f8b7f680f0d8d8a4da622a05f7d7cba8/bundles/org.openhab.core.config.core/src/main/java/org/openhab/core/config/core/ConfigUtil.java#L58) resolves `${ENV:NAME}` through a static hook, applied only by `BaseThingHandler`.                                                          |
| Add-on secrets               | Each binding stores its own tokens, usually in plaintext `Storage`.                                                                                                                                                                                                                                                                                  |

A backup, a pasted export, a debug log or a REST screenshot can leak credentials.

## Threat model

openHAB cannot be zero-knowledge: bindings must send the real password to the device. The guarantee is **secrets are write-only and never stored in plaintext**.

| Leak path                                         | After this RFC                                                                                                                                                                                                                                                                     |
| ------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| REST, YAML/DSL export, logs                       | Values are never returned or logged. Literal `password` values are masked in exports.                                                                                                                                                                                              |
| `userdata`, ConfigAdmin, `$OPENHAB_CONF`, backups | Only references and ciphertext.                                                                                                                                                                                                                                                    |
| Credentials for the secrets store                 | Sealed by hardware on the host, useless when copied. With the `software` backend, which is not supported, a copy of `userdata` opens them. With SoftHSM2, which is not supported either, a copy of its token files and its PIN file opens them.                                                                                                                                 |
| JVM memory, other bundles                         | **Not protected.** OSGi does not isolate bundles, and Java no longer has a Security Manager. Installed add-ons are trusted.                                                                                                                                                        |
| Admin access                                      | **Not protected.** An admin can build a Thing or rule that sends a resolved secret anywhere.                                                                                                                                                                                       |
| Theft of the whole device                         | **Not protected.** openHAB starts unattended, so a thief who takes the device with its TPM and disk can start it and read every secret. The same is true for a token together with its PIN. Binding to measured-boot PCRs stops only a different operating system or a moved disk. |

**Steps that need a person.** Every start is unattended. Only two steps need a person, because automating them needs a stored secret:

- **Enrollment.** The store must trust this host once. In external mode, a person or a CI job gives openHAB a single-use, response-wrapped token. In embedded mode, the first start creates the store. With `systemd-creds`, root first seals the key of embedded mode once.
- **Recovery.** A cleared TPM, a failed board or a lost token means new hardware. The new hardware needs an offline recovery secret, such as the recovery key of embedded OpenBao on paper or a second token.

A person at every start is the only defense against theft of the whole device, and it prevents an unattended restart after a power failure. This RFC chooses unattended starts. A token with a touch policy other than `never` cannot start unattended.

## Design

### 1. References

| Namespace                                   | Value                                      | Resolved by                                 |
| ------------------------------------------- | ------------------------------------------ | ------------------------------------------- |
| `${SECRET:name}`, `${SECRET:provider/name}` | Stored in the secrets store                | The default or named `SecretProvider`       |
| `${ENCRYPTED:provider/ciphertext}`          | Ciphertext in the configuration itself     | The `EncryptionProvider` named in the value |
| `${ENV:NAME}`                               | Unchanged, and not part of the secrets API | Process environment                         |

- **Resolution.** `Configuration` stays raw everywhere: storage, REST, UI, file providers, export, Inbox. The framework creates effective configuration only when it gives configuration to Thing and channel handlers (`BaseThingHandler.getConfig()`), and in a later phase to module handlers, profiles and ConfigAdmin services. Resolved values never flow back into storage.
- **Resolver SPI.** Each namespace (`ENV`, `SECRET`, `ENCRYPTED`) has a `VariableResolver` service in `org.openhab.core.config.core.variable`. A `ConfigurationResolver` service applies them. It resolves in one pass, so a resolved value is never resolved again. A reference to another namespace stays literal text. A failure has a reason code, such as `NOT_FOUND`, `UNAVAILABLE` or `MALFORMED`, and the message never contains a value.
- **Framework resolution.** `ThingManagerImpl` resolves configuration and gives it to handlers through the default methods `ThingHandlerCallback.resolveConfiguration(Thing, Configuration)` and `resolveConfiguration(Channel, Configuration)`. Core has no static "resolve any secret" method, because such a method would bypass the scope in section 5 and has no Thing context for `${ENCRYPTED:}`. The static methods in `ConfigUtil` stay for `${ENV:}` only and become deprecated. A `${SECRET:}` or `${ENCRYPTED:}` reference makes them fail with `NO_RESOLVER`, so a handler that still calls them never gets the reference as a value.
- **Validation.** A value that is entirely one reference gets only the required check. Type, pattern, range and option checks run on the resolved value. A value that contains a reference with other text is validated as text. `ConfigDescriptionValidator` gets a new method, `validateUnresolved(...)`, for this. The existing `validate(...)` keeps its strict checks, because it also validates resolved configuration.
- **Unresolved references.** A reference fails when no secrets add-on is present, when the store is sealed or unreachable, or when the secret does not exist. A resolved value that fails validation also counts as a failure, and its message does not contain the value. The framework resolves the Thing and channel configuration before it initializes a handler or gives an updated Thing to a handler. If the resolution fails, the framework does not initialize the handler. The Thing stays `UNINITIALIZED` with `HANDLER_CONFIGURATION_PENDING`, and its status names the parameter, the reference and the reason. The framework tries again when a resolver reports a change, and after a delay that starts at 10 seconds and doubles up to 5 minutes. It does not retry a malformed reference. It never gives a placeholder to a handler. A Thing that already runs continues to run when its provider goes away.
- **Configuration updates.** A user can save a configuration with a reference that cannot be resolved at that time. For a running Thing, `BaseThingHandler` saves the configuration and does not initialize the handler again. It gives the Thing to the framework through the new default method `ThingHandlerCallback.configurationUnresolvable(Thing)`, and the framework then holds the Thing as described above.
- **`${ENV:}` compatibility.** A failed `${ENV:}` reference in a configuration without other kinds of references does not hold the Thing. The handler gets the reference as text, and openHAB logs a warning, as before. A resolved `${ENV:}` value is now normalized and validated like any other resolved value.
- **Write-back.** When a handler saves a configuration, a parameter whose saved value holds a reference keeps the reference if the new value equals the resolved value. This covers a configuration that the handler built from `getConfig()`. It also covers `${ENV:}` values, which handlers wrote back before. Any other value replaces the reference, because a user who changes a reference to a literal value uses the same method.
- **Channels.** `BaseThingHandler` gets `getChannelConfig(ChannelUID)` and `getChannelConfigAs(...)`, which return resolved channel configuration. `BaseThingHandler` caches the results for each channel and clears the cache when the Thing changes.
- **Known gap.** Handlers that read `getThing().getConfiguration()` directly see the reference. `getConfig()` / `getConfigAs()` become the documented way to read effective configuration.
- **Files.** References work the same in `.things` and YAML files. `${ENCRYPTED:…}` values are safe to commit to Git.

### 2. Core SPIs

```java
public interface SecretProvider {
    String getId();
    Optional<char[]> get(String name) throws SecretProviderException;  // empty: not found; exception: unavailable
    Collection<SecretInfo> list() throws SecretProviderException;       // metadata only
    default boolean isWritable() { return false; }
    default void put(String name, char[] value) throws SecretProviderException { throw new UnsupportedOperationException(); }
    default void remove(String name) throws SecretProviderException { throw new UnsupportedOperationException(); }
    default Optional<URI> getManagementUrl() { return Optional.empty(); }  // web UI of the store, for people
}

public interface EncryptionProvider {
    String encrypt(char[] plaintext, String context) throws SecretProviderException;
    char[] decrypt(String ciphertext, String context) throws SecretProviderException;
}
```

- `EncryptionProvider` also has `getId()`. A failed decryption throws `DecryptionException`, a subclass of `SecretProviderException`.
- `char[]` stays inside the SPI and is cleared after use. Handlers still receive `String` values, because `Configuration` holds strings.
- The encryption context is `<Thing or channel UID>/<parameter name>`. A copied Thing gets a new UID, so its `${ENCRYPTED:}` values do not decrypt. Encrypt them again for the new Thing.
- `SecretService` collects the providers through dynamic DS references and implements the `SECRET` and `ENCRYPTED` resolvers. It has no method that returns a secret by name.
- A provider id matches `[a-z0-9][a-z0-9_-]*`. A second provider with the same id is refused.
- A provider reports an outage as an exception, so `SecretService` never caches an outage as "missing".
- Core ships **no** provider. `${SECRET:}` and `${ENCRYPTED:}` resolve only when a secrets add-on is present.

**Several providers.** More than one secrets add-on can be present. A reference always names exactly one provider, and core never falls back to another:

- `${SECRET:provider/name}` goes only to that provider. `${SECRET:name}` goes to the default provider. When one `SecretProvider` is present, it is the default. When several are present, an admin sets the default in the `SecretService` configuration. Until then, a reference without a provider fails with `NO_DEFAULT_PROVIDER`.
- The first `/` in a `${SECRET:}` reference always ends the provider id. A name with a `/`, such as a nested OpenBao path, therefore needs the provider: `${SECRET:openbao/home/livingroom}`.
- Core never asks a second provider when the first one has no value or is unavailable (rule 1). A missing secret or an outage at one provider must not resolve a value from another provider.
- Core adds the provider id when it encrypts, so each `${ENCRYPTED:}` value names the provider that can decrypt it: `${ENCRYPTED:openbao/vault:v1:AbC...}`. A provider id cannot contain `/`, so the first `/` ends the id. Users never type the prefix, because REST, the console and the UI return the complete value.
- `openhab:secrets reencrypt --from <id> --to <id>` moves values to another `EncryptionProvider`. It rewrites managed configuration, and for files it prints the new values.
- REST and the UI name the provider for every write. The add-on `SecretStore` uses a configured default writable provider.
- Each provider add-on seals its own credential under its own name. One TPM or token can hold the credentials of several add-ons.
- A reference waits only for its own provider, so an outage at one provider does not stop Things that use another provider.

### 3. Platform secure storage

The secrets add-on needs a credential to reach its store. Core keeps it sealed by hardware:

```java
public interface PlatformSecureStorage {
    String getBackendId();
    boolean isWritable();
    Optional<byte[]> load(String name) throws PlatformKeyException;
    void store(String name, byte[] plaintext) throws PlatformKeyException;  // only if isWritable()
}
```

Add-ons use this storage-style service and never see a backend. The backends are internal to core, so an add-on cannot register a weaker one. Core registers the service only when the configured backend is available. The bundle manifest declares the service, so an add-on that requires it still resolves while no backend is available.

Core stores sealed blobs in `userdata/secrets/platform/`. The blobs are safe in backups and useless on another machine. Core permits only the backends that it can check:

| Backend          | Hardware                         | Platform                   | Notes                                                                                                                                                                                                                                                                                                                             |
| ---------------- | -------------------------------- | -------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `systemd-creds`  | TPM                              | Linux packages, openHABian | `--with-key=tpm2` only. A credential that the host key also protects is refused. `openhab.service` loads it with `LoadCredentialEncrypted=`. Read-only, and root enrolls it.                                                                                                                                                      |
| `pkcs11`         | YubiKey PIV, secure element, HSM | Any, including containers  | `SunPKCS11` from the JDK, no native code. EC keys only. The token needs a device PIN, sealed with `systemd-creds` on a host with a TPM and systemd, otherwise in a file (rule 1).                                                                                                                                                 |
| `cng`            | TPM                              | Windows                    | An ECDH P-256 key in the Microsoft Platform Crypto Provider, which JNA reaches through `ncrypt.dll`. The account that runs openHAB creates the key and owns it. Core refuses the key if the provider does not report hardware or if the key can be exported. Alpha 2 passed on Windows 11 with a TPM 2.0 as `NT SERVICE\openHAB`. |
| `secure-enclave` | Secure Enclave                   | macOS                      | A P-256 key in the Secure Enclave, which JNA reaches through the Security framework. The key is not a keychain item, so openHAB needs no signed helper and no keychain entitlement. Core refuses the key if it is not in the Secure Enclave or can be exported. Alpha 2 passed on an M2 Mac.                                      |

Core does not permit these sources:

- plain DPAPI and plain Keychain items, because no hardware protects them
- the systemd-creds host key, because it is a file on disk
- passphrases, and keys in files or environment variables, because they are plaintext
- external helper scripts, because core cannot check what they do

The `software` backend below is the one exception to this list, and it is not secure.

**Automatic detection.** The setting `backend` defaults to `auto`. Core then probes `systemd-creds`, `cng` and `secure-enclave`, in this order, and uses the first one that is available. A probe creates no key, because the secrets bundle runs on every openHAB host, also where nobody uses the secrets API. The backend creates its key when a secrets add-on first stores a value.

When the backend first stores a value or loads an existing one, core records its id in `userdata/secrets/detected/backend`. From then on, core uses only the recorded backend, because another backend cannot open its values. Detection never picks `pkcs11`, which needs a token library and a PIN, or `software`.

**The `software` backend is NOT SECURE.** It keeps a P-256 key in the file `userdata/secrets/software/key` and uses the envelope format of `pkcs11`. No hardware protects the key, so anyone with a copy of `userdata`, a backup included, can open every sealed value. It does not meet rules 1 and 2, and it is not supported.

Core uses the `software` backend only when the setting `backend` is `software` and the setting `softwareConfirmation` holds the typed word `INSECURE`. It then logs a warning at every start. The backend exists because testers without hardware asked for a way to try the secrets API. SoftHSM2 protects no more, and it is harder to configure.

**From software to hardware.** When a host that used the `software` backend later uses a writable hardware backend, core moves the values once, so the user does not enter them again. All backends keep their sealed values in the same folder, so the move works in steps that can repeat after a crash:

1. Core checks that the software key opens every sealed value, so it never moves the values of another backend.
1. It renames the folder of the sealed values, so the hardware backend starts with an empty folder.
1. It seals every value again with the hardware backend.
1. It deletes the software key, and then the renamed folder.

If openHAB stops during step 3, the next start repeats step 3. A read-only backend such as `systemd-creds` cannot take the values. Core then logs which folders to delete and uses the backend, which never reads the software values.

- `systemd-creds` reads `$CREDENTIALS_DIRECTORY/<name>`. The plaintext does not show the seal type, so the backend also reads the encrypted copy. Its header must show that only the TPM protects the key. systemd's own `/etc/credstore.encrypted` is readable only by root, so the encrypted copies go in `/etc/credstore.openhab` by default. Root owns that directory, and the openhab user can read it. The unit names the path: `LoadCredentialEncrypted=<name>:/etc/credstore.openhab/<name>`.
- A credential bound to boot measurements (PCRs) breaks when they change. The default, PCR 7, changes when the Secure Boot keys or the revocation list change, and a PCR that measures the kernel changes with every kernel update. A signed PCR policy (`systemd-creds encrypt --tpm2-public-key=`) survives updates, and the backend accepts its seal types. Keep the signing key offline or in hardware, because a signing key on disk lets anyone sign a policy for a changed system.
- `pkcs11` uses envelope encryption with an EC key on the token. Each value gets a new ephemeral EC key. ECDH with the token key runs on the token, and HKDF-SHA256 turns the result into an AES-256-GCM key. The associated data binds each blob to its header and its name, and the format has a version. The backend does not support RSA keys, because `SunPKCS11` in Java 21 has no RSA-OAEP.
- The `pkcs11` key needs the `CKA_DERIVE` attribute, which allows ECDH. A key without it logs in and seals values, but it cannot open them. So the backend seals and opens a test value at every start, and it refuses the key when the test fails. ECDH on the token makes a secret key object, and `SunPKCS11` reads its value. SoftHSM2 and other tokens mark that object as sensitive by default, so the backend asks for a readable object. This does not weaken the token key, because HKDF runs in Java and the secret leaves the token in any case.
- `SunPKCS11` logs in to the token before it uses a private key, and YubiKey PIV and OpenSC tokens always require that login. So `pkcs11` needs a PIN. On a host with a TPM and systemd, the PIN is a `systemd-creds` credential, named in the `pkcs11PinCredential` setting. The backend reads it with the same TPM-only check as any other credential, and it refuses a PIN file on such a host. It finds the TPM in `/sys/class/tpm` and in `/dev`, because service hardening such as `PrivateDevices=yes` hides only the device nodes. It finds systemd through `/run/systemd/system`, the same test as `sd_booted()`. All other hosts use a PIN file that only the openhab user can read. Examples are a Raspberry Pi without a TPM board, and a container without systemd, which sees the TPM of its host but cannot seal with it. The backend refuses a PIN file that every user can read or change. It allows read access for the group of the file, because Kubernetes gives a container user access to a secret file through `fsGroup`. Kubernetes mounts a secret with mode 0644 by default, so set `defaultMode` to 0400 or 0440. The backend logs in once at each start and after each configuration change. It never retries a refused PIN, because each failed login uses one PIN attempt. After the token is removed, the backend recovers only when openHAB restarts or the configuration changes.
- `cng` uses the `pkcs11` envelope format with an ECDH P-256 key in the Microsoft Platform Crypto Provider. The key is a user key of the account that runs openHAB, so openHAB must run as a Windows service, as the virtual account `NT SERVICE\openHAB` or as LocalSystem. A virtual account keeps the key in its own profile, where no other account can use it through CNG. openHAB loses access to the key when the service account changes, and the new account cannot read the folder of the sealed values either. The backend then reports that another account probably sealed the values. Platform support explains how to choose the account. The key has no PIN, which is the same level as `systemd-creds` with `--with-key=tpm2`: an administrator can run code as the openHAB account and use the key. If the key is lost while sealed values exist, the backend reports the lost key and does not create a new one.
- `secure-enclave` uses the same envelope format with a P-256 key in the Secure Enclave. A Secure Enclave key in the keychain needs a keychain entitlement, which `java` does not have. So the backend keeps the token object ID of the key, an opaque blob that only the Secure Enclave of the same Mac can use, in a key file next to the sealed values. When the token object ID is missing, the Security framework creates a new key and does not load the stored one. So the key file also holds the public key, and the backend compares it at every start. A damaged token object ID fails only at ECDH, so the backend also seals and opens a test value at every start. Like `cng`, the key has no PIN, and the backend does not create a new key while sealed values exist. If another user runs openHAB and cannot read the key file or the sealed values, the backend reports that another user probably sealed them.
- These checks catch configuration mistakes. They are not proof: core cannot tell a software token such as SoftHSM from hardware through PKCS#11.

The preferred credential is a **TLS client certificate** whose private key never leaves the hardware. Then no bearer token exists anywhere. Core cannot offer this yet, because TLS client authentication needs a key that signs (ECDSA), and the backends only seal and unseal values with ECDH. So the credential in the first release is a token, for example an OpenBao AppRole `secret_id`, and core seals it with one of the backends above.

Certificate authentication needs a later core API for a TLS identity in hardware:

- **An identity for each add-on.** The API gives an add-on a `KeyManager` or an `SslContextFactory.Client` for its key, never the key itself. Each add-on gets its own key, with the same scope rules as its secrets (section 5).
- **Signatures in each backend.** The work differs for each backend:
  - `pkcs11`: small. The `SunPKCS11` key store can supply a `KeyManagerFactory` directly, so a YubiKey or an HSM works almost unchanged.
  - `secure-enclave`: medium. A small JCA `Signature` provider calls `SecKeyCreateSignature`. A `Signature` provider needs no JCE code signature.
  - `cng`: medium. `NCryptSignHash` signs with a second key that the backend creates for signatures only. The JDK provider `SunMSCAPI` can perhaps use TPM keys from the Windows certificate store, but no test with EC keys of the Platform Crypto Provider exists yet.
  - `systemd-creds`: large. A systemd credential can only seal a value. A TPM signature needs another path, such as `tpm2-pkcs11`, and that path is a `pkcs11` setup.
- **The certificate lifecycle.** The backend creates the key and a certificate request in hardware. A CA signs the request, for example the OpenBao PKI engine. The add-on renews the certificate before it expires, without a restart, and an admin can revoke the certificate when a device is lost.
- **OpenBao setup.** The `cert` auth method binds the certificate to the policy of the add-on. TLS must end at OpenBao, because a proxy that ends TLS removes the client certificate.

Core already lets an add-on verify the OpenBao server. `HttpClientFactory` accepts an `SslContextFactory.Client`, and `TlsTrustManagerProvider` trusts a private CA or one pinned certificate for a host. Only the client key in hardware is missing.

If no backend is available, the secrets add-on does not start. The rest of openHAB is unaffected.

### 4. `secrets` add-on type and the OpenBao add-on

Core adds a `secrets` add-on type. Secrets add-ons live in openhab-addons as `org.openhab.secrets.<name>`.

A secrets add-on registers a `SecretProvider`, an `EncryptionProvider`, or both. One type keeps one connection, one credential and one store entry for an add-on that does both. A store such as Bitwarden Secrets Manager registers only a `SecretProvider`, and a local encryptor registers only an `EncryptionProvider`. `/rest/secrets/status` shows which providers each add-on registers. The OpenBao add-on registers both in its first release.

The OpenBao add-on:

- **`${SECRET:}`** reads and writes OpenBao's KV v2 engine. A KV secret holds named fields. A reference selects one after `#`, as in `${SECRET:openbao/home/router#password}`, and without `#` the add-on reads the field `value`. The add-on parses `#` itself, so core needs no rule for fields.
- **`${ENCRYPTED:}`** uses OpenBao's Transit engine. The key never leaves OpenBao. The add-on derives the key from a context of Thing UID and parameter name, so ciphertext copied to another setting does not decrypt. Key rotation and `rewrap` re-encrypt the values and never expose the plaintext.
- **Encrypt-only policy.** A user or CI job can produce `${ENCRYPTED:}` values for files but cannot decrypt anything. Only openHAB's identity can decrypt.
- **Authentication.** The first release uses AppRole. The `role_id` is in the add-on settings, and the platform secure storage seals the `secret_id`. TLS certificate auth follows when core can give TLS a key in hardware (section 3).
  - With a writable backend (`pkcs11`, `cng` or `secure-enclave`), an admin gives openHAB a single-use, response-wrapped `secret_id` with a short lifetime. The add-on unwraps it, seals the `secret_id`, removes the wrapping token from its settings and revokes the token of its test login. When the unwrap fails and a stored `secret_id` exists, the add-on keeps the stored one and logs a warning. OpenBao answers an expired token and a token that somebody else already unwrapped in the same way. So the warning names both cases: remove a used token from the settings, and if openHAB did not use the token, revoke all `secret_id` values of the role.
  - With the read-only `systemd-creds` backend, root seals the `secret_id` as the credential `org.openhab.secrets.openbao`, and a wrapping token is refused.
- **Private settings.** Declarative Services copies the configuration of a component into its service properties, which every bundle and the Karaf console can read. The add-on settings can hold a wrapping token, so the add-on registers its providers itself, without service properties. Every secrets add-on must keep its settings out of its service properties.
- **Transport.** The add-on requires `https`, except for a loopback address such as a local dev server. It never sends a request to a loopback address through a system proxy.
- **External mode.** It connects to an OpenBao server the user runs. The add-on uses only the API OpenBao shares with HashiCorp Vault, so Vault may also work. That is not a promise.
- **Embedded mode.** The add-on runs `bao server` itself, the way the Matter binding runs matter.js. The setting `mode` selects it. Embedded mode is the default since alpha 4, and the add-on starts without saved settings.
  - **The program.** The add-on uses the path in the setting `baoPath`, then `bao` on the `PATH`. Without either, it downloads OpenBao 2.7.4 from the OpenBao releases on GitHub and checks the archive against SHA-256 hashes in the add-on. A maintainer verifies the signature of the OpenBao checksums once, when a new version goes into the add-on. The add-on seals the hash of the extracted program and checks the program at every start.
  - **The server.** It listens only on `127.0.0.1`, on the port in the setting `port` (default 8210) and the next port for its cluster address. It uses Raft storage in `userdata/openbao`, which OpenBao encrypts. The web UI is off unless the setting `webUi` is on, and it then listens only on `127.0.0.1` too. Only the account that runs openHAB can open the folder: mode 700 on Linux and macOS, and one access entry for that account on Windows.
  - **One key in hardware.** Platform secure storage holds one 32-byte key of embedded mode, `org.openhab.secrets.openbao.embedded`. A writable backend (`pkcs11`, `cng` or `secure-enclave`) creates it. With the read-only `systemd-creds` backend, root seals 32 random bytes once as this credential. The key seals the files in `userdata/openbao` that hold the unseal key, the AppRole credentials, the recovery key and the hash of the program, with AES-256-GCM.
  - **First start:** the add-on initializes OpenBao with one key share. The initialization can take 10 seconds, because Raft elects a leader first, so the add-on waits up to 2 minutes for the answer. It saves the sealed unseal key and root token before it does anything else. Then it mounts KV v2 and Transit with a derived key, creates a policy and an AppRole role that accepts logins only from `127.0.0.1`, enables the `userpass` login for people, and revokes the root token. An interrupted setup continues at the next start, because the root token stays sealed until the setup ends. After the setup, the add-on uses the same AppRole client as in external mode.
  - **The recovery key** is the unseal key. It stays sealed until an admin runs `openhab:openbao recovery` in the console, which shows it once and deletes openHAB's copy. openHAB never logs it. Until the admin runs the command, the add-on logs a warning at every start.
  - **Every start:** the add-on first checks that the key opens the sealed state. A key from other hardware stops the start before the add-on downloads or writes anything. Then the add-on starts the server and unseals it, unattended. When the server stops, the add-on starts it again after 30 seconds.
  - **The audit log.** The server writes every request to `userdata/openbao/audit.log`, with mode 600. OpenBao writes a hash instead of each secret value. The add-on declares the log in the server configuration, because OpenBao 2.7.4 refuses to enable an audit device through its API. The log is not rotated yet, and OpenBao refuses every request when it cannot write the log, for example on a full disk.
  - **Managing values.** Until the Main UI page of section 7 exists, the console commands `openhab:openbao put`, `remove`, `list` and `encrypt` manage the values. `put` and `encrypt` read the value twice with hidden input. So the value does not appear on the command line, in the console history or in a log.
  - **Logins for people.** `openhab:openbao user <name>` creates a `userpass` login with a password, which the command reads twice with hidden input. A person gets the policy `people`: read, write and delete under the KV prefix of openHAB, and Transit encrypt, but no decrypt. So a person cannot turn an `${ENCRYPTED:}` value from a file back into plaintext. openHAB's own policy may create users only with the policy `people`, so a stolen openHAB credential cannot create a login with more rights than openHAB has. OpenBao compares a list parameter as a whole, so the policy allows the value `[["people"], "people"]`, and a test showed that OpenBao refuses `["people", "root"]`, `"people,root"`, an empty list and the parameter `policies`. A login has no MFA yet, see open question 12.
  - **Reset.** `openhab:openbao reset` deletes every secret of the embedded server, its recovery key, its users and its audit log, after the user types `RESET`. It keeps a downloaded program. With a writable backend, it also replaces the key of embedded mode, and with `systemd-creds`, the key that root sealed stays. The add-on then creates the server again. A server that alpha 3 created has no `userpass` login, so the `user` command tells the user to reset it first.
  - **New host** (not built). The plan: restore `userdata`, unseal once with the recovery key, and seal again with the new hardware. The add-on also needs a new `secret_id` then, which takes OpenBao's `generate-root` flow. Until then, the answer to a key from other hardware is to delete `userdata/openbao` and enter the secrets again.

#### Why OpenBao

**History.** In August 2023, HashiCorp moved Vault and its other products from the Mozilla Public License 2.0 to the Business Source License 1.1. The BSL is not an open-source license. The community forked the last MPL-licensed Vault release as OpenBao, which started under the Linux Foundation in late 2023. IBM bought HashiCorp in early 2025. OpenBao moved to the OpenSSF as a Sandbox project in 2025. A Technical Steering Committee of member companies runs the project, for example ControlPlane, SAP, Adfinis, Wallix, IOTech and GitLab. OpenBao released version 2.6 in August 2026, and the tests of this RFC used version 2.7.

**Reasons for the choice:**

- **License and governance.** OpenBao uses MPL 2.0, and several companies share control under a foundation. A one-company license change, like the change to Vault, is unlikely.
- **Self-hosted and offline.** OpenBao is a single binary with built-in Raft storage. It runs on a Raspberry Pi and needs no cloud account or internet access.
- **Both providers in one product.** The KV v2 engine serves `${SECRET:}`, and the Transit engine serves `${ENCRYPTED:}`. Transit policies can permit encryption and refuse decryption.
- **No bearer token.** TLS certificate authentication works with a private key that stays in hardware, which satisfies rule 1. The add-on can use it when core supports it (section 3).
- **Scope for each add-on.** Policies give each add-on its own path, and the audit log records each access. Namespaces are free in OpenBao, but HashiCorp Vault keeps them in its Enterprise edition.
- **Compatibility.** The add-on uses only the API that OpenBao shares with HashiCorp Vault.

**Limits.** OpenBao is at the OpenSSF Sandbox stage, which is the earliest stage. OpenBao must also unseal itself, and unattended unsealing needs hardware, the same as openHAB.

### 5. Scope for each add-on

- Add-ons have no "get any secret by name" API. The framework resolves a reference only for the handler of the Thing that contains it.
- Bindings that keep their own credentials, such as OAuth tokens or pairing keys, get a `SecretStore` through a DS service factory (`ServiceScope.BUNDLE`). Its namespace is the bundle symbolic name. `OAuthStoreHandlerImpl` migrates to it.
- The OpenBao add-on gives each bundle its own child token and policy (`openhab/addons/<bsn>/*`). OpenBao's audit log records which add-on accessed what.
- This applies to every bundle, including JARs dropped into `addons/`, so add-on development works as before.
- This prevents accidental access. It does not stop a malicious add-on, which can use reflection to reach core's credentials.

### 6. REST, export and UI

| Method   | Path                                     | Behavior                                                                                                                         |
| -------- | ---------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------- |
| `GET`    | `/rest/secrets`                          | Metadata from all providers. No values.                                                                                          |
| `GET`    | `/rest/secrets/status`                   | Providers, their capabilities and management URLs, the default provider, the platform backend, and the sealed or unsealed state. |
| `PUT`    | `/rest/secrets/{provider}/{name}`        | Creates or replaces a value.                                                                                                     |
| `DELETE` | `/rest/secrets/{provider}/{name}`        | Deletes a value.                                                                                                                 |
| `POST`   | `/rest/secrets/{provider}/encrypt`       | Returns a complete `${ENCRYPTED:}` value, with the provider id, for a given context.                                             |
| `POST`   | `/rest/secrets/{provider}/{name}/verify` | Compares a given value with the stored value. Returns only a match result.                                                       |
| `GET`    | `/rest/secrets/{name}/usages`            | Things and services that refer to the secret.                                                                                    |

- No endpoint returns a value.
- Core does not mask the Thing and service endpoints. Admin access is equivalent to code execution, and the stored configuration holds only references and ciphertext.
- The YAML/DSL export masks literal `password` values. The export keeps references and ciphertext as they are.
- When a user saves a `password` parameter in the UI, the UI can store the value as `${ENCRYPTED:}` or as a new `${SECRET:}`.
- Warn logs about rejected configuration print only parameter names.
- Validation messages show `******` instead of the rejected value for `password` parameters. Validation messages reach logs, the Thing status and REST responses.
- Console: `openhab:secrets status`, `list`, `set <name>` (reads from stdin), `remove <name>`, `encrypt <provider> <context>`, `reencrypt --from <id> --to <id>`.

### 7. Managing secrets

A user manages secrets in the Main UI. The user does not need the web UI of the secrets store, which takes time to learn. A new provider gets the same Main UI page with no UI work.

**One page for every provider.** Core and the Main UI implement the management page once:

- The page lists secret names from all providers, with the provider, the time of the last change and the Things that use each secret.
- A user adds, replaces and deletes values in write-only fields.
- The page shows only the actions that a provider supports. The capabilities come from `/rest/secrets/status`.
- A provider declares its settings, such as the server address, in the config description XML of its add-on. The Main UI already shows settings pages for add-ons.

A provider implements only the SPI in section 2. Most stores fit it:

| Provider                  | List | Write and delete | Management URL                 |
| ------------------------- | ---- | ---------------- | ------------------------------ |
| OpenBao                   | yes  | yes              | OpenBao web UI                 |
| Bitwarden Secrets Manager | yes  | yes              | Bitwarden web vault            |
| Docker or Kubernetes      | yes  | no               | none                           |
| 1Password Connect         | yes  | yes              | 1Password                      |

For a read-only provider, the page shows the names and says that the values are managed outside openHAB.

**No value is shown.** openHAB's identity can read every secret, because the provider must resolve references. A "show value" action would let every openHAB admin session read all secrets, including a stolen API token or a session taken over through a cross-site scripting bug. The hardware-sealed credentials (rule 2) then protect nothing. So core has no endpoint that returns a value, for any provider. A provider cannot add one, because the Main UI uses only core's endpoints.

**Verify instead of show.** Most users who want to see a value only want to know whether it is the right one. **Verify** answers this:

- The user enters a value. Core reads the secret through the provider and compares the two values in constant time. Core returns only "matches" or "does not match", and clears both values from memory.
- Verify works with every provider, with no provider code.
- Core limits Verify to a few attempts per minute for each secret, so Verify cannot be used to guess a value.
- Verify applies to `${SECRET:}` values. A `${ENCRYPTED:}` value is bound to its Thing and parameter, so a user replaces it instead.

**The store's own web UI is a separate tool.** A user who must see a value opens the web UI of the secrets store:

- A provider can supply a management URL. The Main UI then shows a plain link, such as "Open in OpenBao".
- openHAB does not proxy or embed that UI. A proxy would make openHAB a path into the store, and would mix the logins of openHAB and the store.
- The user signs in to the store as a person, with a policy for people, for example by user name and password or OIDC in OpenBao. openHAB's own credentials stay sealed in hardware, and no user ever receives them. The audit log of the store records who read which value.
- The documentation of each provider add-on says where openHAB keeps its secrets, for example `kv/openhab/<name>` in OpenBao. The user then needs only one page of the store's UI.
- In embedded mode, the setting `webUi` turns the OpenBao web UI on, on `127.0.0.1` only, and `openhab:openbao user` adds a person with the policy `people` (section 4). The add-on gives no management URL in embedded mode, because a link to `127.0.0.1` fails on another computer. Until the Main UI page exists, the console commands of section 4 manage the values.

## Platform support

| Installation                  | Path                                                               | Limits                                                                                                                                                                                |
| ----------------------------- | ------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| openHABian, Debian/RPM on x86 | `systemd-creds` with the firmware TPM, or `pkcs11`                 | none                                                                                                                                                                                  |
| Raspberry Pi                  | TPM board with `systemd-creds`, or a USB token                     | Secure Boot PCR binding is not available                                                                                                                                              |
| Docker, Kubernetes            | `pkcs11` with the token and its PIN file passed into the container | No TPM path until a native TPM backend exists. Compose `secrets:`, environment variables and Kubernetes Secrets do not qualify. Embedded OpenBao needs `IPC_LOCK` or `disable_mlock`. |
| Podman with Quadlet           | as Docker                                                          | Open question 3                                                                                                                                                                       |
| Windows                       | `cng`                                                              | Supported on Windows 11 with a TPM 2.0 only. openHAB runs as a Windows service, as `NT SERVICE\openHAB` or LocalSystem, because the key belongs to that account.                      |
| macOS                         | `secure-enclave`                                                   | Supported on Apple Silicon only. Intel Macs have no TPM, and only Intel Macs with a T2 chip have a Secure Enclave.                                                                    |
| No qualifying hardware        | `software`, or `pkcs11` with SoftHSM2, not supported               | Works, but the keys and the PIN are files on disk. See below.                                                                                                                         |

**No supported hardware.** On a host without a TPM, a USB token, a secure element or a Secure Enclave, core offers the `software` backend (section 3). Anyone with a copy of `userdata` can open its values. Use it only to try the secrets API, with test values. When the host gets hardware later, core moves the values to it. The `pkcs11` backend can also use SoftHSM2, a software token. This setup can work, but it is not supported, and it does not meet rules 1 and 2. SoftHSM2 keeps its keys in files, and no hardware seals its PIN, so the PIN is a file too. Anyone who copies both, for example in a backup, can open every sealed value. Core cannot tell SoftHSM2 from a hardware token through PKCS#11 (section 3), so it cannot refuse it. Use SoftHSM2 only when no supported hardware is available, and keep its token directory and its PIN file out of backups.

A manual test ran B3 with SoftHSM 2.6.1 and OpenJDK 21 on Ubuntu 26.04 in WSL on Windows 11. WSL has no TPM, so the backend used a PIN file. The results:

- A value sealed and opened, also in a new JVM. A start took about 150 ms, and a load took 5 to 20 ms. The blob held no plaintext.
- The backend refused a wrong key alias, a wrong PIN, a key without `CKA_DERIVE` and a PIN file that every user can read. It accepted a PIN file that only its group can also read.
- A copy of the token files and the PIN file in another folder opened a sealed value. This is the limit that the paragraph above describes.
- The test found two defects, which B3 now fixes. `SunPKCS11` could not read the result of ECDH, so no value opened. A key without `CKA_DERIVE` sealed values that it could not open, and the backend reported the problem only at the first load.

`keytool -genkeypair` makes an EC key without `CKA_DERIVE`. To make a key that works, give `keytool` a `SunPKCS11` configuration with `attributes(generate, CKO_PRIVATE_KEY, CKK_EC) = { CKA_DERIVE = true }`.

**Containers.** A second manual test ran B6, which contains B3 and B4, with SoftHSM2 in Docker 29 on the same WSL host. First a small test program ran the backend in Debian 13 and Alpine containers. Then openHAB ran in an image built from openhab-docker, with the OpenBao add-on and an OpenBao 2.7.4 dev server in a second container. The PIN file came into the container as a file secret, and the token directory as a volume. The results:

- The backend worked as the user 9001 of the openhab-docker images. A token that the Debian container (SoftHSM 2.6.1) made opened in the Alpine container (SoftHSM 2.7.0), and the other way.
- The add-on refused `http` for the OpenBao container, so the test used TLS. It enrolled with a wrapping token, sealed the `secret_id` with `pkcs11` and removed the token from its settings. After a restart and in a new container, `${SECRET:}` and `${ENCRYPTED:}` references resolved, and no plaintext reached `userdata` or `conf`.
- A wrapping token that somebody else unwrapped first did not change the stored `secret_id`, and the Things stayed online. The test found that the warning did not say what to do, and the OpenBao add-on now names both cases (section 4).
- A copy of the sealed `secret_id` did not open with another token that had the same PIN and the same key alias.
- A PIN file that the openhab user cannot read held the Things with `UNKNOWN_PROVIDER`, and the backend logged one warning. The test found that the warning did not name the problem, and B3 now says that the openhab user cannot read the file.
- Docker Compose mounts a file secret from the host and keeps the owner and the mode of the host file, so set the mode on the host. A Docker Swarm secret has mode 0444 by default, and the backend refuses it. A Swarm secret with mode 0440 and group 9001 works. Kubernetes mounts a secret through links, and the backend follows them. The warning of B3 now names these cases.
- A token directory that belongs to another user fails with `Cannot load the PKCS#11 library` and `CKR_GENERAL_ERROR`, because SoftHSM2 cannot read its token. Give the token directory to the openhab user.
- The containers have no systemd, so the backend used a PIN file, as section 3 describes.

The image for this test is not published, because it contains SoftHSM2. A build from an unreleased distribution needs a small change to the openhab-docker Dockerfiles, which download a released zip: a build argument for the address of the zip. The alpha 2 image uses that change ([Phasing](#phasing)).

**Supported Windows versions.** The `cng` backend supports Windows 11 with a TPM 2.0, because that is the only configuration that we tested. Earlier Windows versions, Windows Server and TPM 1.2 are not tested and not supported. The backend can work on an untested version, but we do not treat a problem there as a bug. The backend refuses a TPM 1.2, because the Platform Crypto Provider cannot keep an ECDH key on it.

**Supported Macs.** The `secure-enclave` backend supports Macs with Apple Silicon on macOS 27, because that is the only configuration that we tested. Intel Macs, with or without a T2 chip, and earlier macOS versions are not tested and not supported. Apple stopped macOS updates for Intel Macs after macOS 26. On an Intel Mac, a USB token through `pkcs11` is the supported path, and SoftHSM2 can work but is not supported. We did not test openHAB as a LaunchDaemon before a user logs in. The test of another user only removed the access to the folders, and did not use a second account.

**Choose the Windows account before you store the first secret.** On Windows, the account that runs openHAB decides who can use the key and who can read the sealed values. Nobody can export the key, so openHAB cannot move it to another account. If the account changes, openHAB cannot open the sealed values, and you store every secret again.

| Account                                 | Key                                                                                                                                                                     | Sealed-value folder                                                                                                                                                                                            | Use                        |
| --------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------- |
| `NT SERVICE\openHAB`, a virtual account | In the profile of the virtual account. No other account can use it through CNG.                                                                                         | Only `NT SERVICE\openHAB` has access.                                                                                                                                                                          | Recommended                |
| LocalSystem                             | In the system profile. Every process that runs as `SYSTEM` can use it, and many Windows services run as `SYSTEM`.                                                       | Only the Administrators group has access, because Windows makes that group the owner of new files that `SYSTEM` creates. Every administrator can read the sealed values, but cannot open them without the key. | Works, with less isolation |
| The account of a person                 | The key belongs to the person, so every program that the person runs can use it. Key creation fails in a key-based SSH session, because that session has no DPAPI keys. | For an elevated administrator, the Administrators group owns the folder.                                                                                                                                       | Not supported              |

On Windows 11, the tests found these owners: `NT SERVICE\openHAB` for the virtual account, and `BUILTIN\Administrators` for LocalSystem. In every case, an administrator can run code as the openHAB account and use the key. So the choice of account protects the secrets from other users and services, not from administrators.

## Compatibility and downstream impact

- **Existing installations:** unchanged. Adopting the API is opt-in.
- **openhab-core:** four add-on type lists come from `AddonType.DEFAULT_TYPES` after C1. C2 adds the `secrets` type to `addon-1.0.0.xsd`, `EclipseAddonService`, `KarafAddonService`, `ConfigDescriptionI18nUtil` and the i18n Maven plugin.
- **REST clients:** validation errors for `password` parameters show `******` instead of the rejected value.
- **openhab-addons:**
  - a `secrets` category in the build and the docs, and the OpenBao add-on
  - Bindings that use `getConfig()` need no change. Add-ons that implement `ThingHandlerCallback` themselves compile unchanged, because the new methods have default implementations.
  - The tests of 23 add-ons pass against phase 1 up to A5. These add-ons implement `ThingHandlerCallback`, verify the calls on it, or call the deprecated `ConfigUtil` methods.
  - Two add-ons get a deprecation warning: CalDAV and OpenTelemetry. CalDAV resolves the configuration of a calendar Thing itself, so a `${SECRET:}` reference there fails with `NO_RESOLVER` until CalDAV uses framework resolution.
- **openhab-webui:**
  - the `secrets` type in the add-on store
  - a secret picker and an "encrypt" action for `password` parameters
  - a secrets status page
- **openhab-distro:** a `secrets=` key in `addons.cfg`, and Karaf features named `openhab-secrets-<name>`.
- **openhab-linuxpkg, openHABian:** an optional `LoadCredentialEncrypted=` drop-in for `openhab.service`, and the `/etc/credstore.openhab` directory.
- **openhab-docker:** document passing a token and its PIN file into the container. A USB token also needs a PKCS#11 library, such as OpenSC or `libykcs11`, and the PC/SC socket of the host. Either the image ships the libraries, or users extend the image. The alpha image ships them.
- **openhab-docs:** running openHAB as a Windows service, because `cng` needs a service account. The service wrapper of Karaf writes a configuration for the folder layout of a plain Karaf, so the documentation must list the changes for the openHAB folders.
- **Version compatibility:** older cores reject an add-on with `type="secrets"`.

## Phasing

| Phase | Scope                                                                                                                                                                                                                                                                        |
| ----- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 1     | `VariableResolver`, `SecretProvider`, `EncryptionProvider` and `SecretService`. `PlatformSecureStorage` with `systemd-creds`, `pkcs11`, `cng` and `secure-enclave`, automatic detection and the `software` backend. The `secrets` add-on type. Resolution for Thing and channel configuration. Validation and logging fixes. |
| 2     | OpenBao add-on, external and embedded mode, KV and Transit.                                                                                                                                                                                                                  |
| 3     | `/rest/secrets`, export masking, console commands, `SecretStore` and per-add-on scoping, OAuth migration.                                                                                                                                                                    |
| 4     | Resolution for module handlers, profiles and services.                                                                                                                                                                                                                       |
| 5     | Web UI and documentation.                                                                                                                                                                                                                                                    |

Phase 1 is a stack of small pull requests. Each one builds and passes its tests on its own. A pull request opens only after the one it depends on has a review. "Done" means that the change and its tests are complete, but the pull request is not open yet.

| PR | Change                                                         | Depends on | Status                          |
| -- | -------------------------------------------------------------- | ---------- | ------------------------------- |
| A1 | Keep configuration values out of logs and the Thing status     | –          | Merged, #6065                   |
| A2 | Add the `VariableResolver` SPI to config.core                  | –          | In review, #6064                |
| C1 | Derive the add-on type lists from `AddonType`                  | –          | In review, #6067                |
| A3 | Skip value checks for whole-value references                   | A2         | Done, opens after A2            |
| A4 | Resolve effective configuration in `ThingHandlerCallback`      | A2         | Done, opens after A2            |
| A5 | Use framework resolution in `BaseThingHandler`                 | A3, A4     | Done, opens after A3 and A4     |
| A6 | Hold Things until their references resolve                     | A5         | Done, opens after A5            |
| A7 | Keep references when handlers save configuration               | A5         | Done, opens after A5            |
| A8 | Add channel configuration helpers                              | A5         | Done, opens after A5            |
| B1 | Add the `org.openhab.core.secrets` bundle with `SecretService` | A2         | Done, opens after A2            |
| B2 | Add platform secure storage with `systemd-creds`               | B1         | Done, opens after B1            |
| B3 | Add the `pkcs11` backend                                       | B2         | Done, opens after B2            |
| C2 | Add the `secrets` add-on type                                  | C1         | Done, opens after C1            |
| B4 | Read the `pkcs11` PIN from a TPM-sealed credential             | B3         | Done, opens after B3            |
| B5 | Add the `cng` backend for Windows                              | B4         | Done, opens after B4            |
| B6 | Add the `secure-enclave` backend for macOS                     | B5         | Done, opens after B5            |
| B7 | Detect hardware, and add the `software` backend                | B6         | Done, opens after B6            |
| O1 | Add the OpenBao add-on, in openhab-addons                      | B1, B2, C2 | Done, opens after B1, B2 and C2 |
| O2 | Add embedded mode to the OpenBao add-on, in openhab-addons     | O1         | Done, opens after O1            |
| O3 | Add a reset, the web UI and people logins, in openhab-addons   | O2, B7     | Done, opens after O2 and B7     |

The unit tests of B2, B3, B4, B5 and B6 use software stand-ins for the TPM, the token, CNG and the Secure Enclave. B5 also passed a manual test with a TPM 2.0 on Windows 11, and B6 with the Secure Enclave of an M2 Mac on macOS 27.3. B3 passed a manual test with SoftHSM2, which is a software token, and B6 with the OpenBao add-on passed the same test in Docker containers ([Platform support](#platform-support)). Alpha 2 ran the whole stack on Windows, macOS and in Docker (below). The branches of the pull requests that are not open yet are on the fork `smitopher/openhab-core`, and the OpenBao add-on is on `smitopher/openhab-addons`.

**Alpha 1.** An openhab-distro build with phase 1 and the OpenBao add-on ran on Ubuntu 26.04 with systemd 259 and a physical TPM, an Intel firmware TPM (PTT) with Secure Boot off. It used an OpenBao 2.7.4 dev server. The platform backend was `systemd-creds`, and a small test binding checked the resolved values. That binding is not meant for a pull request. The alpha ran next to a production openHAB 5.3.0.M6 on the same host, and the production instance kept running, with the same process, through the whole run. 13 of the 14 tests ran, and all of them passed:

- A `${SECRET:}` reference resolved, and a wrong value took the Thing offline. The status did not show the value.
- A missing secret held the Thing with `NOT_FOUND`, and the Thing started about 2 seconds after the secret was added.
- An `${ENCRYPTED:}` value decrypted, and the same ciphertext in another Thing failed with `DECRYPTION_FAILED`.
- References in channel configuration resolved.
- A handler that saved its resolved configuration kept the references, and no plaintext reached `userdata`. This test needs a Thing that the UI creates, so it passed only in an earlier run without a physical TPM.
- A sealed OpenBao held the Things with `UNAVAILABLE`, and they started again within about a minute after the unseal.
- Without the credential, core logged that `CREDENTIALS_DIRECTORY` is not set, the add-on did not start, and references failed with `UNKNOWN_PROVIDER`. A credential that the host key also protects was refused, and references failed with `UNAVAILABLE`.

**Alpha 2.** The second test release has all four backends, from the branch `secrets-alpha-2`, and the OpenBao add-on. It ran on 2026-12-19 against an OpenBao 2.7.4 dev server with TLS. On each platform, openHAB enrolled with a single-use wrapping token, sealed the `secret_id` with its backend, and resolved a `${SECRET:}` and an `${ENCRYPTED:}` reference after a restart. No plaintext reached `userdata` or `conf`.

- **Windows 11** with a firmware TPM 2.0, with openHAB as a Windows service under `NT SERVICE\openHAB`. Only that account could read the folder of the sealed values, not even an administrator. As LocalSystem, the backend was not available and references waited with `UNKNOWN_PROVIDER`. After the switch back, everything worked again.
- **macOS 27.3** on an M2 Mac with `secure-enclave`. The key file had mode 600. Without access to the key file and the sealed values, the backend was not available and references waited.
- **Docker** with the alpha image and SoftHSM2 in a test layer. The add-ons came from the image. Without a reachable token, `libykcs11` failed with `CKR_DEVICE_ERROR`, and the backend reported it.

The run found one defect: after a change of the account, the warning repeated only the path of the folder. B5 and B6 now name the other account or user.

**Alpha 2.1.** It has the same Secrets API code as alpha 2, with the current openhab-core `main` merged in. On 2026-12-19, it ran on Linux with the physical TPM of the alpha 1 run, next to the production openHAB 5.3.0.RC1 on the same host, against a new OpenBao 2.7.4 dev server. It was installed from the published release. All 13 checks of the test script passed, and no file in `userdata` held a secret value. A pending Thing started 10 seconds after its secret was added, and the Things started 10 seconds after the unseal. The production instance kept the same process through the whole run. "Saving keeps the reference" passed in a separate run: a Thing created through the REST API, as the UI creates it, saved its resolved configuration through the channel `save`, and the stored configuration kept the `${SECRET:}` reference.

In the alpha 1 run, the check of a channel setting did not pass. The cause was the test script, which sent the text `REFRESH` to a String item and so replaced the state of the item. The alpha 2.1 run reads the item without a command, and the check passes.

**Alpha 3.** It is the alpha 2.1 release with the OpenBao add-on of O2 in embedded mode. On 2026-12-20, it ran on the three platforms below, each time with an empty `userdata/openbao`. The first start initialized and configured the server and unsealed it by itself, within a minute after openHAB started. On each platform, the same checks passed:

- A secret stored with `openhab:openbao put` resolved, and a wrong value took the Thing offline.
- A missing secret held its Thing, which started 6 to 8 seconds after `put`.
- An `${ENCRYPTED:}` value from `openhab:openbao encrypt` decrypted, and the same ciphertext in another Thing failed with `DECRYPTION_FAILED`.
- A channel setting resolved.
- The console showed only `*` for a value.
- A killed server started again and unsealed. A restart of openHAB unsealed the server without a new initialization and left no server process behind.
- `openhab:openbao recovery` showed the recovery key once and deleted the sealed copy.
- No file in `userdata` or `conf` held a secret value.

The platforms:

- **Linux** with the physical TPM of the alpha 1 run and `systemd-creds`, next to the production openHAB. The add-on downloaded OpenBao. 23 of 23 checks passed. The console also refused two different values, and the warning about the recovery key stopped after the command. Without the credential, the add-on waited and started no server. Core refused a credential that the host key also protects. The add-on refused a key from other hardware with the message about a cleared TPM, and the sealed state did not change.
- **Windows 11** with a TPM and `cng`, as `NT SERVICE\openHAB`. The add-on downloaded OpenBao. 14 of 16 checks passed. The 2 failures were faults of the test script. One check expected the download in the log of a later start, and one check waited less than the retry delay below.
- **macOS 27.3** on an M2 Mac with `secure-enclave`. The add-on used `bao` from the `PATH`. 19 of 19 checks passed. A deleted key of embedded mode made the add-on create a new key, which it then refused before it started the server.

The run found two defects, and O2 now fixes both:

- With a key from other hardware, the add-on downloaded OpenBao again and sealed the hash of the program with the wrong key. Only then did it refuse the sealed state. The add-on now checks the key first.
- On Windows, `userdata/openbao` inherited read access for all local users from its parent folder. The key of embedded mode sealed the files, so no value leaked. The add-on now gives only the account that runs openHAB access, as core does for its own folder.

The run also showed a limit of the SPI. The OpenBao provider registers while the embedded server starts, so a Thing that the framework initializes then fails with `UNAVAILABLE`. A provider cannot report that it became available, so the Thing waits for the next retry of the framework. After a restart on Windows, the server was ready after 53 seconds, and the Thing started after 97 seconds. Open question 11 asks how to close this gap.

**Alpha 4.** It is the alpha 3 release with the secrets bundle of B7 and the OpenBao add-on of O3. On 2026-12-20, it ran as an upgrade of the alpha 3 installations on Linux and Windows, which kept their secrets and their embedded servers. On both platforms, these checks passed:

- The upgrade started the server without a new initialization or download, and the secrets of alpha 3 resolved.
- With `backend=auto`, core detected the backend of the host.
- A reset with a wrong word deleted nothing. A reset with `RESET` deleted the secrets, created the server again without a download, and the Things waited for their secrets.
- `openhab:openbao user` showed only `*`, and the login with the password worked, while a wrong password failed.
- After the reset, an old `${ENCRYPTED:}` value failed, and a new one decrypted.
- The web UI answered on `127.0.0.1` with `webUi=true`, refused a connection on the LAN address, and was gone with `webUi=false`.
- A restart unsealed the server without a new initialization.

The platforms:

- **Linux** with the physical TPM and `systemd-creds`, next to the production openHAB. 21 of 23 checks passed on the first run. The 2 failures were faults of the test script, and the checks passed after the fix. The audit log had mode 600 and held no secret value. Without `INSECURE`, core refused the `software` backend. With `INSECURE`, it logged the warning. The add-on then created a new key of embedded mode with the `software` backend, and it refused that key, because only the key that the TPM seals opens the existing server.
- **Windows 11** with a TPM and `cng`, as `NT SERVICE\openHAB`. 17 of 18 checks passed. The failure was a fault of the test script, and the corrected check passed: an administrator could not read the files in `userdata\openbao`, including the files that the reset created.
- **macOS 27.3** on an M2 Mac with `secure-enclave`, only a manual test of a new installation without settings. Detection, the first start, a login and a reset worked.

The run found two defects, and B7 and O3 now fix both:

- On a new installation, the add-on did nothing, because its component needed saved settings. Embedded mode is the default, so the add-on now starts without them.
- With `backend=auto` and a recorded backend, core ignored a software key that was left behind, and it said nothing. With `backend=systemd-creds` set, the same files stopped the backend. Both now log which folders to delete and use the backend.

The review before alpha 4 also found that the first initialization of the embedded server can take as long as the add-on waited for it. A lost answer would lose the unseal key. No run lost a key, and O3 now waits up to 2 minutes.

Not tested: the move of software values to a TPM or a Secure Enclave on real hardware, which only unit tests cover, and the `software` backend on Windows and macOS.

B3 and B4 still need a run with a hardware token before their pull requests open. No run so far updated the kernel or the firmware between the sealing and the use of a credential.

**Container images for the alpha.** Alpha images for Docker and Kubernetes go to the GitHub Container Registry of the fork, `ghcr.io/smitopher/`, and not to Docker Hub. The image names do not contain `openhab`, and each image has a label that marks it as an unofficial test build of unmerged code. So nobody can mistake an alpha image for the official `openhab/openhab` images. Run an alpha image next to a production openHAB, not in its place, and use test passwords only. The alpha 2 image is `ghcr.io/smitopher/secrets-alpha:2`, for x86-64 only. It adds OpenSC and `libykcs11` for USB tokens, and it does not contain SoftHSM2.

### Beta criteria

The test releases stay alpha releases until the Secrets API is feature complete, and the first release after that is the beta. Feature complete means that all five phases are built, not that they are merged:

- **Phase 1** is code complete.
- **Phase 2** is built, except the move to a new host in embedded mode (section 4).
- **Phase 3:** `/rest/secrets`, export masking, the console commands, `SecretStore` with a scope for each add-on, and the OAuth migration.
- **Phase 4:** resolution for module handlers, profiles and services.
- **Phase 5:** the Web UI and the documentation. In the UI, a user can configure the secrets add-on, store a secret and pick a secret. The console and a file editor are not necessary.

Two things do not hold back the beta:

- **Defects and hardware coverage.** The beta is there to find them. Testers can try hardware that no run covered yet during the beta, such as a Raspberry Pi or a hardware token for B3 and B4.
- **Merges.** Beta releases come from the fork, like the alpha releases. The reviews of the pull requests continue in parallel.

The feature freeze starts at the first release candidate, RC1, and not at the beta. So a beta release can still add a feature, and the releases from RC1 on fix only defects.

## Open questions

1. **Device PINs.** Answered in Revision 7: `SunPKCS11` cannot use a YubiKey PIV or OpenSC token without a login, so `pkcs11` needs a PIN. A device PIN unlocks only its token, so rule 1 now permits it. On a host with a TPM and systemd, the TPM seals the PIN (B4). Otherwise openHAB reads it from a file that only openHAB may read.
1. **TPM in containers.** Is a native TPM backend (JNA to `libtss2-esys`) worth building so containers can use a TPM?
1. **Podman Quadlet.** systemd can decrypt a credential into the unit's RAM-only directory and mount it into the container. Does that count as plaintext outside openHAB?
1. **OpenBao's own unseal in external mode.** Does rule 1 cover it, or is it the operator's responsibility?
1. **Embedded OpenBao.** Is openHAB willing to download, supervise and patch a security-critical binary? Partly answered in Revision 26: the add-on pins one OpenBao version with SHA-256 hashes, so a patch of OpenBao needs a new add-on release. An admin who wants to patch sooner can install `bao` and enter its path in `baoPath`.
1. **The JWT signing key.** `userdata/secrets/` already holds the REST API's JWT signing key in plaintext. Should a later change move it into platform secure storage?
1. **Fields in a secret.** Answered in Revision 10 for OpenBao: the add-on reads the field after `#`, or the field `value` without `#` (section 4). Core has no rule for fields, so each provider defines its own. Other stores, such as 1Password, also keep several fields in one item.
1. **TLS client keys in hardware.** Which phase gets the TLS identity API (section 3)? Is `tpm2-pkcs11` an acceptable way for a Linux TPM to sign, given that it adds a PKCS#11 library and its own store of wrapped keys?
1. **OpenBao's Kubernetes auth method.** In a Kubernetes pod, the add-on could log in to OpenBao with the service account token of the pod, through the `kubernetes` auth method of OpenBao. Then no `secret_id`, no PIN file and no USB token exist. The cluster issues the token for one pod and one audience, and replaces it about every hour. But the token is a bearer token in a file that the pod can read, and the cluster protects it, not hardware. Does rule 1 permit it on Kubernetes?
1. **Leased secrets.** OpenBao's Databases, LDAP, RabbitMQ and Kubernetes engines create credentials that expire, and OpenBao renews or rotates them. A Thing configuration holds a fixed value. These engines need lease renewal and a way to give the new value to the handler. For example, the framework could initialize the Thing again. Is this worth a later phase? Phase 2 covers only KV and Transit.
1. **A provider that becomes available.** The framework tries a held Thing again when a provider registers or goes away, and after its retry delay. A provider that registers before its store is ready cannot report the moment when the store becomes ready. Should `SecretProvider` get a way to report a change of its availability, or should a provider register only when its store is ready? With a later registration, the console commands and the status of the provider need another way to work while the store starts.
1. **MFA for people in embedded mode.** A person logs in to the embedded server with a password only. OpenBao offers MFA, but openHAB's policy would then need the identity endpoints of OpenBao, which give more rights than openHAB needs today. The server listens only on `127.0.0.1`, so a login needs access to the host or a tunnel first. Is a password enough, or should the add-on configure MFA?

**Revision 1:** added file-based installations, limited masking to exports, and listed admin access as not protected.

**Revision 2:** removed plaintext from all sources, and added `ENC[…]` values for files and the environment.

**Revision 3:**

- Moved secret storage and encryption to add-ons of a new `secrets` type, with OpenBao first.
- Core keeps references, SPIs and hardware-backed platform secure storage for the credentials of the add-ons.
- Added `${ENCRYPTED:}` (OpenBao Transit), and a "Why OpenBao" part with the history of the project and the reasons for the choice.
- Defined several providers: a default `SecretProvider`, no fallback between providers, and `${ENCRYPTED:}` values that name their provider.
- Removed the managed store, master key, recovery code, `file` and `env` providers, `ENC[…]`, and the DPAPI, Keychain, passphrase and KMS key sources.
- Made hardware a requirement.
- Applied the scope for each add-on to all bundles, with no install restrictions.

**Revision 4:**

- Started phase 1, and listed its pull requests.
- The framework resolves references through `ThingHandlerCallback`, and `ConfigUtil` keeps only `${ENV:}`.
- Defined failure reasons, the retry rules for unresolved references, the write-back rule and channel helpers.
- Added `EncryptionProvider.getId()`, `DecryptionException`, the encryption context format, provider id rules and the rule for `/` in names.
- Replaced `PlatformKeyProtector` with the storage-style `PlatformSecureStorage`. Backends stay internal, and blobs go to `userdata/secrets/platform/`.
- Described the `pkcs11` envelope format and the limits of the hardware checks.
- Masked `password` values in validation messages.
- Answered open question 6: the SPI goes into config.core, and the secrets services go into a new `org.openhab.core.secrets` bundle. Added a question about the JWT signing key.

**Revision 5:**

- Added section 7, "Managing secrets": one Main UI page for every provider, Verify, which replaces a "show value" action, and the store's own web UI as a separate tool with its own login.
- Added `SecretProvider.getManagementUrl()` and the `verify` endpoint.
- Added open questions about fields in a secret and about leased secrets.

**Revision 6:**

- Matched section 1 to the phase 1 code. It names the new `ThingHandlerCallback` and `ConfigDescriptionValidator` methods.
- Changed the write-back rule. A reference stays when a handler writes back its resolved value, and any other value replaces it. Revision 4 refused other values, but that also refused a user who changes a reference to a literal value.
- Added two cases that hold a Thing: a resolved value that fails validation, and a configuration update of a running Thing.
- Kept the old behavior for a failed `${ENV:}` reference.
- Added the status of each pull request, and the add-on test results.

**Revision 7:**

- Permitted a device PIN for `pkcs11` (rule 1 and open question 1). `SunPKCS11` always logs in to YubiKey PIV and OpenSC tokens, so a PIN-less token cannot work.
- Limited `pkcs11` to EC keys, and described its ECDH envelope and its login rules.
- Refused `systemd-creds` credentials that the host key also protects, and moved the encrypted copies to `/etc/credstore.openhab`.
- Marked B1, B2, B3 and C2 as done.

**Revision 8:**

- On a host with a TPM, the `pkcs11` PIN is a TPM-sealed `systemd-creds` credential, so no plaintext PIN file exists there (rule 1, section 3, and the new pull request B4).
- Added theft of the whole device to the threat model, and listed the two steps that need a person: enrollment and recovery.
- Described signed PCR policies, which let `systemd-creds` credentials survive Secure Boot and kernel updates.

**Revision 9:**

- Limited the refusal of a `pkcs11` PIN file to hosts with a TPM and systemd, because a container without systemd cannot seal the PIN (rule 1 and section 3).
- Described how the backend finds the TPM and systemd, and named the `pkcs11PinCredential` setting.
- Marked B4 as done.

**Revision 10:**

- Answered open question 7 for OpenBao: `#` selects a field, and the field `value` is the default.
- The first OpenBao release uses AppRole. TLS certificate auth waits for a core API that lets TLS use a key in hardware (sections 3 and 4).
- Described enrollment with a wrapping token, and with a `secret_id` that root seals for `systemd-creds`.
- Secrets add-ons keep their settings out of their service properties, because Declarative Services publishes them there.
- The bundle manifest declares `PlatformSecureStorage`, so add-ons that require it resolve.
- Added the OpenBao add-on to the pull request list, and the results of the first test release, which ran with a virtual TPM.

**Revision 11:**

- Added the results of a test release on a physical TPM, next to a production openHAB on the same host.

**Revision 12:**

- Added the results of the `cng` prototype, which passed on Windows 11 with a TPM 2.0 as `SYSTEM` and as `NT SERVICE\openHAB`.
- Moved `cng` to phase 1, and added it to the pull request list as B5.

**Revision 13:**

- Decided that `cng` uses a user key of the openHAB service account, with no PIN, and that openHAB runs as a Windows service for it (section 3 and Platform support).
- `cng` reports a lost key and does not create a new one while sealed values exist.

**Revision 14:**

- Stated that `cng` supports only Windows 11 with a TPM 2.0, and that earlier Windows versions, Windows Server and TPM 1.2 are not tested and not supported (Platform support).

**Revision 15:**

- Added how to choose the Windows account for `cng`, with the owner of the sealed-value folder for `NT SERVICE\openHAB` and for LocalSystem (Platform support).

**Revision 16:**

- The test results name only the run on a physical TPM. The earlier run with a virtual TPM is no longer part of the record.
- Added SoftHSM2 as a setup that can work on a host without supported hardware, but is not supported (Rules, Threat model and Platform support).

**Revision 17:**

- Added the `secure-enclave` backend: a Secure Enclave key in a key file instead of the keychain, so it needs no signed helper (section 3). It passed a manual test on an M2 Mac.
- Moved `secure-enclave` to phase 1, and added it to the pull request list as B6.
- Stated that `secure-enclave` supports only Apple Silicon on macOS 27, and that Intel Macs and earlier macOS versions are not tested and not supported (Platform support).

**Revision 18:**

- Described the missing core API for TLS client keys in hardware: an identity for each add-on, signatures in each backend, the certificate lifecycle and the OpenBao setup (section 3).
- Added an open question about the phase of that API and about `tpm2-pkcs11`.

**Revision 19:**

- Added the results of a manual test of `pkcs11` with SoftHSM2 in WSL (Platform support).
- Described the `CKA_DERIVE` attribute of the `pkcs11` key, the test value at every start and the readable ECDH result (section 3). The SoftHSM2 test showed the need for both.
- Described the refusal of a PIN file that every user can read or change, and the Kubernetes file mode for a PIN file (section 3).

**Revision 20:**

- Alpha images for Docker and Kubernetes go to the GitHub Container Registry of the fork, not to Docker Hub, with names and labels that mark them as unofficial (Phasing).

**Revision 21:**

- Added an open question about the Kubernetes auth method of OpenBao, which needs no `secret_id` but uses a bearer token that the cluster protects.

**Revision 22:**

- Added the results of a manual test of `pkcs11` with SoftHSM2 and the OpenBao add-on in Docker containers, with the file modes of Compose, Swarm and Kubernetes secrets and the error for a token directory of another user (Platform support and Phasing).
- Described the warning of the OpenBao add-on for a wrapping token that cannot be unwrapped (section 4).

**Revision 23:**

- Added the results of alpha 2 on Windows, macOS and Docker (Phasing).
- Described the warning of `cng` and `secure-enclave` when another account or user sealed the values (section 3 and Platform support).
- Added the PKCS#11 libraries of the image and the Windows service documentation to the downstream changes (Compatibility).
- Updated passages that still described the state before alpha 2: the summary, the test notes of `cng` and `secure-enclave`, the backends that accept a wrapping token, the unpublished test image, and the answer to open question 1.

**Revision 24:**

- Added the results of alpha 2.1 on Linux with a physical TPM, so all four backends ran on alpha 2 or 2.1 (Phasing).
- Explained why the check of a channel setting did not pass in the alpha 1 run (Phasing).

**Revision 25:**

- Added the result of "Saving keeps the reference" with alpha 2.1 on the physical TPM, so every runbook test passed there (Phasing).

**Revision 26:**

- Described embedded mode of the OpenBao add-on as built (section 4): the source of the program, the key of embedded mode, the recovery key and the console commands.
- Moved embedded mode from phase 4 to phase 2, and added it to the pull request list as O2.
- Added the results of alpha 3 on Linux, Windows and macOS, and the two defects that it found (Phasing).
- Partly answered open question 5, and added open question 11 about a provider that becomes available after it registers.
- Updated the summary, the steps that need a person and section 7 for embedded mode.

**Revision 27:**

- Added the criteria for the beta: all five phases built, with defects, hardware coverage and merges left to the beta, and the feature freeze at RC1 (Phasing).

**Revision 28:**

- Added automatic detection of the backend, the `software` backend, which is NOT SECURE, and the move of its values to hardware (section 3). Rule 2, the threat model and Platform support name the `software` backend as not supported.
- Made embedded mode the default, and added the web UI, logins for people, the audit log and the reset of embedded mode (sections 4 and 7).
- Added B7 and O3 to the pull request list, and the results of alpha 4 and the two defects that it found (Phasing).
- Added open question 12 about MFA for people in embedded mode.

Claude Opus 5.5 the bot
