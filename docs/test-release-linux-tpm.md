# Test Release: Secrets API With OpenBao on Linux With a TPM

This test release contains unmerged code. Do not use it for a production installation.

- **Core:** the local branch `secrets-phase2-base`. It has phase 1 (A2–A8, B1–B4, C2) and the B2 `bnd.bnd` fix.
- **Distro:** openhab-distro `main` at `1cc8a90`, built against that core.
- **Add-ons:** in `addons/` of the archive. Both are local commits that are not pushed.
  - `org.openhab.secrets.openbao`, the OpenBao provider, from the branch `secrets-openbao-addon` at `0fa386e389`.
  - `org.openhab.binding.secretstest`, a binding for tests only, from the branch `secrets-test-binding` at `1a9c7f7cb7`. Its Thing goes online only when the resolved secret has the expected SHA-256 hash, and it never shows the secret. `addons/README-secretstest.md` describes it.

The test release runs next to an existing openHAB installation. It uses its own directory, its own user data and port 8081.

The last run passed every test of this runbook on 2026-12-18, on Ubuntu 26.04.1 with systemd 259 in a Hyper-V VM with a virtual TPM, against an OpenBao 2.7.4 dev server.

## Requirements

- Linux with systemd 252 or later and a TPM 2.0. Ubuntu 24.04 has systemd 255. Ubuntu 22.04 has systemd 249, which is too old.
- The TPM2 libraries that systemd loads, and Java 21. On Ubuntu, install them with this command:

  ```bash
  sudo apt install tpm2-tools openjdk-21-jre-headless
  ```

  The package `tpm2-tools` installs the `libtss2` libraries of the release as dependencies. Their package names change between releases.

- Check the TPM with `systemd-analyze has-tpm2`. Before systemd 258, the command is `systemd-creds has-tpm2`. Each line of the output must start with `+`. If the driver line starts with `-`, the kernel has no TPM device: enable the TPM (fTPM or PTT) in the firmware settings, or add a virtual TPM to the VM.
- An OpenBao server with TLS. The `bao` CLI on the host, with an administrator token in `BAO_ADDR` and `BAO_TOKEN`.
- The archive `openhab-5.3.0-SNAPSHOT-secrets-test.tar.gz` of this test release.

## Configure OpenBao

Run the commands of the section "Configure OpenBao" in the add-on README (`addons/README-openbao.md` in the archive).
They enable KV version 2 and Transit, create the Transit key `openhab` with `derived=true`, the policy `openhab` and the AppRole `openhab`.
A dev server (`bao server -dev`) already has KV version 2 at `secret/`, so leave out the first command there.

Write the role ID to a variable:

```bash
ROLE_ID=$(bao read -field=role_id auth/approle/role/openhab/role-id)
```

Write a test secret:

```bash
bao kv put -mount=secret openhab/test/router password=correct-horse
```

## Install the Test Release

1. Create the user and the directory:

   ```bash
   sudo useradd --system --home-dir /opt/openhab-test --shell /usr/sbin/nologin openhab-test
   sudo install -d -o openhab-test -g openhab-test /opt/openhab-test
   ```

1. Extract the archive:

   ```bash
   sudo -u openhab-test tar -xzf openhab-5.3.0-SNAPSHOT-secrets-test.tar.gz -C /opt/openhab-test
   ```

1. Set the platform storage backend and the add-on settings in `conf/services/runtime.cfg`.
   Replace the URL with the address of your server.
   Leave out `caCertificate` if the Java trust store already trusts the server certificate.
   The file does not end with a line break, so the block starts with an empty line.

   ```bash
   sudo -u openhab-test tee -a /opt/openhab-test/conf/services/runtime.cfg <<EOF

   org.openhab.secrets.platform:backend=systemd-creds
   org.openhab.secrets.openbao:url=https://bao.example.net:8200
   org.openhab.secrets.openbao:roleId=$ROLE_ID
   org.openhab.secrets.openbao:caCertificate=$(tr -d '\n' < /path/to/ca.pem)
   EOF
   ```

## Seal the `secret_id` With the TPM

The `systemd-creds` backend is read-only, so root seals the `secret_id`:

```bash
sudo install -d -m 0755 /etc/credstore.openhab
bao write -field=secret_id -f auth/approle/role/openhab/secret-id \
  | sudo systemd-creds encrypt --with-key=tpm2 --name=org.openhab.secrets.openbao - /etc/credstore.openhab/org.openhab.secrets.openbao
sudo chmod 0644 /etc/credstore.openhab/org.openhab.secrets.openbao
```

The encrypted copy must be readable by the openHAB user, because the backend reads its header to check that the TPM alone seals it.
`systemd-creds` writes the file with mode 0644, so the `chmod` changes nothing with the default umask.
The TPM of this host is necessary to decrypt it.

## Create the Service

The backend reads the credential from `$CREDENTIALS_DIRECTORY`, so openHAB must run as a systemd service:

```bash
sudo tee /etc/systemd/system/openhab-test.service <<'EOF'
[Unit]
Description=openHAB test release (Secrets API)
After=network-online.target
Wants=network-online.target

[Service]
User=openhab-test
Group=openhab-test
WorkingDirectory=/opt/openhab-test
Environment=OPENHAB_HTTP_PORT=8081
Environment=OPENHAB_HTTPS_PORT=8444
LoadCredentialEncrypted=org.openhab.secrets.openbao:/etc/credstore.openhab/org.openhab.secrets.openbao
ExecStart=/opt/openhab-test/start.sh server
SuccessExitStatus=0 143
TimeoutStopSec=120

[Install]
WantedBy=multi-user.target
EOF
sudo systemctl daemon-reload
sudo systemctl start openhab-test
```

The first start takes a few minutes.
Open `http://<host>:8081` and create the administrator account.

## Tests

Watch the log in a second terminal:

```bash
sudo tail -F /opt/openhab-test/userdata/logs/openhab.log
```

| Test                         | Steps                                                                                                                                                                                                                                                                                        | Expected result                                                                                                                                                                                       |
| ---------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Backend is available         | Open Settings → System Services → Secrets Platform Storage.                                                                                                                                                                                                                                  | The backend is `systemd-creds`. The log shows no warning "Platform secure storage backend … is not available".                                                                                        |
| Add-ons are installed        | Open Settings → Add-on Store.                                                                                                                                                                                                                                                                | "OpenBao Secrets" and "Secrets Test Binding" show as installed.                                                                                                                                       |
| A secret resolves            | Create the file `conf/things/secretstest.things` with the line `Thing secretstest:check:router "Router" [ secret="${SECRET:openbao/test/router#password}", expectedSha256="9dca666eb54730714630d1519264a7bf1eeaad00b8f2edc90d3ecbfad928d163" ]`. The hash is the SHA-256 of `correct-horse`. | `secretstest:check:router` is `ONLINE`. The channel `fingerprint` shows `9dca666e`.                                                                                                                   |
| A wrong value fails          | Run `bao kv put -mount=secret openhab/test/router password=other`, then disable and enable the Thing.                                                                                                                                                                                        | The Thing is `OFFLINE` with `CONFIGURATION_ERROR`. The channel `fingerprint` shows a value other than `9dca666e`. Put `correct-horse` back afterwards.                                                |
| A missing secret waits       | Add a Thing with `secret="${SECRET:openbao/test/garage#password}"` and the same `expectedSha256`.                                                                                                                                                                                            | The Thing is `UNINITIALIZED` with `HANDLER_CONFIGURATION_PENDING`, and the description names the reference.                                                                                           |
| A pending Thing recovers     | Run `bao kv put -mount=secret openhab/test/garage password=correct-horse`, and wait for the next retry.                                                                                                                                                                                      | The Thing goes `ONLINE` without a restart.                                                                                                                                                            |
| An encrypted value resolves  | Run `bao write -field=ciphertext transit/encrypt/openhab plaintext=$(printf correct-horse \| base64) context=$(printf 'secretstest:check:enc/secret' \| base64)`. Add the Thing `secretstest:check:enc` with `secret="${ENCRYPTED:openbao/<ciphertext>}"` and the same `expectedSha256`.     | `secretstest:check:enc` is `ONLINE`.                                                                                                                                                                  |
| A copied ciphertext fails    | Copy the same `${ENCRYPTED:…}` value into a Thing with another UID.                                                                                                                                                                                                                          | The Thing waits with `HANDLER_CONFIGURATION_PENDING` and `DECRYPTION_FAILED`, because the context does not match.                                                                                     |
| A channel setting resolves   | In the UI, open the channel `channelCheck` of a Thing, and set its `secret` to a reference and `expectedSha256` to the hash. Link an item to the channel.                                                                                                                                    | The item shows `9dca666e match`.                                                                                                                                                                      |
| Saving keeps the reference   | Create the Thing in the UI instead of a file. Link a Switch item to the channel `save`, and send `ON`. Then open the code tab of the Thing.                                                                                                                                                  | `lastSaved` has a time, and `secret` still shows the `${SECRET:…}` reference, not the value.                                                                                                          |
| OpenBao outage               | Stop OpenBao, seal it with `bao operator seal`, or block its port. Then restart `openhab-test`.                                                                                                                                                                                              | The Things wait with `HANDLER_CONFIGURATION_PENDING` and `UNAVAILABLE`. After OpenBao is back, they go `ONLINE` without a restart, within about a minute.                                             |
| A missing credential         | Remove `LoadCredentialEncrypted=` from the unit, run `daemon-reload`, and restart `openhab-test`.                                                                                                                                                                                            | The log warns that `CREDENTIALS_DIRECTORY` is not set, so the backend is not available. The OpenBao add-on does not start, and the Things wait with `UNKNOWN_PROVIDER`. Put the line back afterwards. |
| A credential without the TPM | Encrypt the `secret_id` again with `--with-key=host`, replace the file in `/etc/credstore.openhab`, and restart.                                                                                                                                                                             | The log shows "The TPM alone does not protect the credential", and the Things wait with `UNAVAILABLE`. Seal it again with `--with-key=tpm2` afterwards.                                               |

## Remove the Test Release

```bash
sudo systemctl disable --now openhab-test
sudo rm /etc/systemd/system/openhab-test.service
sudo systemctl daemon-reload
sudo rm -r /opt/openhab-test /etc/credstore.openhab/org.openhab.secrets.openbao
sudo userdel openhab-test
```

In OpenBao, destroy the `secret_id` values of the role:

```bash
bao list auth/approle/role/openhab/secret-id
bao write auth/approle/role/openhab/secret-id-accessor/destroy secret_id_accessor=<accessor>
```
