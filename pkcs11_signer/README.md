# PKCS#11 Signer Plugin

## Description

Keeps ACA-Py signing keys in a hardware security module (HSM) reached through PKCS#11. The plugin registers a `PKCS11Signer` with ACA-Py's `SignerRegistry`. Keys created with that provider are generated on the token, ACA-Py stores only the public key, and `wallet.sign_message` sends signing to the token.

Requires ACA-Py 1.8.0 or later, which adds external signer support (`acapy_agent.wallet.signer_registry`). See ACA-Py's `docs/features/ExternalSigners.md` for the dispatch model.

The plugin is standalone: it is not in the repository's all-plugins image (root `Dockerfile`) or the `plugins` extra of `acapy-plugins-bundle`. Install it alongside ACA-Py.

| | |
|---|---|
| Key types | P-256 only |
| Signature | SHA-256 digest computed by the plugin, signed on the token with `CKM_ECDSA`; returned as raw `r‖s` (64 bytes) |
| Private keys | `CKA_SENSITIVE=true`, `CKA_EXTRACTABLE=false`, signing only (`CKA_DERIVE=false`); labelled with the `key_ref` ACA-Py generates |
| Sessions | One authenticated read-write session, so PKCS#11 calls run one at a time; reopened automatically after a connection loss. Run more agents to sign in parallel |
| Key lookup | Each key is found by its label and cached with the session; past `key_cache_size` cached objects, the least recently used is evicted |
| Key rotation | Create a new key with `POST /wallet/keys`. Never delete a token key and create another under the same label: ACA-Py identifies the key to the signer only by its label, so the replacement would sign in place of the key whose public key ACA-Py stored |
| Audit | `generate_keypair` and `sign` are logged to the `pkcs11_signer.audit` logger, with the provider and `key_ref` in the message |

## Configuration

Values come from `plugin_config.pkcs11` (`--plugin-config` or `-o pkcs11.<key>=<value>`). Each falls back to its environment variable. ACA-Py parses both as YAML, and string settings reject other types, so quote a numeric label: `-o "pkcs11.token_name='1234'"`.

| Key | Env var | Required | Default | Meaning |
|---|---|---|---|---|
| `library_path` | `PKCS11_LIBRARY_PATH` | yes | | Path to the vendor PKCS#11 library |
| `token_name` | `PKCS11_TOKEN_NAME` | yes | | Token label |
| `pin_env` | | | `PKCS11_PIN` | Name of the env var holding the user PIN |
| `provider` | `PKCS11_PROVIDER` | | `pkcs11` | Provider name stored in key metadata; keep it stable |
| `slot` | `PKCS11_SLOT` | | | Slot id, when several tokens share a label. Every slot's info is still read: another slot's connection error leaves the signer `disconnected`; any other error aborts startup or fails the signer. See [Token selection](docs/architecture.md#token-selection) |
| `key_cache_size` | `PKCS11_KEY_CACHE_SIZE` | | `256` | Maximum key objects cached per session; `0` disables the cache |

The PIN is only read from the environment.

If the plugin is loaded, missing or invalid configuration, a PKCS#11 library load failure, a rejected PIN, or an ambiguous token match aborts ACA-Py startup. If the HSM or token is temporarily unavailable, ACA-Py starts with the signer disconnected and reconnects in the background. Signing requests fail while it is disconnected; requests that detect a connection loss retry `sign` and `get_public_key` once after a successful reconnect. `generate_keypair` is not retried because the key may have been created before the failure.

The signer always reinitializes the PKCS#11 library during reconnect. With `python-pkcs11` 0.10.1 the whole agent pauses while the library finalizes; see [docs/architecture.md](docs/architecture.md#limits). A wrong PIN discovered during reconnect permanently fails the signer without further login attempts; fixing the PIN requires an agent restart.

```sh
export PKCS11_PIN=1234
aca-py start \
  --plugin pkcs11_signer \
  -o pkcs11.provider=hsm \
  -o pkcs11.library_path=/path/to/vendor-pkcs11.so \
  -o pkcs11.token_name=issuer \
  ...
```

## Usage

Create a key on the token:

```http
POST /wallet/keys
{ "alg": "p256", "provider": "hsm", "kid": "did:web:issuer.example#key-1" }
```

The key is then used like any wallet key, for example by `POST /wallet/jwt/sign` with `"verificationMethod": "did:web:issuer.example#key-1"`.

`GET /pkcs11/status` reports the connection state. Authenticated tenants see only `connected`, `disconnected`, or `failed`; admins also see the last connection error or permanent failure reason. The route is for monitoring and alerts, not a Kubernetes readiness probe.

## Thales Luna

The plugin is tested only against BouncyHsm. To run it against a Luna partition, install the Luna Minimal Client in the ACA-Py image or mount it, then set:

```sh
export PKCS11_LIBRARY_PATH=/usr/local/luna/libs/64/libCryptoki2.so  # full client: libCryptoki2_64.so
export ChrystokiConfigurationPath=/usr/local/luna/config            # directory holding Chrystoki.conf
export PKCS11_TOKEN_NAME=<partition label, or HA group label>
export PKCS11_PIN=<partition Crypto Officer password>
```

- Register the client with the appliance (NTLS) and assign it the partition; `Chrystoki.conf` points to the client certificate, key, and server CA.
- For an HA group, enable HA Only (`hagroup haonly -enable`) so applications see only the HA virtual slot.
- Set `ReceiveTimeout` in `Chrystoki.conf`; it is the only bound on a call that hangs in the library.
- Check which error codes Luna returns when it loses the connection; only those listed in [Error handling](docs/architecture.md#error-handling) trigger a reconnect.

## Testing

```sh
poetry install --all-extras
poetry run pytest
```

Integration tests run ACA-Py against the BouncyHsm simulator; see [integration/README.md](integration/README.md).
