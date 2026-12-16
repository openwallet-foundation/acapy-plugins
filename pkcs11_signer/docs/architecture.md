# `pkcs11_signer` design

`pkcs11_signer` keeps ACA-Py signing keys on a PKCS#11 token. It implements ACA-Py's `Signer` protocol and registers it with the `SignerRegistry`; ACA-Py owns key records, key creation routes, and sign dispatch. ACA-Py's `docs/features/ExternalSigners.md` describes the core side.

## Components

| Owner | Component | Role |
|---|---|---|
| ACA-Py | `POST /wallet/keys` (`provider`) | Generates a `key_ref` (UUID), calls `Signer.generate_keypair`, stores the public key with `{provider, key_ref}` metadata |
| ACA-Py | `BaseWallet._get_external_signature` | Sends `sign_message` for keys with `provider` metadata to the registered signer |
| ACA-Py | `SignerRegistry` | Signers by provider name |
| Plugin | `setup()` | Reads `Pkcs11Config`, builds a `PKCS11Signer`, registers it under `provider`, and binds it in the injection context for the status route |
| Plugin | `PKCS11Signer` | Generates keys, signs, and reads public keys on the token |
| Plugin | `PKCS11Connection` (`PKCS11Signer.connection`) | Manages the session, the key cache, recovery, and connection state |

```
pkcs11_signer/
├── __init__.py    # setup()
├── connection.py  # session, key cache, and recovery
├── config.py      # Pkcs11Config: plugin_config.pkcs11 + PKCS11_* env
├── routes.py      # status endpoint
└── signer.py      # PKCS11Signer and signing operations
```

The plugin adds one admin route, `GET /pkcs11/status` (`routes.py`). The standalone `x509_certs` plugin provides certificate support for these keys and signs CSRs through `wallet.sign_message`, which dispatches through this signer.

## Signing flow

```mermaid
sequenceDiagram
    participant C as Caller (e.g. jwt_sign)
    participant W as Wallet
    participant R as SignerRegistry
    participant S as PKCS11Signer
    participant T as PKCS#11 token

    C->>W: sign_message(message, verkey)
    W->>W: key metadata has provider?
    W->>R: get(provider)
    R-->>W: PKCS11Signer
    W->>S: sign(key_ref, message, P256)
    S->>S: SHA-256(message)
    S->>T: C_Sign(CKM_ECDSA, digest) on key labelled key_ref
    T-->>S: r‖s
    S-->>W: r‖s (64 bytes)
    W-->>C: signature
```

## Signer

| Method | Behaviour |
|---|---|
| `generate_keypair(key_ref, key_type)` | Rejects any key type but P-256. Fails if a private key labelled `key_ref` exists, since some tokens (BouncyHsm) don't enforce label uniqueness. Generates with `CKM_EC_KEY_PAIR_GEN`, `CKA_SENSITIVE=true`, `CKA_EXTRACTABLE=false`, `CKA_LABEL=key_ref`, and only the `SIGN` / `VERIFY` capabilities (the `python-pkcs11` EC default also sets `CKA_DERIVE`). Returns base58 of the SEC1-compressed point, the same form as `aries_askar.Key.get_public_bytes()`. |
| `sign(key_ref, message, key_type)` | Hashes with SHA-256 and signs the digest with `CKM_ECDSA`. Returns raw `r‖s`, the same form as Askar. Rejects multi-message input. |
| `get_public_key(key_ref, key_type)` | Reads the public point for an existing label. Not part of ACA-Py's `Signer` protocol; used by `integration/bouncyhsm/devtools/verify_bouncyhsm.py`. |

Both public-key paths reject invalid P-256 point prefixes and lengths with `SignerError`.

### Token selection

The token is found by `token_name`. When `slot` is set, only that slot's token info is read. No match leaves the signer disconnected; multiple matches fail startup.

Setting `slot` doesn't isolate the signer from other slots. `python-pkcs11` has no lookup for a single slot, so the signer reads the info of every slot (`C_GetSlotInfo`) before selecting one, and an error from any slot stops the session from opening:

| Error from any slot | At startup | During reconnect |
|---|---|---|
| Connection error (see [Error handling](#error-handling)), e.g. `DeviceError` | Signer `disconnected`; background reconnect | Reconnect retries |
| Any other error, e.g. `SlotIDInvalid` | `setup()` raises; ACA-Py does not start | Signer `failed` |

Without `slot`, the token and mechanism queries of every slot can fail the same way.

### Session

`python-pkcs11` sessions can't run overlapping operations. The signer opens one authenticated read-write session and lends it to one operation at a time; further callers queue in arrival order, and each release wakes only the next one. Blocking PKCS#11 calls run in `asyncio.to_thread`.

One session keeps PKCS#11 calls one at a time. `python-pkcs11` initializes the library with `C_Initialize(NULL)`, which under PKCS#11 v2.40 promises the library no simultaneous calls. Parallel signing in one process needs `python-pkcs11` to initialize with `CKF_OS_LOCKING_OK` and a pool of sessions; running more agents (each its own PKCS#11 application) scales out without either.

A cancelled caller returns immediately, but the session stays leased until the worker thread returns, so it is never used by two calls at once.

On a connection failure, the signer reinitializes the PKCS#11 library and opens a new session. A PIN change still needs an agent restart.

### Key cache

The first `sign` or `get_public_key` for a `key_ref` looks the object up by label (`C_FindObjects*` plus attribute reads); later calls reuse the found object, so a signature needs only `C_SignInit` and `C_Sign`. The cache holds up to `key_cache_size` objects (default 256) and evicts the least recently used; `0` disables it. The cache belongs to the session and is cleared whenever the session is dropped or replaced, because `C_Finalize` invalidates object handles. `generate_keypair` always searches the token for an existing label.

PKCS#11 keeps a session's object handle valid while the object exists and stays accessible to the session. So if a cached handle fails with `CKR_KEY_HANDLE_INVALID` or `CKR_OBJECT_HANDLE_INVALID`, a new search by its label could only find a different key. The signer does not search again: that key fails with `SignerError` until the agent restarts, including across reconnects.

### Errors

| Situation | Result |
|---|---|
| Unsupported key type, duplicate label, multi-message sign | `WalletError` |
| No key with the label, label matches several objects, cached key removed from the token, other `PKCS11Error` | `SignerError` (subclass of `WalletError`) |
| Key's provider not registered (plugin not loaded or provider name mismatch) | `WalletError` from ACA-Py |

`POST /wallet/keys` returns 400 for a `WalletError` raised during key generation.

## Startup

| Situation at startup | Result |
|---|---|
| Neither `library_path` nor `token_name` set | `setup()` raises; ACA-Py does not start |
| Missing or invalid value | `setup()` raises |
| PKCS#11 library can't be loaded | `setup()` raises |
| Token reachable, PIN rejected | `setup()` raises |
| More than one token matches | `setup()` raises |
| HSM unreachable or no token matches | Signer registered `disconnected`; background reconnect starts |
| Any slot, even one not configured, fails while slots are read | Signer `disconnected` for a connection error; otherwise `setup()` raises. See [Token selection](#token-selection) |
| Valid and reachable | Signer registered `connected` |
| `provider` already registered by another plugin | `SignerRegistry.register` raises `ValueError` out of `setup()` |

The `provider` name is written into each key's metadata. Changing it later orphans existing keys.

Loading the plugin is the on/off switch; there is no separate enable flag. `PluginRegistry.init_context` awaits `setup()` without a `try`, so an exception from `setup()` reaches ACA-Py's context build.

## Connection recovery

ACA-Py keeps running when the HSM drops, as with a database connection pool. Configuration errors still stop the agent.

### States

```mermaid
stateDiagram-v2
    [*] --> connected: startup OK
    [*] --> disconnected: HSM unreachable
    connected --> disconnected: connection error
    disconnected --> connected: reconnect OK
    disconnected --> failed: PIN rejected / ambiguous token
    failed --> [*]: agent restart
```

| State | Signing request |
|---|---|
| `connected` | Runs on the session, after any call already using it |
| `disconnected` | New requests, and requests already queued for the session, fail fast with `SignerError`; the request that detected a connection failure may wait for one reconnect attempt and retry once if safe |
| `failed` | Fails fast with `SignerError` naming the cause; only a restart clears it |

### Reconnect

A reconnect starts only after the call that hit the connection error has returned the session, and new requests fail fast while disconnected, so no PKCS#11 call is in flight during the reconnect. A single reconnect runs at a time; requests and the background loop share it.

1. Mark `disconnected`, drop the session, and clear the key cache.
2. `lib.reinitialize()` (`C_Finalize` + `C_Initialize`).
3. Find the token by `token_name` / `slot` and open a session with the PIN.
4. Mark `connected`.

The old session is dropped, never closed: after `C_Finalize` its handle may be reused by a new session, and `Session.close()` on a logged-in session calls `C_Logout`.

The library is always reinitialized. Against BouncyHsm, after the server restarts, both old and newly opened sessions fail with `CKR_CRYPTOKI_NOT_INITIALIZED` until `C_Finalize` + `C_Initialize`; after that the existing key signs again. PKCS#11 v2.40 leaves `C_Finalize` undefined while other threads make Cryptoki calls, which the single leased session rules out within the plugin. `C_Finalize` affects every user of the library in the process, including any other component that loads the same library path.

`python-pkcs11` 0.10.1 calls `C_Finalize` while holding the GIL. Although the reconnect runs in a worker thread, every Python thread, including ACA-Py's event loop, stalls until `C_Finalize` returns. However long the vendor library takes in `C_Finalize`, the whole agent pauses for that long: admin API, health checks, and software-key signing included.

### Background loop

`setup()` subscribes to `acapy::core::startup`, which the conductor emits.

| Event | Action |
|---|---|
| Startup, signer `disconnected` | Start the loop |
| Connection error at runtime | Start the loop if it isn't running |

The loop retries with backoff from 1 s doubling to 30 s, until `connected` or `failed`. Retry-attempt failures are logged at `DEBUG`; state transitions are logged separately. The signer recovers without traffic, and a wrong PIN deployed during an outage is reported as soon as the HSM is back.

### Error handling

| Error | Action |
|---|---|
| `DeviceError`, `DeviceRemoved`, `GeneralError`, `NoSuchToken`, `TokenNotPresent`, `TokenNotRecognised`, `SessionHandleInvalid`, `SessionClosed`, `UserNotLoggedIn`, `CKR_CRYPTOKI_NOT_INITIALIZED` (raised as base `PKCS11Error`) | Connection error: reconnect |
| No token matches | Connection error: reconnect |
| Any other error while reconnecting, e.g. `PinIncorrect`, `PinLocked`, more than one token matches | `failed`; no further login attempts |
| Any other error during an operation (missing key, bad mechanism, input errors) | Returned to the caller as `SignerError`; no reconnect |

A PIN error is never retried, so a wrong PIN causes at most one failed login per agent start. `python-pkcs11` 0.10.1 doesn't close the session when login fails, so each failed login leaves one session open until the library is next finalized. This includes `UserAlreadyLoggedIn`, after which the signer opens a second session without the PIN.

The reconnectable set covers what BouncyHsm raised plus the session-loss codes. `python-pkcs11` raises any other code, including a vendor-defined one, as `PKCS11Error("Unmapped error code …")`. Such codes go to the caller without a reconnect, and the signer keeps the session. Check which codes your HSM returns when it loses the connection.

### Retries

| Operation | After a connection error |
|---|---|
| `sign`, `get_public_key` | Retried once after a successful reconnect |
| `generate_keypair` | Not retried; the key may have been created before the error |

Sessions are not pre-checked before use; the first failed call triggers the reconnect.

### Status endpoint

`GET /pkcs11/status` is the plugin's only admin route. It reports the signer state; keys are still created through ACA-Py's `POST /wallet/keys`.

Route wiring follows the `oid4vc` plugin:

| Piece | Implementation |
|---|---|
| Module | `pkcs11_signer/routes.py`. The package has no `definition` module, so `PluginRegistry.register_admin_routes` loads `pkcs11_signer.routes` and awaits its `register(app)` |
| `register(app)` | `app.add_routes([web.get("/pkcs11/status", status_handler, allow_head=False)])` |
| Handler | `@docs(tags=["pkcs11"])`, `@response_schema(...)`, and an admin-then-tenant auth check |
| `post_process_routes(app)` | Appends a `pkcs11` tag to `app._state["swagger_dict"]["tags"]` |

The handler first invokes ACA-Py's `admin_authentication` decorator around a no-op handler. If that check succeeds, the request is admin-authenticated. If it raises `HTTPUnauthorized` or `HTTPForbidden`, the handler invokes `tenant_authentication` around the no-op handler; that check either authorizes the tenant or raises its normal HTTP error. Only these expected authentication errors are caught.

Trying the admin check first lets an admin API key work in multitenant mode without requiring `/pkcs11/status` in `multitenant.base_wallet_routes`. It also recognizes the `acapy:admin` OAuth scope. Tenant credentials are accepted by the second check. The handler returns only the state to tenants; admins additionally receive `last_error` while disconnected or the failure `reason` in the failed state.

| State | HTTP | Tenant body | Admin body |
|---|---|---|---|
| `connected` | 200 | `{"state": "connected"}` | `{"state": "connected"}` |
| `disconnected` | 503 | `{"state": "disconnected"}` | `{"state": "disconnected", "last_error": "..."}` |
| `failed` | 503 | `{"state": "failed"}` | `{"state": "failed", "reason": "..."}` |

Use it for monitoring and alerts, not as the Kubernetes readiness probe: an unready pod also stops non-HSM traffic. The plugin does not touch ACA-Py's `/status/ready` or `/status/live`. Those read the admin app's `ready` / `alive` flags; `ready=False` makes the admin middleware return 503 for every admin request, and `alive=False` makes the orchestrator restart the pod.

State changes are logged: `disconnected` and `failed` at `ERROR`, `connected` after recovery at `INFO`.

### Limits

- A call that hangs inside the vendor library is bounded only by that library's timeout (Luna: `ReceiveTimeout` in `Chrystoki.conf`). A Python thread can't be cancelled.
- A PIN change on the HSM needs an agent restart: the PIN is read from the environment at startup.
- A failing slot blocks the session even when another slot is configured; see [Token selection](#token-selection).
- Two `python-pkcs11` 0.10.1 behaviours:
  - `C_Finalize` holds the GIL, so the whole agent pauses while the library finalizes during a reconnect; see [Reconnect](#reconnect). Not fixed upstream.
  - A failed login leaves its session open until the next `C_Finalize`; see [Error handling](#error-handling). Fixed upstream by pyauth/python-pkcs11#247, not yet released.

## Audit

Each `generate_keypair` and `sign` that succeeds on the token logs one `INFO` record to the `pkcs11_signer.audit` logger. The worker thread writes it as soon as the token call returns, so it is logged even if the caller was cancelled, or if reading the new key's public point then fails. The message carries the event followed by the other fields as `name=value`, because ACA-Py's default log format omits `extra`; all fields are also in `extra` for structured logging. For example:

```
pkcs11_signer sign provider='pkcs11' key_ref='…' key_type='p256' message_digest='…'
```

Fields:

| Field | Value |
|---|---|
| `event` | `generate_keypair` or `sign` |
| `provider` | Provider name |
| `key_ref` | Token object label |
| `key_type` | e.g. `p256` |
| `message_digest` | SHA-256 hex of the message (`sign` only) |

Messages, signatures, and the PIN are not logged.

## Key lifecycle

The plugin creates keys and never deletes them. ACA-Py stores each key's public key and identifies the key to `sign` only by `key_ref`, the token label, so the plugin cannot check that the key under a label is the one ACA-Py stored. Labels must therefore never be reused:

- To rotate, create a new key with `POST /wallet/keys` and switch whatever signs with the old key to it. Remove the old key with the HSM's own tools only once nothing signs with it.
- Never delete a key and create another under the same label. The signer detects only a removal it sees on a cached handle (see [Key cache](#key-cache)); a key replaced while not cached, for example while the agent is stopped, signs without warning, and its signatures don't verify against the public key ACA-Py holds.

## Testing

| Suite | Scope |
|---|---|
| Unit (`pkcs11_signer/tests`) | Config resolution, setup, the status route, and signer and session logic (key cache, reconnect, cancellation) against a mocked `pkcs11` module |
| Integration (`integration/`) | ACA-Py with the plugin against the BouncyHsm simulator: key generation on the token, JWT signing through wallet dispatch, software-key signing, the status route, an unconfigured agent, and an HSM outage with reconnect |

## Design decisions

| Decision | Reason |
|---|---|
| Dispatch in ACA-Py core, not the plugin | The plugin only handles keys created through it; no wrapping of `BaseWallet` |
| No key-management routes | Key creation is `POST /wallet/keys`; certificates come from ACA-Py's X.509 support |
| PKCS#11 only | One protocol per plugin; another backend is a separate plugin registering its own provider |
| Package name `pkcs11_signer` | `python-pkcs11` installs a top-level `pkcs11` module |
| P-256 only | Needed for ES256 / mDL; other curves need ACA-Py key types and token mechanisms |
| Abort startup on config, library, PIN, and token-match errors | Deploy mistakes; retrying can't fix them, and PIN retries can lock the token |
| Start disconnected when the HSM is unreachable | An HSM outage during a deploy doesn't take down the rest of the agent |
| Always reinitialize on reconnect | BouncyHsm only recovers after `C_Finalize` + `C_Initialize`; one recovery path to test |
| One session, calls one at a time | `python-pkcs11`'s `C_Initialize(NULL)` promises no simultaneous calls; a session pool can return once the library is initialized with `CKF_OS_LOCKING_OK` |
| Cache key objects per session | Removes the label search from every signature (about 8 PKCS#11 calls down to 2); cleared with the session because `C_Finalize` invalidates handles; LRU-bounded so memory doesn't grow with the number of keys used |
| No label search after a cached handle fails | A search could only find a different key under the same label |
| Own status endpoint, not `/status/ready` | ACA-Py's readiness flag gates the whole admin API |
| Status endpoint shares state with tenants but reserves error details for admins | Tenants can diagnose signing failures without exposing agent-wide error details |
