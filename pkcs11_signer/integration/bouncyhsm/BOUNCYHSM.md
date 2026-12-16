# Local BouncyHsm setup (macOS, native)

A working local HSM for developing / testing `pkcs11_signer`. Everything runs
natively on macOS (Apple Silicon or Intel) — the plugin, ACA-Py, and the
PKCS#11 client library. Only the BouncyHsm **server** runs in a container
(podman or Docker; it's a .NET app, and the arm64 `dotnet/aspnet:10.0` image
runs natively, no emulation).

```
┌────────────────────────────── macOS host ──────────────────────────────┐
│                                                                        │
│  poetry env  ─────►  PKCS11Signer            ─────►  BouncyHsm.Pkcs11  │
│  (Python 3.13)         (native code)                 Lib.dylib         │
│                                                        │               │
│                                                        │ TCP :8765     │
│                                                        ▼               │
│  podman / docker ─────────────────►  BouncyHsm server (container)      │
│                                       :8080 web UI, :8765 PKCS#11      │
└────────────────────────────────────────────────────────────────────────┘
```

## Prerequisites

- macOS (arm64 tested; universal build also produces x86_64 slice)
- Xcode Command Line Tools (`xcode-select --install`)
- podman or Docker with Compose, running (`setup.sh` uses podman when it is
  installed, otherwise docker)
- `poetry` for the plugin env

.NET SDK is **not** required — the PKCS#11 client is C, and the server is
built from the release ZIP inside the Docker image.

## Bring it up

From the plugin root, so `poetry` uses the plugin's environment:

```sh
poetry install --all-extras
bash integration/bouncyhsm/devtools/setup.sh                           # clones + builds + starts server
poetry run python integration/bouncyhsm/devtools/verify_bouncyhsm.py   # provisions slot + round-trip signs
```

Expected on first successful run:

```
[1/2] Provision slot
  provisioned slot: '{"Id":"...","SlotId":2,"TokenSerialNumber":"..."}'
[2/2] Round-trip via PKCS11Signer
  generating new P-256 key: pkcs11-e2e-key
    verkey=22VTxDFs...
  signing 39 bytes
    signature (raw r||s, hex): ...
    ✓ signature verified against public key

✓ All good. pkcs11_signer can talk to BouncyHsm via the native .dylib.
```

## What `setup.sh` does

| Step | Detail |
|---|---|
| 1 | `git clone --depth 1 --branch v2.3.0 https://github.com/harrison314/BouncyHsm.git src` |
| 2 | `make -C src/build_macos universal` → produces universal dylib (x86_64 + arm64) → copies into `./lib/` |
| 3 | Starts the server with Compose, publishes ports 8080 and 8765 on `127.0.0.1` only, and waits for `/Slot` before reporting success |

Re-run any time; each step is idempotent.

## Configuring the plugin to use it

Preferred: inline `-o key=value` args to `aca-py start` (repeatable, no
separate file). The BouncyHsm client library also needs a transport
env var pointing at the server.

```sh
# BouncyHsm native transport target (used by the .dylib client)
export BOUNCY_HSM_CFG_STRING="Server=127.0.0.1;Port=8765;"
export HSM_PIN=1234        # matches USER_PIN in verify_bouncyhsm.py

aca-py start \
  -o pkcs11.provider=hsm \
  -o pkcs11.library_path=<repo>/pkcs11_signer/integration/bouncyhsm/devtools/lib/BouncyHsm.Pkcs11Lib.dylib \
  -o pkcs11.token_name=pkcs11-dev \
  -o pkcs11.pin_env=HSM_PIN \
  --plugin pkcs11_signer \
  ...other-args...
```

Alternative (YAML file via `--plugin-config <file>`):

```yaml
pkcs11:
  provider: hsm
  library_path: <repo>/pkcs11_signer/integration/bouncyhsm/devtools/lib/BouncyHsm.Pkcs11Lib.dylib
  token_name: pkcs11-dev
  pin_env: HSM_PIN     # names an env var; set HSM_PIN=1234 separately
```

Alternative (env vars only — no `-o` and no file):

```sh
export PKCS11_PROVIDER=hsm
export PKCS11_LIBRARY_PATH=<repo>/pkcs11_signer/integration/bouncyhsm/devtools/lib/BouncyHsm.Pkcs11Lib.dylib
export PKCS11_TOKEN_NAME=pkcs11-dev
export PKCS11_PIN=1234
```

## Stopping / cleaning

Run these from `devtools/`; with podman, use `podman compose`.

```sh
# stop the server (keeps its volume)
docker compose -f docker-compose.bouncyhsm.yml down

# stop + wipe the token/slot state
docker compose -f docker-compose.bouncyhsm.yml down -v

# throw away everything and start over
docker compose -f docker-compose.bouncyhsm.yml down -v
rm -rf src lib
bash setup.sh
```

## Files in this directory

| File | Purpose |
|---|---|
| `server/Dockerfile`      | Builds the .NET server image from the release ZIP |
| `Dockerfile.pkcs11lib`   | Compiles the Linux PKCS#11 client for the CI stack |
| `hsm-init.sh`            | Publishes that client and provisions the CI token |
| `run-outage-test-hsm.sh` | Runs the CI server process; the outage test stops and restarts it through a shared volume |
| `devtools/`              | macOS host loop — unused by CI (see below) |

| `devtools/` file | Purpose |
|---|---|
| `docker-compose.bouncyhsm.yml` | Server-only compose (this doc's setup) |
| `setup.sh`                     | One-shot bring-up |
| `verify_bouncyhsm.py`          | Round-trip sanity check |
| `lib/`                         | Built `.dylib`s (gitignored) |
| `src/`                         | Source clone (gitignored) |

The CI integration tests in [`../`](../) bring up their own BouncyHsm and do
not use `devtools/` at all.
