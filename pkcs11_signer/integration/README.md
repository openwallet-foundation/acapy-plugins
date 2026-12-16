# Integration Tests

All plugins should have a suite of integration tests. We use `docker compose` to set up the environment, and make use of the [Dockerfile](../docker/Dockerfile) to produce our ACA-Py/Plugin image. To simplify, we have another [Dockerfile](Dockerfile.test.runner) for running those [tests](tests/).

## Build and run Tests

```sh
cd integration
docker compose build
docker compose up --exit-code-from tests
docker compose down --remove-orphans -v
```

This is what CI runs. Expect `5 passed` and exit code 0. The first build compiles the BouncyHsm PKCS#11 client from source; later builds are cached.

Extra arguments reach pytest, and `run` reuses already-started agents:

```sh
docker compose run --rm tests -k hsm
```

## Services

| Service | Role |
|---|---|
| `bouncyhsm` | HSM simulator holding the private keys; the test runner can stop and restart its process through a test-only shared volume |
| `hsm-init` | Publishes the PKCS#11 client library on a shared volume and provisions the token; stays alive so `--exit-code-from` doesn't abort the stack |
| `alice` | Agent with the plugin configured against `bouncyhsm` |
| `bob` | Same image, plugin not loaded — the control for the unknown-provider path |
| `tests` (`juggernaut`) | Drives both agents over their admin APIs |

The unit suite mocks `pkcs11`. The outage test stops the BouncyHsm process, checks that HSM signing fails and the signer reports `disconnected`, then restarts BouncyHsm and verifies a signature against the original HSM public key.

## Debugging

```sh
docker compose logs alice | grep -i pkcs11_signer
docker compose logs bouncyhsm
```

A healthy `alice` logs `pkcs11_signer: registered PKCS11Signer for token 'pkcs11-test' as provider='bouncyhsm'`. `bob` does not load `pkcs11_signer`.

## BouncyHsm

Everything HSM-specific lives in [bouncyhsm/](bouncyhsm/). For the macOS-native development loop — server on the host, `.dylib` client, no containers for the plugin — see [bouncyhsm/BOUNCYHSM.md](bouncyhsm/BOUNCYHSM.md).
