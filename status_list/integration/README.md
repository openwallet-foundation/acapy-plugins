# Integration Tests

Compose starts one ACA-Py agent with the Status List and X.509 plugins, without a ledger. The [test runner](Dockerfile.test.runner) creates a wallet key, imports a signing certificate, publishes a status list via the Admin API, and verifies the JWT in a shared volume.

Run from this directory:

```sh
docker compose build
docker compose up --exit-code-from tests
docker compose down --volumes
```
