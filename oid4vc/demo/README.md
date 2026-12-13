## OID4VC ACA-Py Plugin Demo

This demo uses the reference authorization server ([`../auth_servers/reference`](../auth_servers/reference/README.md)).
For the same demo with Keycloak as the authorization server, see
[`../demo-keycloak`](../demo-keycloak/README.md).

This is a demo for developers to test and validate the current plugin functionality and to provide a fully working example of the functionality including w3c and ietf status lists. **Do not use for production deployments** 

You will need NGROK to run this demo with a valid Authentication Token
The .env file contains token secrets for the Auth Server. `TENANT_SECRET` (the issuer's client
secret at the Auth Server) must be at least 32 characters; the Auth Server rejects shorter ones.

```
cp .env.example .env
export NGROK_AUTHTOKEN=....
./demo.sh up
```

`demo.sh` wraps `docker compose`. `./demo.sh up` starts ngrok first, reads the public URL of the `issuer` tunnel, and exports it as `PUBLIC_URL`, which `docker-compose.yaml` passes to the issuer, the auth server and the demo app. It then runs `docker compose up`, and extra options are passed on (for example `./demo.sh up -d`). Images are not rebuilt unless you pass `--build`, which is needed after changes to the Dockerfiles or entrypoints. Stop everything with `./demo.sh down`; any other compose command (`logs`, `ps`) is passed through unchanged. With a fixed ngrok domain, set `domain:` in `ngrok.yml` and `PUBLIC_URL=https://your-domain` in `.env`, and `up` skips the lookup. Running `docker compose` directly fails with a message unless `PUBLIC_URL` is set.

Wallets reach the issuer and the auth server through that one URL. The `proxy` service (`nginx.conf`) forwards the auth server's paths (`/tenants/...` and the `.well-known` documents for it) to the auth server and everything else to the issuer. Two separate ngrok hostnames cause intermittent `421 Misdirected Request` errors, because ngrok rejects a wallet that reuses one HTTP/2 connection for both. The URL changes on each run unless you use a fixed domain. The demo app UI is at http://localhost:3002.

On startup, the demo app creates a new issuer wallet. With the reference auth server, it names the matching tenant `demo-<wallet-id>` so a restart can provision a new tenant without clearing the database.

### Demo Functionality

* Issue credentials via OpendID4VCI 1.0 - JWT, SD-JWT and mDOC
* Present Proof via OpendID4VP - JWT, SD-JWT (Not working, in development)
* Update the status of a JWT or SD-JWT credential
* Refresh an SD-JWT credential
* Display credential records

### Current Status of the Demo

This demo is used with the Multipaz wallet. For mDOC, the demo creates a wallet key at startup, has a built-in TEST-ONLY IACA sign its document signer certificate (through `/x509/csr`), and registers the IACA as the `iaca` trust anchor. A wallet that verifies the mDOC must trust that IACA: copy `iaca_certificate_pem` from `frontend/index.js`, or regenerate the constants with `demo/generate_mdoc_certs.py` (the previous IACA is not retained, so wallets that trusted it need the new one).

Verification in the oid4vc plugin is still supporting an earlier draft of OID4VP and won't likely work with any modern wallet.

Overall the demo needs to be refactored due to the additional functionality added to index.js

### Credential Refresh

When a credential is refreshed it is updated and made available to the /credential endpoint.

To refresh an SD-JWT credential from the demo:

1. On the Issue page, choose SD-JWT and tick **Refresh Credential**.
2. Check the **Refresh ID** (required). It is pre-filled with the Refresh ID of the last SD-JWT
   credential the demo offered since the demo app started; the issuance output shows it as
   `refresh_id`.
3. Change the credential data if needed and submit. The page confirms the refresh, or shows why it
   failed.
4. Refresh the credential in the wallet.

Until a refresh has been submitted, the wallet's credential request is rejected, even with a valid
token.

To retrieve the credential a refresh token is required. In the future, dPOP will also be required.

You will need a mechanism to trigger the refresh in your wallet. One mechanism is to monitor the status of the credential via the credential status list. Some wallets support this option if configured to do so.
