# OpenID4VCI Plugin for ACA-Py

This plugin implements [OpenID4VCI 1.0][oid4vci]. This implementation follows the OpenID4VCI 1.0 final specification and is not backwards compatible with earlier drafts.

## X.509 Certificates

Multikey SD-JWT VC and mdoc issuance depend on the
[standalone X.509 plugin](../x509_certs/README.md). Add
`--plugin x509_certs` to load its certificate and trust-anchor management
routes.

## Developer Documentation

| Document | Description |
|---|---|
| [Getting Started](docs/getting-started.md) | Prerequisites, installation, configuration, Docker quick-start |
| [Architecture](docs/architecture.md) | Two-server design, plugin lifecycle, credential format registry |
| [Admin API Reference](docs/admin-api-reference.md) | All `/oid4vci/*`, `/oid4vp/*`, `/mso_mdoc/*`, `/did/*` endpoints |
| [Public API Reference](docs/public-api-reference.md) | OID4VCI/OID4VP wallet-facing endpoints |
| [Issuance Cookbook](docs/cookbook-issuance.md) | Step-by-step curl examples for `jwt_vc_json`, `sd_jwt_vc`, `mso_mdoc` |
| [Verification Cookbook](docs/cookbook-verification.md) | PEX and DCQL-based VP flows with curl examples |
| [Credential Formats](docs/credential-formats.md) | Format-specific schema details, selective disclosure, mDOC namespaces |
| [Key Attestation](docs/key-attestation.md) | Trusted Wallet Providers, attestation proofs, multi-key issuance and limits |
| [Troubleshooting](docs/troubleshooting.md) | Error codes, common failures, debugging tips |

The plugin's admin endpoints appear automatically in the ACA-Py Swagger UI at `http://<admin-host>:<admin-port>/api/doc` under the `oid4vci`, `oid4vp`, `mso_mdoc`, and `did` tag groups.

## OpenID4VCI Plugin Demo with Sphereon Wallet

### Demo Overview

This repository showcases a simplified demonstration of the OID4VCI (OpenID for Verifiable Credential Issuers) integration with the [Sphereon Wallet app](https://github.com/Sphereon-Opensource/ssi-mobile-wallet). Follow the steps below to run the demo successfully.

### Prerequisites

- Sphereon Wallet App on your mobile device
- Docker + Docker Compose
- Ngrok Account (free tier is okay)

### Steps to Run the Demo

First, you'll have to get your authtoken from ngrok. Note this value down.

```shell
cd oid4vc/demo
docker-compose build
echo "NGROK_AUTHTOKEN=<PASTE YOUR AUTHTOKEN HERE>" > .env
docker-compose up
docker-compose down -v  # Clean up
```

If you're using Apple Silicon, you may have to separately build the image with the appropriate platform flag (from the `demo` directory):

```sh
DOCKER_DEFAULT_PLATFORM=linux/amd64 docker build -f docker/Dockerfile --tag oid4vc ../..
```

### Demo Flow

Navigate to `http://localhost:3002` in your browser. You will start at the landing page. The sidebar has buttons to take you to the issuance and presentation pages.

1. Issue Credential

   - This page generates a simple `UniversityCredential` for issuance

     - The demo obscures and automates the necessary `credential-supported/create` call, which is what defines the type and values of a credential that can be issued

   - Preparing a credential offer is simple:
     - Enter your name and email, or use the test value provided, and hit `Register`
     - Once you hit `Register`, you'll be automatically taken to the Credential Offer Page

2. Credential Offer Page
   - Presents a credential offer in the form of a QR code.
   - Scan the QR code using the Sphereon Wallet app.
   - The Sphereon Wallet follows the OID4VC flow, requesting an authentication token and using it to obtain a credential.
   - The OID4VC plugin determines the credential subjects based on the exchange record.

Now you have a `UniversityCredential` in your Sphereon Wallet. To demonstrate the other half of the OID4VC plugin, click on the `Present Credential` button on the sidebar.

3. Present Credential
   - The Present Credential page has a single button on it: Present Credential
   - When you press that button, the demo will prepare a QR code that contains a presentation request
     - Again, the demo obscures and automates some of the necessary calls to prepare the request, but you can see the calls being made in the logs
   - Scan this QR code with your Sphereon Wallet app
   - Follow the steps on the app, which will prompt you to select a University Credential from your wallet

As mentioned, the demo automatically takes care of a lot of the setup calls necessary to prepare credential definitions, presentation requests, and so forth. You can see what calls are being made, and with what values, both in the container logs and on the page.


### Integrating the Status List Plugin

Documentation for the [Status List Plugin] (https://github.com/openwallet-foundation/acapy-plugins/blob/main/status_list/README.md)

1. Configuring the plugin:

     Command Line: *--plugin status_list.v1_0*

     Example Configuration:
```
     OID4VCI_STATUS_HANDLER: status_list.v1_0.status_handler
     STATUS_LIST_SIZE: 131072
     STATUS_LIST_SHARD_SIZE: 1024
     STATUS_LIST_PUBLIC_URI: https://localhost:8082/tenant/{tenant_id}/status/{list_number}
     STATUS_LIST_FILE_PATH: /tmp/bitstring/{tenant_id}/{list_number}
```
3. Binding a status list to a *supported_cred_id*:

     Once bound all credentials issued with the given supported_cred_id will include a status list entry - either w3c or ietf

     API Call - *POST .../status-list/defs*

     Example JSON Body (list_type can be either "w3c" or "ietf"):
```
      {
        "issuer_did": "did....",
        "list_type": "w3c",
        "list_size": 131072,
        "shard_size": 1024,
        "status_message": [
          {
            "status": "0x00",
            "message": "active"
          },
          {
            "status": "0x01",
            "message": "revoked"
          },
        ],
        "status_purpose": "message",
        "status_size": 1,
        "supported_cred_id": "string",
        "verification_method": "did...."
      }
```

For IETF lists, add `"token_format": "cwt"` to publish CWT status lists instead of JWT (the default). The public `.../status/{list_number}` endpoint serves IETF lists as `application/statuslist+jwt` or `application/statuslist+cwt` to match.

### Note

In a production environment, the described processes would be more dynamic and involve additional security measures. This demo provides a streamlined representation for clarity and ease of understanding.

## Architecture

![oid4vci-component](https://raw.githubusercontent.com/openwallet-foundation/acapy-plugins/main/oid4vc/docs/images/oid4vci-component.png)

### Public Routes

ACA-Py provides a pluggable mechanism for registering routes for consumption by the controller, the Admin API. This Admin Server makes it trivial to extend the controller from plugins. ACA-Py does not, however, provide a similar mechanism for publicly accessible HTTP Endpoints. Generally speaking, the only public endpoint ACA-Py provides is the DIDComm Messaging endpoint. The OpenID4VCI protocol requires endpoints that are publicly accessible to present and exchange tokens for credentials. This Plugin accomplishes this by starting a separate [aiohttp server](https://docs.aiohttp.org/en/stable/index.html) (similar to how the Admin server is separate from the DIDComm messaging server) and publishes the OpenID4VCI endpoints through this separate server.

Details of the endpoints can be found at `/api/docs` or in the [OpenId4VCI Specification][oid4vci].

### Admin Routes

The plugin exposes Admin API routes for consumption by the Controller to facilitate Credential Issuance over OpenID4VCI. The Admin API Routes can be found under `/api/docs` of the Admin Server in the `oid4vci` section.

### Records

The plugin adds two records to ACA-Py, `OID4VCIExchangeRecord` and `SupportedCredential`. The exchange record keeps track of user data use during the exchange. The supported credential record keeps track of information a issuer needs to issue a credential.

### How it works

It is the Controller's responsibility to prepare Credential Issuer Metadata, collect and record details about the credential subject, (optionally) generate and deliver a User PIN to the holder out of band, and to generate and present the credential offer to the holder.

### Credential Issuance

```mermaid
sequenceDiagram
autonumber

actor alice as Alice
participant holder as Wallet
participant controller as Controller
box OpenID4VCI Plugin
participant public as Public Routes
participant admin as Admin Routes
end
participant acapy as ACA-Py Core

controller ->> admin: POST /oid4vci/credential-supported/create
admin -->> controller: created (supported_cred_id)
controller ->> admin: POST /wallet/did/create
admin -->> controller: created (did)
alice -> controller: Open URL in browser with form
alice ->> controller: Submit form
activate controller
controller ->> admin: POST /oid4vci/exchange/create (did, supported_cred_id, credential subject)
admin -->> controller: created (record)
alt PIN required
controller -->> alice: Deliver PIN Out of Band (email, sms, etc.)
end
controller ->> admin: GET /oid4vci/credential-offer (exchange id, pin)
admin -->> controller: credential offer
controller ->> alice: redirects alice to a page with cred offer
deactivate controller
alice ->> holder: Scan cred offer
holder --> controller: scanned cred offer (pre-auth code)
holder ->> holder: reads offer, extracts issuer
holder ->> public: Retrieve issuer metadata
public -->> holder: issuer metadata
holder ->> public: token request (pre-auth code)
public ->> holder: token response (access token)
holder ->> public: credential request (access token)
activate public
public ->> acapy: Verify Proof of Possession
acapy -->> public: Verified
public ->> acapy: Recall cred values
public ->> acapy: jwt sign
acapy -->> public: signed cred
public ->> acapy: store exchange result
public ->> holder: credential response
deactivate public
admin ->> controller: POST /topic/oid4vci (issued)
loop alice polling for exchange status
alice ->> controller: get exchange status
controller -->> alice: status
alt complete
controller ->> alice: redirect to success page
end
end
```

### Credential Presentation

```mermaid
sequenceDiagram
autonumber

actor alice as Alice
participant holder as Wallet
participant controller as Controller
box OpenID4VCI Plugin
participant public as Public Routes
participant admin as Admin Routes
end
participant acapy as ACA-Py Core

controller ->> admin: POST /oid4vp/presentation-definition
admin ->> acapy: store presentation definition
admin -->> controller: created presentation definition
alice ->> controller: Hits web page initiating presentation
controller ->> admin: POST /oid4vp/request
admin ->> acapy: save request record associated <br/>with a particular pres def
admin -->> controller: request URI
controller ->> alice: QR Code
alice ->> holder: Scan QR Code
holder ->> public: GET /oid4vp/request/{request_id} (request uri in QR code)
public -> acapy: retrieve stored request
public -->> holder: request
holder ->> public: POST /oid4vp/response/{presentation_id}
acapy ->> controller: POST /topic/oid4vp <br/>(state: presentation-valid/invalid)
controller ->> holder: result
```

## Usage

### Configuration

The Plugin expects the following configuration options. These options can either be set by environment variable (`OID4VCI_*`) or by plugin config value (`-o oid4vci.*`).

- `OID4VCI_HOST` or `oid4vci.host`
  - Host used for the OpenID4VCI public server
- `OID4VCI_PORT` or `oid4vci.port`
  - Port used for the OpenID4VCI public server
- `OID4VCI_ENDPOINT` or `oid4vci.endpoint`
  - `credential_issuer` endpoint, seen in the Credential Offer
- `OID4VCI_CRED_HANDLER` or `oid4vci.cred_handler`
  - Dict of credential handlers. e.g. `{"jwt_vc_json": "jwt_vc_json"}`
- `OID4VCI_ENABLE_NONCE_ENDPOINT` or `oid4vci.enable_nonce_endpoint`
  - When `true` (default), the `/nonce` endpoint is published and nonce validation uses DB-based single-use redemption. When `false`, the `/nonce` endpoint is not registered and nonce validation relies on `c_nonce` from the access token (either via auth server introspect or the exchange record).
- `OID4VCI_AUTH_SERVER` or `oid4vci.auth_server`
  - Plugin-level authorization server (JSON object, see [Authorization Server](#authorization-server)). Used when a tenant has no `authorization_servers` in its `IssuerConfiguration`. Unset means the built-in authorization server.
- `OID4VCI_MAX_TX_CODE_ATTEMPTS` or `oid4vci.max_tx_code_attempts`
  - Failed `tx_code` attempts allowed per pre-authorized code before the code is locked (default `5`). Each exchange has one code (fetching its offer again returns the same code), so a locked code needs a new exchange.

#### Nonce Handling

The plugin supports four deployment scenarios depending on whether an external authorization server is configured and whether the nonce endpoint is enabled:

| Scenario | Token Source | Nonce Validation |
|---|---|---|
| External auth server + nonce endpoint | Auth server (introspect) | DB redemption (`Nonce.redeem_by_value`) |
| External auth server + no nonce endpoint | Auth server (introspect) | `c_nonce` from introspect payload vs proof JWT |
| Local token endpoint + nonce endpoint | Local JWT | DB redemption |
| Local token endpoint + no nonce endpoint | Local JWT | `c_nonce` from exchange record vs proof JWT |

When an external auth server is configured, the wallet obtains its token from the auth server's token endpoint. If the auth server provides a `c_nonce` in the token response, the wallet will typically use that nonce directly rather than calling the `/nonce` endpoint. To use DB-based nonce redemption with an auth server, disable nonce generation on the auth server side so the wallet calls the plugin's `/nonce` endpoint.

#### Authorization Server

The plugin is always the Credential Issuer and the resource server for
`/credential`. The wallet-facing OAuth authorization server is pluggable; the
entry's `type` selects it:

| `type` | Authorization server | Pre-authorized code | Token validation at `/credential` |
|---|---|---|---|
| `builtin` (default) | The plugin's own `/token` | Minted by the plugin | Local JWT (issuer's `did:jwk`) |
| `reference` | The reference server in [`auth_servers/reference/`](auth_servers/reference/README.md) | Minted by the AS (`/grants/pre-authorized-code`) | Introspection |
| `keycloak` | Keycloak + the extension in [`auth_servers/keycloak/`](auth_servers/keycloak/README.md) (requires `--plugin oid4vc_keycloak`) | Minted by the plugin, redeemed by Keycloak on the admin API (`/oid4vci/pre-auth/redeem`) | Local, against the realm JWKS |

Selection, highest priority first:

1. the tenant's `IssuerConfiguration.authorization_servers[0]`;
2. the plugin-level `oid4vci.auth_server` / `OID4VCI_AUTH_SERVER`;
3. the built-in authorization server.

Entries without `type` are treated as `reference` (they predate pluggable providers).

Regardless of the authorization server:

- **DPoP (RFC 9449)** is enforced at `/credential` and `/notification` for any
  access token bound with `cnf.jkt`: the `DPoP` scheme and a valid proof (`htm`,
  `htu` against the configured public endpoint, `ath`, key thumbprint) are
  required. The built-in `/token` verifies a DPoP proof when one is sent and
  binds the issued token to it (`token_type: DPoP`).
- **`tx_code` attempts** are limited per code (`max_tx_code_attempts`).

Per-tenant configuration uses the admin API:

- `PUT /oid4vci/issuer/configuration` — create or update the issuer configuration
- `GET /oid4vci/issuer/configuration` — retrieve the current configuration

Reference authorization server:

```json
{
  "authorization_servers": [
    {
      "type": "reference",
      "public_url": "https://auth.example.com/tenant/abc123",
      "private_url": "https://auth-internal:8080/tenant/abc123",
      "auth_type": "client_secret_basic",
      "client_credentials": {
        "client_id": "issuer-client",
        "client_secret": "secret"
      }
    }
  ]
}
```

Supported `auth_type` values: `client_secret_basic`, `client_secret_jwt`,
`private_key_jwt`. Optional `introspection_endpoint` overrides
`{private_url}/introspect`.

Keycloak (see [`auth_servers/keycloak/README.md`](auth_servers/keycloak/README.md)):

```json
{
  "authorization_servers": [
    {
      "type": "keycloak",
      "public_url": "https://kc.example.com/realms/issuer-abc123",
      "private_url": "http://keycloak:8080/realms/issuer-abc123"
    }
  ]
}
```

### Creating Supported Credential Records

To issue a credential using OpenID4VCI, the Issuer must first prepare credential issuer metadata including which credentials the Issuer can issue. Below is an example payload to the `POST /oid4vci/credential-supported/create/jwt` endpoint:

```json
{
  "cryptographic_binding_methods_supported": ["did"],
  "cryptographic_suites_supported": ["ES256K"],
  "display": [
    {
      "name": "University Credential",
      "locale": "en-US",
      "logo": {
        "uri": "https://w3c-ccg.github.io/vc-ed/plugfest-1-2022/images/JFF_LogoLockup.png",
        "alt_text": "a square logo of a university"
      },
      "background_color": "#12107C",
      "text_color": "#FFFFFF"
    }
  ],
  "format": "jwt_vc_json",
  "credentialSubject": {
    "degree": {},
    "given_name": {
      "display": [
        {
          "name": "Given Name",
          "locale": "en-US"
        }
      ]
    },
    "gpa": {
      "display": [
        {
          "name": "GPA"
        }
      ]
    },
    "last_name": {
      "display": [
        {
          "name": "Surname",
          "locale": "en-US"
        }
      ]
    }
  },
  "type": ["VerifiableCredential", "UniversityDegreeCredential"],
  "id": "UniversityDegreeCredential",
  "@context": [
    "https://www.w3.org/2018/credentials/v1",
    "https://www.w3.org/2018/credentials/examples/v1"
  ]
}
```

For the `id`, `format`, `cryptographic_binding_supported`, `cryptographic_suites_supported`, and `display` attributes, see the [OpenID4VCI Specification, Section 10.2.3][oid4vci].

- `type` is a required attribute for JWT-VC (recorded as `types` in the `SupportedCredential.format_data` dictionary), and `credentialSubject` represents display characteristics of the credential only and is not an exhaustive list of the credential attributes. These values are reported in the credential issuer metadata.
- The `@context` of credential to be issued, as well as the `type` are stored in the `SupportedCredential.vc_additional_data` dictionary. These values are NOT reported in the credential issuer metadata.

When the Controller sets up a Supported Credential record using the Admin API, the holder, upon requesting Credential Issuer Metadata, will receive the following information in response:

```json
{
  "credential_issuer": "https://e116-198-91-62-58.ngrok.io/",
  "credential_endpoint": "https://e116-198-91-62-58.ngrok.io/credential",
  "credentials_supported": [
    {
      "format": "jwt_vc_json",
      "cryptographic_binding_methods_supported": ["did"],
      "cryptographic_suites_supported": ["ES256K"],
      "display": [
        {
          "name": "University Credential",
          "locale": "en-US",
          "logo": {
            "uri": "https://w3c-ccg.github.io/vc-ed/plugfest-1-2022/images/JFF_LogoLockup.png",
            "alt_text": "a square logo of a university"
          },
          "background_color": "#12107c",
          "text_color": "#FFFFFF"
        }
      ],
      "id": "UniversityDegreeCredential",
      "credentialSubject": {
        "degree": {},
        "given_name": {
          "display": [
            {
              "name": "Given Name",
              "locale": "en-US"
            }
          ]
        },
        "gpa": {
          "display": [
            {
              "name": "GPA"
            }
          ]
        },
        "last_name": {
          "display": [
            {
              "name": "Surname",
              "locale": "en-US"
            }
          ]
        }
      },
      "types": ["VerifiableCredential", "UniversityDegreeCredential"]
    }
  ]
}
```

## Contributing

This project is managed using Poetry. To get started:

```shell
poetry install --all-extras
poetry run pre-commit install
poetry run pre-commit install --hook-type commit-msg
```

#### Installing mso_mdoc Dependencies (Optional)

The `mso_mdoc` module requires the `isomdl-uniffi` library, which needs Rust to compile. 

**⚠️ Note**: Automated installation through Poetry/pip doesn't currently work due to build system limitations.

For manual installation instructions, see [mso_mdoc/README.md](mso_mdoc/README.md).

### Unit Tests

To run unit tests:

```shell
# Run all tests except mso_mdoc (which requires isomdl-uniffi)
poetry run pytest jwt_vc_json/tests/ oid4vc/tests/ sd_jwt_vc/tests/ oid4vc_keycloak/tests/

# Or run all tests including mso_mdoc (requires isomdl-uniffi installed)
poetry run pytest
```

### Integration Tests

This plugin includes two sets of integration tests:

- Tests against a minimal OpenID4VCI Client written in Python
- Interop Tests against Credo and Sphereon
  - The interop tests require an https endpoint, so they aren't run with the regular integration tests. See `integration/README.md` for instructions on running the interop tests

To run the integration tests:

```shell
cd oid4vc/integration
docker compose build
docker compose run tests
docker compose down -v  # Clean up
```

For Apple Silicon, the `DOCKER_DEFAULT_PLATFORM=linux/amd64` environment variable will be required.

## Development Setup

After cloning the repo and installing dependencies with `poetry install --all-extras`, you must install the `isomdl-uniffi` package separately. It provides the Rust-based ISO 18013-5 mDoc signing bindings and is not on PyPI — only pre-built wheels are available from GitHub releases.

Pick the wheel for your platform:

**macOS (Apple Silicon):**
```bash
poetry run pip install https://github.com/Indicio-tech/isomdl-uniffi/releases/download/v0.2.0-indicio.2/isomdl_uniffi-0.2.0-py3-none-macosx_11_0_arm64.whl
```

**macOS (Intel):**
```bash
poetry run pip install https://github.com/Indicio-tech/isomdl-uniffi/releases/download/v0.2.0-indicio.2/isomdl_uniffi-0.2.0-py3-none-macosx_10_12_x86_64.whl
```

**Linux (x86_64):**
```bash
poetry run pip install https://github.com/Indicio-tech/isomdl-uniffi/releases/download/v0.2.0-indicio.2/isomdl_uniffi-0.2.0-py3-none-manylinux_2_17_x86_64.manylinux2014_x86_64.whl
```

Without this, importing `mso_mdoc` will fail with `ModuleNotFoundError: No module named 'isomdl_uniffi'`.

## Not Implemented

- `ldp_vc`
- Authorization Code Flow
- Batch Credential Issuance
- Full DPoP support (RFC 9449) — DPoP tokens are accepted but the proof is not cryptographically verified
- We're limited to DID Methods that ACA-Py supports for issuance (more can be added by Plugin, e.g. DID Web); `did:sov`, `did:key`

[oid4vci]: https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html
