"""Issue a jwt_vc_json credential."""

import base64
import datetime
import json
import logging
import uuid
from typing import Any

from acapy_agent.admin.request_context import AdminRequestContext
from acapy_agent.core.profile import Profile
from acapy_agent.wallet.keys.manager import multikey_to_verkey
from pydid import DIDUrl

from oid4vc.cred_processor import (
    BatchIssuance,
    CredVerifier,
    Issuer,
    PresVerifier,
    VerifyResult,
)
from oid4vc.jwt import jwt_sign, jwt_verify
from oid4vc.models.exchange import OID4VCIExchangeRecord
from oid4vc.models.presentation import OID4VPPresentation
from oid4vc.models.supported_cred import SupportedCredential
from oid4vc.pop_result import PopResult
from oid4vc.status_handler import StatusHandler

LOGGER = logging.getLogger(__name__)


class JwtVcJsonCredProcessor(Issuer, CredVerifier, PresVerifier):
    """Credential processor class for jwt_vc_json format."""

    async def issue(
        self,
        body: Any,
        supported: SupportedCredential,
        ex_record: OID4VCIExchangeRecord,
        pop: PopResult,
        context: AdminRequestContext,
        *,
        batch: BatchIssuance | None = None,
    ) -> Any:
        """Return signed credential in JWT format."""

        current_time = (
            datetime.datetime.fromtimestamp(batch.issued_at, datetime.timezone.utc)
            if batch
            else datetime.datetime.now(datetime.timezone.utc)
        )
        current_time_unix_timestamp = int(current_time.timestamp())
        formatted_time = current_time.strftime("%Y-%m-%dT%H:%M:%SZ")
        cred_id = str(uuid.uuid4())

        # note: Some wallets require that the "jti" and "id" are a uri
        if pop.holder_kid and pop.holder_kid.startswith("did:"):
            subject = DIDUrl(pop.holder_kid).did
        elif pop.holder_jwk:
            # JWK binding (RFC 7517): derive subject as did:jwk
            # Wallets like Credo use JWK binding when no DID is available
            jwk_str = json.dumps(pop.holder_jwk, separators=(",", ":"), sort_keys=True)
            subject = (
                "did:jwk:"
                + base64.urlsafe_b64encode(jwk_str.encode()).rstrip(b"=").decode()
            )
        else:
            raise ValueError("Unsupported pop holder value")

        payload = {
            "vc": {
                **(supported.vc_additional_data or {}),
                "id": f"urn:uuid:{cred_id}",
                "issuer": ex_record.issuer_id,
                "issuanceDate": formatted_time,
                "credentialSubject": {
                    **(ex_record.credential_subject or {}),
                    "id": subject,
                },
            },
            "iss": ex_record.issuer_id,
            "nbf": current_time_unix_timestamp,
            "jti": f"urn:uuid:{cred_id}",
            "sub": subject,
        }

        status_handler = context.inject_or(StatusHandler)
        if status_handler:
            if batch:
                credential_status = await batch.assign_status(
                    status_handler.assign_status_entries,
                    context,
                    supported.supported_cred_id,
                    ex_record.exchange_id,
                )
            else:
                credential_status = await status_handler.assign_status_entries(
                    context, supported.supported_cred_id, ex_record.exchange_id
                )
            if credential_status:
                payload["vc"]["credentialStatus"] = credential_status
                LOGGER.debug("credential with status: %s", payload)

        if ex_record.signing_multikey:
            key_args = {"verkey": multikey_to_verkey(ex_record.signing_multikey)}
        else:
            key_args = {"verification_method": ex_record.verification_method}
        jws = await jwt_sign(context.profile, {}, payload, **key_args)

        return jws

    def validate_credential_subject(self, supported: SupportedCredential, subject: dict):
        """Validate the credential subject."""
        pass

    def validate_supported_credential(self, supported: SupportedCredential):
        """Validate a supported JWT VC JSON Credential."""
        pass

    async def verify(self, profile: Profile, jwt: str) -> VerifyResult:
        """Verify a credential or presentation."""
        res = await jwt_verify(profile, jwt)
        return VerifyResult(
            verified=res.verified,
            payload=res.payload,
        )

    async def verify_credential(
        self,
        profile: Profile,
        credential: Any,
    ) -> VerifyResult:
        """Verify a credential in JWT VC format.

        The credential must be signed with a key of the DID in its ``iss`` claim.
        """
        try:
            res = await jwt_verify(profile, credential, issuer_bound=True)
        except Exception as err:
            LOGGER.info("JWT VC verification failed: %s", err)
            return VerifyResult(verified=False, payload=None)
        return VerifyResult(verified=res.verified, payload=res.payload)

    async def verify_presentation(
        self,
        profile: Profile,
        presentation: Any,
        presentation_record: OID4VPPresentation,
    ) -> VerifyResult:
        """Verify a presentation in JWT VP format."""
        return await self.verify(profile, presentation)

    def credential_metadata(self, supported_cred: dict) -> dict:
        """Shape issuer metadata for jwt_vc_json format.

        Lifts ``vc_additional_data`` (stores ``@context`` and ``type``) into
        the ``credential_definition`` block required by OID4VCI spec for
        jwt_vc_json.  Falls back to ``format_data`` for legacy records.
        """
        vc_additional_data = supported_cred.pop("vc_additional_data", None) or {}
        format_data = supported_cred.pop("format_data", None) or {}
        raw = vc_additional_data or format_data

        credential_definition = dict(raw)
        context = credential_definition.pop("context", None)
        if context:
            credential_definition["@context"] = context

        supported_cred["credential_definition"] = {
            k: v for k, v in credential_definition.items() if v is not None
        }
        return supported_cred
