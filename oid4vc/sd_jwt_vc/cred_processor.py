"""Issue an SD-JWT credential."""

import json
import logging
import re
import time
from copy import deepcopy
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Union

from acapy_agent.admin.request_context import AdminRequestContext
from acapy_agent.core.profile import Profile
from acapy_agent.wallet.jwt import JWTVerifyResult
from acapy_agent.wallet.keys.manager import multikey_to_verkey
from acapy_agent.wallet.util import bytes_to_b64
from jsonpointer import EndOfList, JsonPointer, JsonPointerException
from pydid import DIDUrl
from sd_jwt.issuer import SDJWTIssuer, SDObj
from sd_jwt.verifier import KB_DIGEST_KEY, SDJWTVerifier

from oid4vc.cred_processor import (
    BatchIssuance,
    CredProcessorError,
    CredVerifier,
    Issuer,
    PresVerifier,
    VerifyResult,
)
from oid4vc.config import Config
from oid4vc.jwt import jwt_sign, jwt_verify
from oid4vc.models.exchange import OID4VCIExchangeRecord
from oid4vc.models.presentation import OID4VPPresentation
from oid4vc.models.supported_cred import SupportedCredential
from oid4vc.pop_result import PopResult
from oid4vc.status_handler import StatusHandler
from x509_certs import (
    ANCHOR_PURPOSE_FOR,
    X509Error,
    X509TrustAnchorRecord,
    embedded_x5c,
    select_certificate,
)
from x509_certs.certs import load_pem_chain, load_x5c
from x509_certs.verify import verify_chain

LOGGER = logging.getLogger(__name__)
# Certain claims, if present, are never to be included in the selective disclosures list.

# For flat claims, it's a simple matter of preventing the basic JSON pointer:
FLAT_CLAIMS_NEVER_SD = ("/iss", "/exp", "/vct", "/nbf")

# For claims that are objects, we need to be sure that neither the full claim, nor any
# sub-element of the object, is included in the selective disclosure, while still allowing
# claims with similar names to be selectively disclosable

# e.g., this regex will match `/status` or `/status/foo`, but not `/statuses`,
# in case `statuses` is a valid item to include in disclosures
OBJ_CLAIMS_NEVER_SD = re.compile(r"(?:/cnf|/status)(?:/.+)*")


class SDJWTError(BaseException):
    """SD-JWT Error."""


@dataclass
class ClaimMetadata:
    """Claim metadata."""

    path: List[str] = None
    display: Optional[dict] = None
    mandatory: Optional[bool] = False
    value_type: Optional[str] = None  # Deprecated since v1.0


class SdJwtCredIssueProcessor(Issuer, CredVerifier, PresVerifier):
    """Credential processor class for sd_jwt_vc format."""

    def credential_metadata(self, supported_cred: dict) -> dict:
        """Shape issuer metadata for sd_jwt_vc format.

        Lifts ``vct`` from ``format_data`` to the top level (required by
        OID4VCI spec for SD-JWT VC) and converts the stored claims dict to
        the spec-compliant array form per OID4VCI 1.0 spec §E.2.2.
        """
        format_data = supported_cred.pop("format_data", None) or {}
        supported_cred.pop("vc_additional_data", None)  # sd_list is internal

        vct = format_data.get("vct")

        cred_metadata = supported_cred.get("credential_metadata") or {}
        claims = cred_metadata.get("claims")
        if isinstance(claims, dict):
            claims_arr = []
            for claim_name, claim_meta in claims.items():
                entry: dict = {"path": [claim_name]}
                if isinstance(claim_meta, dict):
                    if "display" in claim_meta:
                        entry["display"] = claim_meta["display"]
                    if "mandatory" in claim_meta:
                        entry["mandatory"] = claim_meta["mandatory"]
                claims_arr.append(entry)
            cred_metadata["claims"] = claims_arr
            supported_cred["credential_metadata"] = cred_metadata

        if vct:
            return {"vct": vct, **supported_cred}
        return supported_cred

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
        """Return a signed credential in SD-JWT format."""
        assert supported.vc_additional_data

        sd_list = supported.vc_additional_data.get("sd_list") or []
        assert isinstance(sd_list, list)

        # Allow missing vct in body if format_data has vct
        body_vct = body.get("vct")
        supported_vct = supported.format_data.get("vct")
        if body_vct is not None and body_vct != supported_vct:
            raise CredProcessorError("Requested vct does not match offer.")

        vct = body_vct or supported_vct
        if not vct:
            raise CredProcessorError("No vct available in body or format_data.")

        current_time = batch.issued_at if batch else int(time.time())
        claims = deepcopy(ex_record.credential_subject)

        if pop.holder_kid and pop.holder_kid.startswith("did:"):
            claims["sub"] = DIDUrl(pop.holder_kid).did
            claims["cnf"] = {"kid": pop.holder_kid}
        elif pop.holder_jwk:
            # FIXME: Credo explicitly requires a `kid` in `cnf`,
            # so we're making credo happy here
            pop.holder_jwk["use"] = "sig"
            did = "did:jwk:" + bytes_to_b64(
                json.dumps(pop.holder_jwk).encode(), urlsafe=True, pad=False
            )

            claims["cnf"] = {"kid": did + "#0", "jwk": pop.holder_jwk}
        elif pop.holder_x5c:
            # x5c-bound credential: cnf.x5c holds the holder's certificate chain
            # (leaf first).  Per SD-JWT VC §4.2.2 the leaf cert identifies the
            # holder key used for key-binding JWT verification.
            claims["cnf"] = {"x5c": pop.holder_x5c}
        else:
            raise ValueError("Unsupported pop holder value")

        # exp can be provided in credential_subject or vc_additional_data;
        # default to 1 year from issuance if not set
        exp_seconds = (
            claims.pop("exp", None)
            or supported.vc_additional_data.get("exp_seconds")
            or (365 * 24 * 3600)
        )
        expires_at = current_time + int(exp_seconds)

        # x5c replaces kid as the key-identification header (RFC 7517 §4.7); the
        # two are mutually exclusive. With a signing_multikey the chain is
        # selected for that key; a static chain would not match it. Otherwise
        # use the chain configured in vc_additional_data, if any.
        if ex_record.signing_multikey:
            x5c_chain = await _issuer_x5c(context, ex_record.signing_multikey, expires_at)
        else:
            x5c_chain = (supported.vc_additional_data or {}).get("x5c_cert_chain")
        headers = {"typ": supported.format}  # "vc+sd-jwt" or "dc+sd-jwt"
        if x5c_chain:
            headers["x5c"] = x5c_chain
        elif ex_record.verification_method:
            headers["kid"] = ex_record.verification_method

        claims = {
            **claims,
            "vct": vct,
            "iat": current_time,
            "exp": expires_at,
        }
        if ex_record.issuer_id:
            claims["iss"] = ex_record.issuer_id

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
                claims["status"] = credential_status
                LOGGER.info("credential with status: %s", claims)

        profile = context.profile
        did = ex_record.issuer_id
        ver_method = ex_record.verification_method
        verkey = (
            multikey_to_verkey(ex_record.signing_multikey)
            if ex_record.signing_multikey
            else None
        )
        try:
            cred = await sd_jwt_sign(
                sd_list, claims, headers, profile, did, ver_method, verkey=verkey
            )
            LOGGER.info("SD JWT VC CREDENTIAL: %s", cred)
            return cred
        except SDJWTError as error:
            raise CredProcessorError("Could not sign SD-JWT VC") from error

    def validate_credential_subject(self, supported: SupportedCredential, subject: dict):
        """Validate the credential subject."""
        vc_additional = supported.vc_additional_data
        assert vc_additional
        # assert supported.format_data
        claims_metadata = supported.credential_metadata.get("claims")
        sd_list = vc_additional.get("sd_list") or []

        # TODO this will only enforce mandatory fields that are selectively disclosable
        # We should validate that disclosed claims that are mandatory are also present
        missing = []
        for sd in sd_list:
            # iat is the only claim that can be disclosable that is not set in the subject
            if sd == "/iat":
                continue
            pointer = JsonPointer(sd)

            # Skip if no claims metadata defined
            if claims_metadata is None:
                continue

            metadata = pointer.resolve(claims_metadata, None)
            if metadata:
                metadata = ClaimMetadata(**metadata)
            else:
                metadata = ClaimMetadata()

            claim = pointer.resolve(subject, Unset)
            if claim is Unset and metadata.mandatory:
                missing.append(pointer.path)

            # TODO type checking against value_type

        if missing:
            raise CredProcessorError(
                "Invalid credential subject; selectively disclosable claim is"
                f" mandatory but missing: {missing}"
            )

    def validate_supported_credential(self, supported: SupportedCredential):
        """Validate a supported SD JWT VC Credential."""

        credential_metadata = supported.credential_metadata or supported.format_data or {}
        if not credential_metadata:
            raise ValueError("SD-JWT VC needs credential_metadata")

        vc_additional_data = supported.vc_additional_data or {}
        if not vc_additional_data:
            raise ValueError("SD-JWT VC needs vc_additional_data")

        if not (vc_additional_data.get("vct") or supported.format_data.get("vct")):
            raise ValueError("SD-JWT VC needs 'vct'")

        sd_list = vc_additional_data.get("sd_list") or []

        bad_claims = []
        for sd in sd_list:
            if (
                sd in FLAT_CLAIMS_NEVER_SD
                or OBJ_CLAIMS_NEVER_SD.fullmatch(sd)
                or sd == ""
                or sd[-1] == "/"
            ):
                bad_claims.append(sd)

        if bad_claims:
            raise SDJWTError(
                "The following claims cannot be "
                f"included in the selective disclosures: {bad_claims} "
                "\nThese values are protected and cannot be selectively disclosable: "
                f"{', '.join(FLAT_CLAIMS_NEVER_SD)}, /cnf, /status "
                "\nOr, you provided an empty string, or a string that ends with a `/` "
                "which are invalid for this purpose."
            )

        bad_pointer = []
        for sd in sd_list:
            try:
                JsonPointer(sd)
            except JsonPointerException:
                bad_pointer.append(sd)

        if bad_pointer:
            raise ValueError(f"Invalid JSON pointer(s): {bad_pointer}")

    async def verify_presentation(
        self,
        profile: Profile,
        presentation: Any,
        presentation_record: OID4VPPresentation,
    ) -> VerifyResult:
        """Verify signature over credential or presentation."""
        context: AdminRequestContext = profile.context
        config = Config.from_settings(context.settings)

        # Use the client_id (did:jwk) saved on the presentation record as the
        # expected KB-JWT audience.  The JAR sets client_id = jwk.did so Credo
        # puts that DID – not the HTTP endpoint URL – in the KB-JWT 'aud' claim.
        expected_aud = getattr(presentation_record, "client_id", None) or config.endpoint

        result = await sd_jwt_verify(
            profile, presentation, expected_aud, presentation_record.nonce
        )
        # TODO: This is a little hacky
        return VerifyResult(result.verified, presentation)

    async def verify_credential(
        self,
        profile: Profile,
        credential: Any,
    ) -> VerifyResult:
        """Verify signature over credential."""
        # TODO: Can we optimize this? since we end up doing this twice in a row

        result = await sd_jwt_verify(profile, credential)
        return VerifyResult(result.verified, result.payload)


class SDJWTIssuerACAPy(SDJWTIssuer):
    """SDJWTIssuer class for ACA-Py implementation."""

    def __init__(
        self,
        user_claims: dict,
        issuer_key,
        holder_key,
        profile: Profile,
        headers: dict,
        did: Optional[str] = None,
        verification_method: Optional[str] = None,
        add_decoy_claims: bool = False,
        serialization_format: str = "compact",
        verkey: Optional[str] = None,
    ):
        """Initialize an SDJWTIssuerACAPy instance."""
        self._user_claims = user_claims
        self._issuer_key = issuer_key
        self._holder_key = holder_key

        self.profile = profile
        self.headers = headers
        self.did = did
        self.verification_method = verification_method
        self.verkey = verkey

        self._add_decoy_claims = add_decoy_claims
        self._serialization_format = serialization_format
        self.ii_disclosures = []

    async def _create_signed_jws(self):
        self.serialized_sd_jwt = await jwt_sign(
            self.profile,
            self.headers,
            self.sd_jwt_payload,
            self.did,
            self.verification_method,
            verkey=self.verkey,
        )

    async def issue(self) -> str:
        """Issue an sd-jwt."""
        self._check_for_sd_claim(self._user_claims)
        self._assemble_sd_jwt_payload()
        await self._create_signed_jws()
        self._create_combined()
        return self.sd_jwt_issuance


Unset = object()


async def _issuer_x5c(
    context: AdminRequestContext, multikey: str, expires_at: int
) -> List[str]:
    """x5c of the issuer certificate covering the credential's lifetime."""
    async with context.profile.session() as session:
        try:
            record = await select_certificate(
                session,
                multikey,
                "sd_jwt_vc_issuer",
                datetime.fromtimestamp(expires_at, timezone.utc),
            )
        except X509Error as err:
            raise CredProcessorError(str(err)) from err
    return embedded_x5c(record)


async def sd_jwt_sign(
    sd_list: List[str],
    claims: Dict[str, Any],
    headers: Dict[str, Any],
    profile: Profile,
    did: Optional[str] = None,
    verification_method: Optional[str] = None,
    *,
    verkey: Optional[str] = None,
):
    """Compose and sign an sd-jwt."""

    for sd in sd_list:
        sd_pointer = JsonPointer(sd)
        sd_claim = sd_pointer.resolve(claims, Unset)

        if sd_claim is Unset:
            raise SDJWTError(f"Claim for {sd_pointer.path} not found in payload.")

        sub, key = sd_pointer.to_last(claims)

        if isinstance(sub, EndOfList):
            raise SDJWTError("Invalid JSON Pointer; EndOfList referenced")

        if isinstance(sub, dict):
            sub[SDObj(key)] = sd_claim
            sub.pop(key)

        if isinstance(sub, list):
            sd_pointer.set(claims, SDObj(sd_claim))

    return await SDJWTIssuerACAPy(
        user_claims=claims,
        issuer_key=None,
        holder_key=None,
        profile=profile,
        headers=headers,
        did=did,
        verification_method=verification_method,
        verkey=verkey,
    ).issue()


class SDJWTVerifyResult(JWTVerifyResult):
    """Result from verifying SD-JWT."""

    class Meta:
        """SDJWTVerifyResult metadata."""

        schema_class = "SDJWTVerifyResultSchema"

    def __init__(
        self,
        headers,
        payload,
        valid,
        kid,
        disclosures,
    ):
        """Initialize an SDJWTVerifyResult instance."""
        super().__init__(
            headers,
            payload,
            valid,
            kid,
        )
        self.disclosures = disclosures


class SDJWTVerifierACAPy(SDJWTVerifier):
    """SDJWTVerifier class for ACA-Py implementation."""

    def __init__(
        self,
        profile: Profile,
        sd_jwt_presentation: str,
        expected_aud: Union[str, None] = None,
        expected_nonce: Union[str, None] = None,
        serialization_format: str = "compact",
    ):
        """Initialize an SDJWTVerifierACAPy instance."""
        self.profile = profile
        self.sd_jwt_presentation = sd_jwt_presentation

        if serialization_format not in ("compact", "json"):
            raise ValueError(f"Unknown serialization format: {serialization_format}")
        self._serialization_format = serialization_format

        self.expected_aud = expected_aud
        self.expected_nonce = expected_nonce

    async def _trust_x5c(self, x5c: List[str]) -> None:
        """Require the chain to lead to an ``sd_jwt_vc_ca`` trust anchor."""
        async with self.profile.session() as session:
            records = await X509TrustAnchorRecord.query(
                session, {"purpose": ANCHOR_PURPOSE_FOR["sd_jwt_vc_issuer"]}
            )
        anchors = [load_pem_chain(record.certificate_pem)[0] for record in records]
        verify_chain(load_x5c(x5c), anchors, datetime.now(timezone.utc))

    async def _verify_sd_jwt(self):
        verified = await jwt_verify(
            self.profile,
            self._unverified_input_sd_jwt,
            issuer_bound=True,
            x5c_trust=self._trust_x5c,
        )
        if verified.verified is False:
            raise CredProcessorError("Invalid signature")

        self._sd_jwt_payload = verified.payload
        self._holder_public_key_payload = self._sd_jwt_payload.get("cnf", None)

    async def verify(self):
        """Verify an sd-jwt."""
        self._parse_sd_jwt(self.sd_jwt_presentation)
        self._create_hash_mappings(self._input_disclosures)
        await self._verify_sd_jwt()

        if self.expected_aud or self.expected_nonce:
            if not (self.expected_aud and self.expected_nonce):
                raise ValueError(
                    "Either both expected_aud and expected_nonce must be provided "
                    "or both must be None"
                )
            await self._verify_key_binding_jwt(
                self.expected_aud,
                self.expected_nonce,
            )

        return self

    async def _verify_key_binding_jwt(
        self,
        expected_aud: Union[str, None] = None,
        expected_nonce: Union[str, None] = None,
    ):
        # Verify the key binding JWT using the holder public key
        if not self._holder_public_key_payload:
            raise ValueError("No holder public key in SD-JWT")
        verified_kb_jwt = await jwt_verify(
            self.profile,
            self._unverified_input_key_binding_jwt,
            cnf=self._holder_public_key_payload,
        )
        if not verified_kb_jwt.verified:
            raise ValueError("Invalid key binding JWT signature")

        if verified_kb_jwt.headers["typ"] != self.KB_JWT_TYP_HEADER:
            raise ValueError("Invalid header typ")
        if verified_kb_jwt.payload["aud"] != expected_aud:
            raise ValueError("Invalid audience")
        if verified_kb_jwt.payload["nonce"] != expected_nonce:
            raise ValueError("Invalid nonce")

        if self._serialization_format == "compact":
            string_to_hash = self._combine(
                self._unverified_input_sd_jwt, *self._input_disclosures, ""
            )
            expected_sd_jwt_presentation_hash = self._b64hash(
                string_to_hash.encode("ascii")
            )

            if (
                verified_kb_jwt.payload[KB_DIGEST_KEY]
                != expected_sd_jwt_presentation_hash
            ):
                raise ValueError("Invalid digest in KB-JWT")


async def sd_jwt_verify(
    profile: Profile,
    sd_jwt_presentation: str,
    expected_aud: Optional[str] = None,
    expected_nonce: Optional[str] = None,
) -> VerifyResult:
    """Verify sd-jwt using SDJWTVerifierACAPy.verify()."""
    sd_jwt_verifier = SDJWTVerifierACAPy(
        profile, sd_jwt_presentation, expected_aud, expected_nonce
    )
    try:
        payload = (await sd_jwt_verifier.verify()).get_verified_payload()
        return VerifyResult(True, payload)
    except Exception:
        return VerifyResult(False, None)
