"""Tests for status list signing with signing_multikey."""

import json
import sys
from datetime import timedelta
from unittest.mock import AsyncMock, MagicMock

import cbor2
import pytest
from acapy_agent.admin.request_context import AdminRequestContext
from acapy_agent.wallet.jwt import b64_to_dict
from acapy_agent.wallet.keys.manager import (
    MultikeyManager,
    multikey_to_verkey,
    verkey_to_multikey,
)
from acapy_agent.wallet.util import b58_to_bytes, b64_to_bytes, bytes_to_b58
from aiohttp.web import HTTPBadRequest, HTTPServiceUnavailable
from aries_askar import Key, KeyAlg
from cryptography.hazmat.primitives.serialization import Encoding
from marshmallow import ValidationError
from x509_certs import X509CertificateRecord
from x509_certs.certs import describe, to_x5c

from .. import status_handler
from ..controllers import status_list_def as def_controller
from ..controllers import status_list_pub as pub_controller
from ..models import MDOC_REVOCATION_LIST_SIGNER, SD_JWT_VC_ISSUER, StatusListDef
from .pki import NOW, Pki, wallet_public_key

ISSUER_ID = "https://issuer.example.com"
_HEADER_KID = 4
_HEADER_X5CHAIN = 33


@pytest.fixture
async def multikey(context: AdminRequestContext) -> str:
    async with context.profile.session() as session:
        return (await MultikeyManager(session).create(alg="p256"))["multikey"]


@pytest.fixture
def pki() -> Pki:
    return Pki()


async def _store_issuer_chain(
    context, multikey, pki, days=400, *, purpose=SD_JWT_VC_ISSUER
):
    leaf = pki.leaf(wallet_public_key(multikey), not_after=NOW + timedelta(days=days))
    async with context.profile.session() as session:
        await X509CertificateRecord(
            multikey=multikey,
            purpose=purpose,
            x5c=to_x5c([leaf, pki.intermediate, pki.root]),
            **describe(leaf),
        ).save(session)
    return leaf


def _definition(
    multikey: str, *, certificate_purpose: str = SD_JWT_VC_ISSUER, **kwargs
) -> StatusListDef:
    return StatusListDef(
        id="definition_id",
        list_type="ietf",
        signing_multikey=multikey,
        certificate_purpose=certificate_purpose,
        **kwargs,
    )


async def _save_definition(context: AdminRequestContext, def_id: str, **kwargs):
    async with context.profile.session() as session:
        await StatusListDef(id=def_id, new_with_id=True, **kwargs).save(session)


def _key(multikey: str) -> Key:
    return Key.from_public_bytes(KeyAlg.P256, b58_to_bytes(multikey_to_verkey(multikey)))


def _verify_jws(token: str, multikey: str) -> tuple[dict, dict]:
    headers, payload, sig = token.split(".")
    assert _key(multikey).verify_signature(
        f"{headers}.{payload}".encode(), b64_to_bytes(sig, urlsafe=True)
    )
    return b64_to_dict(headers), b64_to_dict(payload)


def _request(context: AdminRequestContext, body: dict = None, **match_info):
    return MagicMock(
        app={},
        match_info=match_info,
        query={},
        headers={},
        __getitem__=lambda _, k: {"context": context}[k],
        json=AsyncMock(return_value=body or {}),
    )


def test_record_value_stores_signing_key_only_when_set():
    value = StatusListDef(issuer_did="did:web:example.com").record_value
    assert "signing_multikey" not in value
    assert "issuer_id" not in value
    assert "certificate_purpose" not in value

    value = _definition("zDnaeTest", issuer_id=ISSUER_ID).record_value
    assert value["signing_multikey"] == "zDnaeTest"
    assert value["issuer_id"] == ISSUER_ID
    assert value["certificate_purpose"] == SD_JWT_VC_ISSUER
    loaded = StatusListDef.from_storage("definition_id", value)
    assert loaded.signing_multikey == "zDnaeTest"
    assert loaded.issuer_id == ISSUER_ID
    assert loaded.certificate_purpose == SD_JWT_VC_ISSUER


@pytest.mark.asyncio
async def test_jwt_signed_with_signing_multikey(context, multikey, pki, monkeypatch):
    monkeypatch.delenv("STATUS_LIST_TOKEN_VALIDITY_DAYS", raising=False)
    leaf = await _store_issuer_chain(context, multikey, pki)

    token, media_type = await status_handler.get_status_list_token(
        context, "0", _definition(multikey, issuer_id=ISSUER_ID)
    )

    assert media_type == status_handler.STATUSLIST_JWT_MEDIA_TYPE
    headers, payload = _verify_jws(token, multikey)
    assert headers == {
        "typ": "statuslist+jwt",
        "x5c": to_x5c([leaf, pki.intermediate]),
        "alg": "ES256",
    }
    assert payload["iss"] == ISSUER_ID
    assert payload["exp"] - payload["iat"] == 180 * 24 * 3600


@pytest.mark.asyncio
async def test_iss_left_out_without_issuer_id(context, multikey, pki):
    await _store_issuer_chain(context, multikey, pki)

    token, _ = await status_handler.get_status_list_token(
        context, "0", _definition(multikey)
    )

    _, payload = _verify_jws(token, multikey)
    assert "iss" not in payload


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "purpose", [SD_JWT_VC_ISSUER, MDOC_REVOCATION_LIST_SIGNER], ids=["sd-jwt", "mdoc"]
)
async def test_cwt_signed_with_signing_multikey(context, multikey, pki, purpose):
    leaf = await _store_issuer_chain(context, multikey, pki, days=300)
    if purpose == MDOC_REVOCATION_LIST_SIGNER:
        leaf = await _store_issuer_chain(context, multikey, pki, purpose=purpose)

    token, media_type = await status_handler.get_status_list_token(
        context,
        "0",
        _definition(multikey, token_format="cwt", certificate_purpose=purpose),
    )

    assert media_type == status_handler.STATUSLIST_CWT_MEDIA_TYPE

    protected_bstr, _, payload_bstr, signature = cbor2.loads(token).value
    protected = cbor2.loads(protected_bstr)
    assert protected[_HEADER_X5CHAIN] == [
        leaf.public_bytes(Encoding.DER),
        pki.intermediate.public_bytes(Encoding.DER),
    ]
    assert _HEADER_KID not in protected
    assert _key(multikey).verify_signature(
        cbor2.dumps(["Signature1", protected_bstr, b"", payload_bstr]), signature
    )


@pytest.mark.asyncio
async def test_mdoc_does_not_fall_back_to_credential_signer(
    context, multikey, pki, caplog
):
    await _store_issuer_chain(context, multikey, pki)
    await _store_issuer_chain(context, multikey, pki, purpose="mdoc_ds")
    definition = _definition(
        multikey, token_format="cwt", certificate_purpose=MDOC_REVOCATION_LIST_SIGNER
    )

    with pytest.raises(HTTPServiceUnavailable):
        await status_handler.get_status_list_token(context, "0", definition)

    assert f"No {MDOC_REVOCATION_LIST_SIGNER} certificate" in caplog.text


@pytest.mark.asyncio
async def test_signing_fails_without_certificate_covering_expiry(
    context, multikey, pki, caplog, monkeypatch
):
    monkeypatch.delenv("STATUS_LIST_TOKEN_VALIDITY_DAYS", raising=False)
    await _store_issuer_chain(context, multikey, pki, days=10)

    with pytest.raises(HTTPServiceUnavailable) as exc_info:
        await status_handler.get_status_list_token(context, "0", _definition(multikey))

    assert exc_info.value.reason == "Status list signer unavailable"
    assert f"No {SD_JWT_VC_ISSUER} certificate" in caplog.text


@pytest.mark.asyncio
async def test_certificate_signing_requires_optional_extra(
    context, multikey, monkeypatch
):
    monkeypatch.setitem(sys.modules, "x509_certs", None)

    with pytest.raises(HTTPServiceUnavailable):
        await status_handler.get_status_list_token(context, "0", _definition(multikey))


@pytest.mark.asyncio
async def test_token_validity_days_sets_expiry(context, multikey, pki, monkeypatch):
    monkeypatch.setenv("STATUS_LIST_TOKEN_VALIDITY_DAYS", "7")
    await _store_issuer_chain(context, multikey, pki, days=10)

    token, _ = await status_handler.get_status_list_token(
        context, "0", _definition(multikey)
    )

    _, payload = _verify_jws(token, multikey)
    assert payload["exp"] - payload["iat"] == 7 * 24 * 3600


@pytest.mark.asyncio
async def test_publish_without_certificate_is_bad_request(context, multikey):
    await _save_definition(
        context,
        "definition_mk_id",
        supported_cred_id="mk_cred",
        list_type="ietf",
        list_numbers=["99"],
        signing_multikey=multikey,
        certificate_purpose=SD_JWT_VC_ISSUER,
    )

    with pytest.raises(HTTPBadRequest, match=f"No {SD_JWT_VC_ISSUER} certificate"):
        await pub_controller.publish_status_list(
            _request(context, def_id="definition_mk_id")
        )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("purpose", "token_format"),
    [("sd_jwt_vc_issuer", "jwt"), ("mdoc_revocation_list_signer", "cwt")],
    ids=["sd-jwt", "mdoc"],
)
async def test_create_definition_with_signing_multikey(
    context, multikey, purpose, token_format
):
    body = {
        "supported_cred_id": "mk_cred",
        "list_type": "ietf",
        "list_size": 1024,
        "shard_size": 1024,
        "signing_multikey": multikey,
        "issuer_id": ISSUER_ID,
        "certificate_purpose": purpose,
        "token_format": token_format,
    }
    def_controller.CreateStatusListDefRequest().load(body)

    response = await def_controller.create_status_list_def(_request(context, body))
    result = json.loads(response.body)
    assert result["certificate_purpose"] == purpose

    async with context.profile.session() as session:
        definition = await StatusListDef.retrieve_by_id(session, result["id"])
    assert definition.signing_multikey == multikey
    assert definition.issuer_id == ISSUER_ID
    assert definition.certificate_purpose == purpose


@pytest.mark.asyncio
async def test_create_definition_requires_certificate_purpose_with_multikey(
    context, multikey
):
    with pytest.raises(HTTPBadRequest, match="certificate_purpose is required"):
        await def_controller.create_status_list_def(
            _request(context, {"signing_multikey": multikey})
        )


@pytest.mark.asyncio
async def test_certificate_purpose_requires_multikey(context):
    with pytest.raises(HTTPBadRequest, match="requires signing_multikey"):
        await def_controller.create_status_list_def(
            _request(context, {"certificate_purpose": SD_JWT_VC_ISSUER})
        )


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("options", "key_alg", "reason"),
    [
        ({"token_format": "jwt"}, "p256", "requires an IETF CWT list"),
        (
            {"status_size": 2, "status_purpose": "message", "status_message": []},
            "p256",
            "requires status_size 1",
        ),
        ({"status_purpose": "suspension"}, "p256", "requires status_purpose revocation"),
        (
            {"status_purpose": "message", "status_message": []},
            "p256",
            "requires status_purpose revocation",
        ),
        ({}, None, "requires signing_multikey"),
        ({}, "ed25519", "requires a P-256 signing_multikey"),
    ],
    ids=["jwt", "two-bit", "suspension", "message", "no-key", "ed25519"],
)
async def test_create_mdoc_definition_rejects_incompatible_config(
    context, options, key_alg, reason
):
    body = {
        "list_type": "ietf",
        "token_format": "cwt",
        "certificate_purpose": MDOC_REVOCATION_LIST_SIGNER,
        **options,
    }
    if key_alg:
        async with context.profile.session() as session:
            key = await MultikeyManager(session).create(alg=key_alg)
        body["signing_multikey"] = key["multikey"]

    with pytest.raises(HTTPBadRequest, match=reason):
        await def_controller.create_status_list_def(_request(context, body))


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("signing_multikey", "reason"),
    [
        ("zXXXX", "Invalid signing_multikey"),
        (
            verkey_to_multikey(
                bytes_to_b58(Key.generate(KeyAlg.P256).get_public_bytes()), "p256"
            ),
            "not in the wallet",
        ),
    ],
)
async def test_create_definition_rejects_signing_multikey(
    context, signing_multikey, reason
):
    body = {"signing_multikey": signing_multikey, "certificate_purpose": SD_JWT_VC_ISSUER}

    with pytest.raises(HTTPBadRequest, match=reason):
        await def_controller.create_status_list_def(_request(context, body))


@pytest.mark.asyncio
async def test_stored_multikey_without_purpose_cannot_sign(context, multikey):
    await _save_definition(
        context,
        "missing_purpose_def_id",
        list_type="ietf",
        list_numbers=["98"],
        signing_multikey=multikey,
    )

    with pytest.raises(HTTPBadRequest, match="certificate_purpose is required"):
        await pub_controller.publish_status_list(
            _request(context, def_id="missing_purpose_def_id")
        )

    with pytest.raises(HTTPBadRequest, match="fixed at creation"):
        await def_controller.update_status_list_def(
            _request(
                context,
                {"certificate_purpose": SD_JWT_VC_ISSUER},
                def_id="missing_purpose_def_id",
            )
        )


@pytest.mark.asyncio
async def test_patch_preserves_mdoc_signing_profile(context, multikey):
    await _save_definition(
        context,
        "mdoc_def_id",
        list_type="ietf",
        token_format="cwt",
        signing_multikey=multikey,
        certificate_purpose=MDOC_REVOCATION_LIST_SIGNER,
    )

    for body, reason in (
        ({"certificate_purpose": SD_JWT_VC_ISSUER}, "fixed at creation"),
        ({"signing_multikey": None}, "requires signing_multikey"),
    ):
        with pytest.raises(HTTPBadRequest, match=reason):
            await def_controller.update_status_list_def(
                _request(context, body, def_id="mdoc_def_id")
            )


@pytest.mark.asyncio
async def test_w3c_with_signing_multikey_needs_issuer_id(context, multikey):
    body = {
        "list_type": "w3c",
        "signing_multikey": multikey,
        "certificate_purpose": SD_JWT_VC_ISSUER,
    }

    with pytest.raises(HTTPBadRequest, match="issuer_id is required"):
        await def_controller.create_status_list_def(_request(context, body))


@pytest.mark.asyncio
async def test_patch_cannot_clear_sd_jwt_multikey(context, multikey):
    await _save_definition(
        context,
        "sd_jwt_def_id",
        list_type="ietf",
        signing_multikey=multikey,
        certificate_purpose=SD_JWT_VC_ISSUER,
    )
    with pytest.raises(HTTPBadRequest, match="requires signing_multikey"):
        await def_controller.update_status_list_def(
            _request(context, {"signing_multikey": None}, def_id="sd_jwt_def_id")
        )


@pytest.mark.asyncio
async def test_partial_update_keeps_omitted_fields(context, multikey):
    await _save_definition(
        context,
        "partial_def_id",
        list_type="ietf",
        issuer_did="did:web:example.com",
        verification_method="did:web:example.com#key-1",
        issuer_id=ISSUER_ID,
        signing_multikey=multikey,
        certificate_purpose=SD_JWT_VC_ISSUER,
    )

    await def_controller.update_status_list_def(
        _request(context, {"issuer_id": None}, def_id="partial_def_id")
    )

    async with context.profile.session() as session:
        definition = await StatusListDef.retrieve_by_id(session, "partial_def_id")
    assert definition.list_type == "ietf"
    assert definition.issuer_id is None
    assert definition.signing_multikey == multikey
    assert definition.issuer_did == "did:web:example.com"
    assert definition.verification_method == "did:web:example.com#key-1"


def test_update_schema_accepts_null_to_clear():
    fields = {
        "list_type": None,
        "issuer_did": None,
        "verification_method": None,
        "issuer_id": None,
    }

    assert def_controller.UpdateStatusListDefRequest().load(fields) == fields


def test_issuer_id_must_be_a_complete_uri():
    schema = def_controller.CreateStatusListDefRequest(partial=True)

    with pytest.raises(ValidationError, match="is not URI"):
        schema.load({"issuer_id": f"{ISSUER_ID} trailing"})


@pytest.mark.asyncio
async def test_update_validates_merged_definition(context, multikey):
    await _save_definition(
        context,
        "merged_def_id",
        list_type="ietf",
        signing_multikey=multikey,
        certificate_purpose=SD_JWT_VC_ISSUER,
    )

    with pytest.raises(HTTPBadRequest, match="issuer_id is required"):
        await def_controller.update_status_list_def(
            _request(context, {"list_type": "w3c"}, def_id="merged_def_id")
        )
