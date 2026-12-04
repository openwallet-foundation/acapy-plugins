"""Status handler."""

import gzip
import logging
import math
import os
import shutil
import tempfile
import time
import zlib
from datetime import datetime, timedelta, timezone
from functools import wraps
from pathlib import Path
from types import SimpleNamespace
from typing import Any, List, NamedTuple, Optional, Union

from acapy_agent.admin.request_context import AdminRequestContext
from acapy_agent.core.profile import Profile, ProfileSession
from acapy_agent.storage.error import StorageNotFoundError
from acapy_agent.wallet.keys.manager import multikey_to_verkey
from acapy_agent.wallet.util import bytes_to_b64, unpad
from aiohttp import web
from bitarray import bitarray

from .config import (
    DEFAULT_CERTIFICATE_TOKEN_VALIDITY_DAYS,
    DEFAULT_DID_TOKEN_VALIDITY_DAYS,
    Config,
)
from .cwt import cwt_sign
from .error import StatusListError, StatusListSignerUnavailableError
from .jwt import jwt_sign
from .models import StatusListCred, StatusListDef, StatusListReg, StatusListShard

LOGGER = logging.getLogger(__name__)

# HTTP media types for IETF status list tokens (draft-ietf-oauth-status-list §8.2).
STATUSLIST_JWT_MEDIA_TYPE = "application/statuslist+jwt"
STATUSLIST_CWT_MEDIA_TYPE = "application/statuslist+cwt"


class StatusListToken(NamedTuple):
    """A signed status list and its HTTP media type.

    `media_type` is None for W3C and raw lists.
    """

    token: Union[str, bytes]
    media_type: Optional[str]


def with_retries(max_attempts: int = 3, delay: float = 2.0):
    """Decorator to retry a function with a fixed delay."""

    def decorator(func):
        @wraps(func)
        def wrapper(*args: Any, **kwargs: Any):
            for attempt in range(1, max_attempts + 1):
                try:
                    return func(*args, **kwargs)
                except Exception as e:
                    LOGGER.warning(f"Attempt {attempt} failed with error: {e}")
                    if attempt == max_attempts:
                        raise
                    time.sleep(delay)

        return wrapper

    return decorator


def unlink_file(file_path: Path | str | None, delay_seconds: int = 0) -> None:
    """Unlink a file with an optional delay (best-effort)."""
    if not file_path:
        return
    try:
        if delay_seconds > 0:
            time.sleep(delay_seconds)
        Path(file_path).unlink()
    except FileNotFoundError:
        pass
    except OSError as ex:
        LOGGER.warning(f"Failed to unlink {file_path}: {ex}")


@with_retries(max_attempts=3, delay=2)
def write_to_file(
    path: str | Path,
    data: bytes | bytearray | memoryview,
) -> None:
    """Write `data` to `path`.

    Writes to a local temp file first, then copies to the destination.
    Compatible with both local and network/SMB filesystems (e.g. Azure Files).
    The target file is set to 0644 so nginx (or any other reader) can serve it.
    """
    full_path = Path(path).absolute()
    full_path.parent.mkdir(parents=True, exist_ok=True)
    LOGGER.debug(f"Writing to file: {full_path}")

    tmp_local: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(delete=False) as tmp:
            tmp.write(memoryview(data))
            tmp.flush()
            os.fsync(tmp.fileno())
            tmp_local = Path(tmp.name)

        shutil.copy2(tmp_local, full_path)
        full_path.chmod(0o644)
        LOGGER.debug(f"Write to {full_path} completed.")
    finally:
        unlink_file(tmp_local)


def get_wallet_id(context: AdminRequestContext):
    """Get wallet id."""

    if hasattr(context, "metadata") and context.metadata:
        return context.metadata.get("wallet_id")
    else:
        return "base"


async def assign_status_list_number(session: ProfileSession, wallet_id: str):
    """Get status list number."""

    try:
        registry = await StatusListReg.retrieve_by_id(session, wallet_id, for_update=True)
        if registry.list_count < 0:
            raise StatusListError("Status list registry has negative list count.")
    except StorageNotFoundError:
        registry = StatusListReg(id=wallet_id, list_count=0, new_with_id=True)

    list_number = registry.list_count
    registry.list_count += 1
    await registry.save(session)

    return str(list_number)


async def create_next_status_list(session: ProfileSession, definition: StatusListDef):
    """Create status list shards."""

    for i in range(math.ceil(definition.list_size / definition.shard_size)):
        shard = StatusListShard(
            definition_id=definition.id,
            list_number=definition.next_list_number,
            shard_number=str(i),
            shard_size=definition.shard_size,
            status_size=definition.status_size,
        )
        await shard.save(session, reason="Create new status list.")


async def generate_random_index(context: AdminRequestContext, definition_id: str):
    """Generate random index."""

    async with context.profile.transaction() as txn:
        # generate a random index
        definition = await StatusListDef.retrieve_by_id(
            txn, definition_id, for_update=True
        )
        random_index, shard_number, shard_index = definition.get_random_entry()

        # increment list index
        definition.list_index += 1
        if definition.list_index >= definition.list_size:
            definition.list_number = definition.next_list_number
            definition.list_index = 0
            definition.seed_list()

        # create a spare list
        if definition.list_number == definition.next_list_number:
            wallet_id = get_wallet_id(context)
            definition.next_list_number = await assign_status_list_number(txn, wallet_id)
            definition.add_list_number(definition.next_list_number)
            await create_next_status_list(txn, definition)

        # save and commit
        await definition.save(txn, reason="Increment list index.")
        await txn.commit()

        return random_index, shard_number, shard_index


async def assign_random_entry(context: AdminRequestContext, definition_id: str):
    """Assign a random status list entry."""

    random_index, shard_number, shard_index = await generate_random_index(
        context, definition_id
    )

    async with context.profile.transaction() as txn:
        definition = await StatusListDef.retrieve_by_id(txn, definition_id)

        tag_filter = {
            "definition_id": definition.id,
            "list_number": definition.list_number,
            "shard_number": str(shard_number),
        }
        # lock shard and assign an entry
        shard = await StatusListShard.retrieve_by_tag_filter(
            txn, tag_filter, for_update=True
        )

        # retun None if entry is assigned
        if not shard.mask_bits[shard_index]:
            LOGGER.error(
                (
                    f"Entry is already assigned at "
                    f"list={definition.list_number}, "
                    f"entry={definition.list_index}, "
                    f"shard={shard_number}, "
                    f"index={shard_index}"
                )
            )
            return None

        # mark entry as assigned
        mask_bits = shard.mask_bits
        mask_bits[shard_index] = False
        shard.mask_bits = mask_bits
        await shard.save(txn, reason="Assign a status entry")

        # commmit all changes
        await txn.commit()

        # return status list entry
        result = {
            "list_number": definition.list_number,
            "list_index": random_index,
            "status": shard.status_bits[
                shard_index : shard_index + definition.status_size
            ].to01(),
            "assigned": not shard.mask_bits[shard_index],
        }
        LOGGER.debug(f"Assigned status list entry: {result}")

        return result


async def assign_status_list_entry(context: AdminRequestContext, definition_id: str):
    """Assign available status list entry."""

    retries = 10
    for i in range(retries):
        if entry := await assign_random_entry(context, definition_id):
            break
        if i >= retries - 1:
            raise StatusListError(
                f"Error in obtaining status list entry after {retries} retries."
            )

    return entry


async def assign_status_entries(
    context: AdminRequestContext,
    supported_cred_id: str,
    credential_id: str,
):
    """Create a credential status."""

    status_list = []
    config = Config.from_settings(context.profile.settings)
    async with context.profile.session() as session:
        definitions = await StatusListDef.query(
            session, {"supported_cred_id": supported_cred_id}
        )
        if not definitions or len(definitions) == 0:
            return None

        for definition in definitions:
            wallet_id = get_wallet_id(context)
            entry = await assign_status_list_entry(context, definition.id)
            entry = SimpleNamespace(**entry)
            public_uri = config.public_uri.format(
                tenant_id=wallet_id,
                list_number=entry.list_number,
            )

            # construct status by status type
            if definition.list_type == "ietf":
                status = {"status_list": {"idx": entry.list_index, "uri": public_uri}}
            else:
                status = {
                    "id": f"{public_uri}#{entry.list_index}",
                    "type": "BitstringStatusListEntry",
                    "statusPurpose": definition.status_purpose,
                    "statusListIndex": entry.list_index,
                    "statusListCredential": public_uri,
                }
                if definition.status_purpose == "message":
                    status["statusSize"] = definition.status_size
                    status["statusMessage"] = definition.status_message

            status_list.append(status)

            # Create status list credential record
            status_list_cred = StatusListCred(
                definition_id=definition.id,
                credential_id=credential_id,
                list_number=entry.list_number,
                list_index=entry.list_index,
            )
            await status_list_cred.save(
                session, reason="Assign a new status list credential entry", event=False
            )

            # Emit event
            payload = status_list_cred.serialize()
            payload["state"] = "assigned"
            payload["status"] = entry.status
            await status_list_cred.emit_event(session, payload)

    if len(status_list) > 1:
        return status_list
    elif len(status_list) == 1:
        return status_list[0]


async def get_status_list_entry(
    session: ProfileSession, definition_id: str, credential_id: str
):
    """Get status list entry."""

    tag_filter = {
        "definition_id": definition_id,
        "credential_id": credential_id,
    }
    record = await StatusListCred.retrieve_by_tag_filter(session, tag_filter)
    list_number = record.list_number
    entry_index = record.list_index

    definition = await StatusListDef.retrieve_by_id(session, definition_id)
    shard_number = entry_index // definition.shard_size
    shard_index = entry_index % definition.shard_size
    tag_filter = {
        "definition_id": definition_id,
        "list_number": str(list_number),
        "shard_number": str(shard_number),
    }
    shard = await StatusListShard.retrieve_by_tag_filter(session, tag_filter)
    bit_index = shard_index * definition.status_size
    return {
        "list": definition.list_number,
        "index": entry_index,
        "status": shard.status_bits[
            bit_index : bit_index + definition.status_size
        ].to01(),
        "assigned": not shard.mask_bits[shard_index],
    }


async def update_status_list_entry(
    session: ProfileSession, definition_id: str, credential_id: str, bitstring: str
):
    """Update status list entry by list number and entry index."""

    tag_filter = {
        "definition_id": definition_id,
        "credential_id": credential_id,
    }
    record = await StatusListCred.retrieve_by_tag_filter(session, tag_filter)
    list_number = record.list_number
    entry_index = record.list_index

    definition = await StatusListDef.retrieve_by_id(session, definition_id)
    shard_number = entry_index // definition.shard_size
    shard_index = entry_index % definition.shard_size
    tag_filter = {
        "definition_id": definition_id,
        "list_number": str(list_number),
        "shard_number": str(shard_number),
    }
    shard = await StatusListShard.retrieve_by_tag_filter(
        session, tag_filter, for_update=True
    )
    bit_index = shard_index * definition.status_size
    status_bits = shard.status_bits
    status_bits[bit_index : bit_index + definition.status_size] = bitarray(bitstring)
    shard.status_bits = status_bits
    await shard.save(session, reason="Update status list entry.")

    shard.state = "updated"
    payload = shard.serialize()
    payload["credential_id"] = credential_id
    payload["list_index"] = entry_index
    payload["status"] = bitstring
    # Log and remove large bitstring data from payload before emitting event
    LOGGER.debug("Shard event payload: %s", payload)
    payload.pop("status_encoded", None)
    payload.pop("mask_encoded", None)
    # Emit event
    await shard.emit_event(session, payload)

    return {
        "list": definition.list_number,
        "index": entry_index,
        "status": shard.status_bits[
            bit_index : bit_index + definition.status_size
        ].to01(),
        "assigned": not shard.mask_bits[shard_index],
    }


async def get_status_list(
    context: AdminRequestContext, definition: StatusListDef, list_number: str
):
    """Compress status list."""

    config = Config.from_settings(context.profile.settings)
    wallet_id = get_wallet_id(context)

    async with context.profile.session() as session:
        tag_filter = {"definition_id": definition.id, "list_number": list_number}
        shards = await StatusListShard.query(session, tag_filter)
        shards = sorted(shards, key=lambda s: int(s.shard_number))

        status_bits = bitarray()
        for shard in shards:
            status_bits.extend(shard.status_bits)
        bit_bytes = b""
        if definition.list_type == "ietf":
            # IETF Token Status List uses little-endian bit numbering within each byte
            status_bits = bitarray(status_bits, endian="little")
            bit_bytes = status_bits.tobytes()
            bit_bytes = zlib.compress(bit_bytes, level=zlib.Z_BEST_COMPRESSION)
        elif definition.list_type == "w3c":
            # W3C Bitstring Status List uses big-endian bit numbering within each byte
            status_bits = bitarray(status_bits, endian="big")
            bit_bytes = status_bits.tobytes()
            bit_bytes = gzip.compress(bit_bytes)
        base64 = bytes_to_b64(bit_bytes, True)
        encoded_list = unpad(base64)

        public_uri = config.public_uri.format(
            tenant_id=wallet_id,
            list_number=list_number,
        )

        now = datetime.now(timezone.utc)
        validity_days = config.token_validity_days
        if validity_days is None:
            validity_days = (
                DEFAULT_CERTIFICATE_TOKEN_VALIDITY_DAYS
                if definition.signing_multikey
                else DEFAULT_DID_TOKEN_VALIDITY_DAYS
            )
        validUntil = now + timedelta(days=validity_days)
        unix_now = int(now.timestamp())
        unix_validUntil = int(validUntil.timestamp())
        ttl = 43200

        if definition.signing_multikey:
            issuer = definition.issuer_id
        else:
            issuer = definition.issuer_did

        payload = {
            "iss": issuer,
            "nbf": unix_now,
            "jti": f"urn:uuid:{list_number}",
            "sub": public_uri,
        }
        if definition.signing_multikey and not issuer:
            del payload["iss"]  # Token Status List §5.1 does not require iss

        if definition.list_type == "ietf":
            status_list = {
                **payload,
                "iat": unix_now,
                "exp": unix_validUntil,
                "ttl": ttl,
                "status_list": {
                    "bits": definition.status_size,
                    "lst": encoded_list,
                },
            }
        elif definition.list_type == "w3c":
            status_list = {
                **payload,
                "vc": {
                    "@context": ["https://www.w3.org/ns/credentials/v2"],
                    "id": public_uri,
                    "type": [
                        "VerifiableCredential",
                        "BitstringStatusListCredential",
                    ],
                    "issuer": issuer,
                    "validFrom": now.isoformat(),
                    "validUntil": validUntil.isoformat(),
                    "credentialSubject": {
                        "id": public_uri + "#list",
                        "type": "BitstringStatusList",
                        "statusPurpose": definition.status_purpose,
                        "encodedList": encoded_list,
                    },
                },
            }
            if definition.status_purpose == "message":
                status_list["vc"]["credentialSubject"]["statusSize"] = (
                    definition.status_size
                )
                status_list["vc"]["credentialSubject"]["statusMessage"] = (
                    definition.status_message
                )
        else:  # raw list
            status_list = {
                "definition_id": definition.id,
                "list_number": list_number,
                "list_size": definition.list_size,
                "status_purpose": definition.status_purpose,
                "status_message": definition.status_message,
                "status_size": definition.status_size,
                "encoded_list": encoded_list,
            }

        return status_list


def _expires_at(status_list: dict) -> datetime:
    """End of the status list's validity; now for a raw list, which has none."""
    if "exp" in status_list:
        return datetime.fromtimestamp(status_list["exp"], timezone.utc)
    if "vc" in status_list:
        return datetime.fromisoformat(status_list["vc"]["validUntil"])
    return datetime.now(timezone.utc)


async def _issuer_x5c(
    profile: Profile, multikey: str, purpose: str, expires_at: datetime
) -> List[str]:
    """x5c of the issuer certificate covering the status list's validity."""
    try:
        from x509_certs import X509Error, embedded_x5c, select_certificate
    except ModuleNotFoundError as err:
        if err.name != "x509_certs":
            raise
        raise StatusListSignerUnavailableError(
            "signing_multikey requires the certificate-signing extra"
        ) from err

    async with profile.session() as session:
        try:
            record = await select_certificate(session, multikey, purpose, expires_at)
        except X509Error as err:
            raise StatusListSignerUnavailableError(str(err)) from err
    return embedded_x5c(record)


async def sign_status_list(
    context: AdminRequestContext, definition: StatusListDef, status_list: dict
) -> StatusListToken:
    """Sign a status list in its definition's token format.

    With `signing_multikey` the token carries the issuer certificate chain;
    otherwise it is signed with the definition's DID.
    """
    profile = context.profile
    if definition.signing_multikey:
        purpose = definition.certificate_purpose
        if purpose is None:
            raise StatusListError(
                "certificate_purpose is required with signing_multikey."
            )
        key = {
            "verkey": multikey_to_verkey(definition.signing_multikey),
            "x5c": await _issuer_x5c(
                profile,
                definition.signing_multikey,
                purpose,
                _expires_at(status_list),
            ),
        }
    else:
        key = {
            "did": definition.issuer_did,
            "verification_method": definition.verification_method,
        }

    if definition.list_type == "ietf" and definition.token_format == "cwt":
        token = await cwt_sign(profile, status_list, **key)
        return StatusListToken(token, STATUSLIST_CWT_MEDIA_TYPE)

    is_ietf = definition.list_type == "ietf"
    headers = {"typ": "statuslist+jwt"} if is_ietf else {}
    token = await jwt_sign(profile, headers, status_list, **key)
    return StatusListToken(token, STATUSLIST_JWT_MEDIA_TYPE if is_ietf else None)


async def get_status_list_token(
    context: AdminRequestContext,
    list_number: str,
    definition: Optional[StatusListDef] = None,
) -> StatusListToken:
    """Sign a public status list. Raise HTTP 503 if no certificate can be used."""

    if definition is None:
        async with context.profile.session() as session:
            tag_filter = {"list_number": list_number}
            shards = await StatusListShard.query(session, tag_filter, limit=1)
            definition_id = shards[0].definition_id
            definition = await StatusListDef.retrieve_by_id(session, definition_id)

    status_list = await get_status_list(context, definition, list_number)
    try:
        return await sign_status_list(context, definition, status_list)
    except StatusListSignerUnavailableError as err:
        LOGGER.error("Cannot sign status list %s: %s", list_number, err)
        raise web.HTTPServiceUnavailable(reason="Status list signer unavailable") from err
