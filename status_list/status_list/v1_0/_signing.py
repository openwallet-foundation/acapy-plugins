"""Shared wallet key resolution for status list signers."""

from contextlib import asynccontextmanager
from typing import AsyncIterator

from acapy_agent.core.profile import Profile
from acapy_agent.resolver.did_resolver import DIDUrl
from acapy_agent.wallet.base import BaseWallet
from acapy_agent.wallet.jwt import (
    BaseVerificationKeyStrategy,
    did_lookup_name,
    nym_to_did,
)
from acapy_agent.wallet.key_type import KeyType


@asynccontextmanager
async def signing_key(
    profile: Profile,
    *,
    did: str | None,
    verification_method: str | None,
    verkey: str | None,
) -> AsyncIterator[tuple[BaseWallet, str, KeyType, str | None]]:
    """Yield the wallet, signing key, key type, and optional DID key ID."""
    if verkey is None:
        if verification_method is None:
            if did is None:
                raise ValueError("did or verification_method required.")
            did = nym_to_did(did)
            strategy = profile.inject(BaseVerificationKeyStrategy)
            verification_method = await strategy.get_verification_method_id_for_did(
                did, profile
            )
            if not verification_method:
                raise ValueError("Could not determine verification method from DID")
        else:
            did = DIDUrl.parse(verification_method).did
            if not did:
                raise ValueError("DID URL must be absolute")

    async with profile.session() as session:
        wallet = session.inject(BaseWallet)
        if verkey is not None:
            key_info = await wallet.get_signing_key(verkey)
            yield wallet, verkey, key_info.key_type, None
        else:
            assert did is not None
            did_info = await wallet.get_local_did(did_lookup_name(did))
            yield wallet, did_info.verkey, did_info.key_type, verification_method
