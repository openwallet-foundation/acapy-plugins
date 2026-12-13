"""JWT Methods."""

from typing import Any, Dict, List, Mapping, Optional

from acapy_agent.core.profile import Profile
from acapy_agent.wallet.jwt import dict_to_b64
from acapy_agent.wallet.key_type import ED25519, P256
from acapy_agent.wallet.util import bytes_to_b64

from ._signing import signing_key


async def jwt_sign(
    profile: Profile,
    headers: Dict[str, Any],
    payload: Mapping[str, Any],
    did: Optional[str] = None,
    verification_method: Optional[str] = None,
    *,
    verkey: Optional[str] = None,
    x5c: Optional[List[str]] = None,
) -> str:
    """Create a signed JWT given headers, payload, and a signing key.

    The key is *verkey* when given; otherwise it is resolved from *did* /
    *verification_method*. Only the DID path adds a ``kid`` header; *x5c*
    adds an ``x5c`` header.
    """
    async with signing_key(
        profile, did=did, verification_method=verification_method, verkey=verkey
    ) as (wallet, signing_verkey, key_type, key_id):
        encoded_payload = dict_to_b64(payload)
        if not headers.get("typ", None):
            headers["typ"] = "JWT"
        if x5c:
            headers = {**headers, "x5c": x5c}
        elif key_id is not None:
            headers = {**headers, "kid": key_id}

        if key_type == ED25519:
            headers["alg"] = "EdDSA"
        elif key_type == P256:
            headers["alg"] = "ES256"
        else:
            raise ValueError("Unable to determine JWT signing alg")

        encoded_headers = dict_to_b64(headers)
        sig_bytes = await wallet.sign_message(
            f"{encoded_headers}.{encoded_payload}".encode(), signing_verkey
        )

    sig = bytes_to_b64(sig_bytes, urlsafe=True, pad=False)
    return f"{encoded_headers}.{encoded_payload}.{sig}"
