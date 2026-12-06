"""PKCS#11 signer (P-256 only)."""

import hashlib
import logging
from typing import Any, Callable, List, Optional, TypeVar, Union

from pkcs11 import (
    Attribute,
    KeyType as P11KeyType,
    Mechanism,
    MechanismFlag,
    ObjectClass,
)
from pkcs11.exceptions import (
    KeyHandleInvalid,
    MultipleObjectsReturned,
    NoSuchKey,
    ObjectHandleInvalid,
    PKCS11Error,
)
from pkcs11.util.ec import encode_named_curve_parameters

from acapy_agent.wallet.error import WalletError
from acapy_agent.wallet.key_type import P256, KeyType
from acapy_agent.wallet.util import bytes_to_b58

from .config import DEFAULT_KEY_CACHE_SIZE, DEFAULT_PROVIDER, Pkcs11Config
from .connection import PKCS11Connection, SignerError, describe_error

AUDIT = logging.getLogger("pkcs11_signer.audit")
_T = TypeVar("_T")

_OCTET_STRING_TAG = 0x04
_CURVE_OID_BY_KEY_TYPE = {P256: "secp256r1"}


class PKCS11Signer:
    """Signer backed by a reconnecting PKCS#11 session."""

    def __init__(
        self,
        lib_path: str,
        token_label: str,
        pin: str,
        slot: Optional[int] = None,
        provider_name: str = DEFAULT_PROVIDER,
        key_cache_size: int = DEFAULT_KEY_CACHE_SIZE,
    ) -> None:
        self._provider_name = provider_name
        self._key_cache_size = key_cache_size
        # Cached objects later found removed, by (object class, label). Kept across
        # reconnects so a same-label replacement isn't used before a restart.
        self._removed_keys: set[tuple[ObjectClass, str]] = set()
        self.connection = PKCS11Connection(lib_path, token_label, pin, slot)

    @classmethod
    def from_config(cls, cfg: Pkcs11Config) -> "PKCS11Signer":
        """Instantiate from a resolved `Pkcs11Config`."""
        return cls(
            lib_path=cfg.library_path,
            token_label=cfg.token_name,
            pin=cfg.pin,
            slot=cfg.slot,
            provider_name=cfg.provider,
            key_cache_size=cfg.key_cache_size,
        )

    async def generate_keypair(self, key_ref: str, key_type: KeyType) -> str:
        self._check_key_type(key_type)
        der = await self._run(
            "generate_keypair", key_ref, self._create_keypair_sync, key_type, retry=False
        )
        return _der_point_to_verkey(der)

    async def get_public_key(self, key_ref: str, key_type: KeyType) -> str:
        self._check_key_type(key_type)
        der = await self._run(
            "get_public_key", key_ref, self._read_public_point_sync, retry=True
        )
        return _der_point_to_verkey(der)

    async def sign(
        self, key_ref: str, message: Union[List[bytes], bytes], key_type: KeyType
    ) -> bytes:
        self._check_key_type(key_type)
        # ACA-Py sends a list only for BBS+, which needs a BLS key, not P-256.
        if not isinstance(message, bytes):
            raise WalletError("PKCS11Signer: multi-message signing is not supported")
        digest = hashlib.sha256(message).digest()
        signature = await self._run(
            "sign", key_ref, self._sign_digest_sync, digest, key_type, retry=True
        )
        return bytes(signature)

    async def _run(
        self,
        op: str,
        key_ref: str,
        func: Callable[..., _T],
        *args: Any,
        retry: bool,
    ) -> _T:
        try:
            return await self.connection.run(func, key_ref, *args, retry=retry)
        except NoSuchKey as err:
            raise SignerError(
                f"PKCS11 {op}: no key on token with label {key_ref!r}"
            ) from err
        except MultipleObjectsReturned as err:
            raise SignerError(
                f"PKCS11 {op}: key_ref {key_ref!r} is ambiguous on the token"
            ) from err
        except PKCS11Error as err:
            raise SignerError(f"PKCS11 {op}: {describe_error(err)}") from err

    def _audit(self, event: str, key_ref: str, key_type: KeyType, **extra) -> None:
        # Called in the worker thread, so a cancelled caller can't skip the record.
        fields = {
            "provider": self._provider_name,
            "key_ref": key_ref,
            "key_type": key_type.key_type,
            **extra,
        }
        # Fields go in the message too: ACA-Py's default log format drops `extra`.
        AUDIT.info(
            "pkcs11_signer %s %s",
            event,
            " ".join(f"{name}={value!r}" for name, value in fields.items()),
            extra={"event": event, **fields},
        )

    def _check_key_type(self, key_type: KeyType) -> None:
        if key_type not in _CURVE_OID_BY_KEY_TYPE:
            raise WalletError(f"PKCS11Signer: unsupported key_type {key_type}")

    # ---- Blocking helpers (run inside asyncio.to_thread) ----

    def _create_keypair_sync(self, session, key_ref: str, key_type: KeyType) -> bytes:
        try:
            _get_key(session, ObjectClass.PRIVATE_KEY, key_ref)
        except NoSuchKey:
            pass
        else:
            raise WalletError(
                f"PKCS11Signer: key_ref {key_ref!r} already exists on the token"
            )
        ec_params = encode_named_curve_parameters(_CURVE_OID_BY_KEY_TYPE[key_type])
        public_key, _ = session.generate_keypair(
            P11KeyType.EC,
            label=key_ref,
            store=True,
            # The binding's EC default also sets CKA_DERIVE.
            capabilities=MechanismFlag.SIGN | MechanismFlag.VERIFY,
            mechanism=Mechanism.EC_KEY_PAIR_GEN,
            public_template={Attribute.EC_PARAMS: ec_params},
            private_template={Attribute.SENSITIVE: True, Attribute.EXTRACTABLE: False},
        )
        # Audit before reading the point: the key exists even if that read fails.
        self._audit("generate_keypair", key_ref, key_type)
        return bytes(public_key[Attribute.EC_POINT])

    def _read_public_point_sync(self, session, key_ref: str) -> bytes:
        return self._with_key(
            session,
            ObjectClass.PUBLIC_KEY,
            key_ref,
            lambda pub: bytes(pub[Attribute.EC_POINT]),
        )

    def _sign_digest_sync(
        self, session, key_ref: str, digest: bytes, key_type: KeyType
    ) -> bytes:
        signature = self._with_key(
            session,
            ObjectClass.PRIVATE_KEY,
            key_ref,
            lambda priv: priv.sign(digest, mechanism=Mechanism.ECDSA),
        )
        self._audit("sign", key_ref, key_type, message_digest=digest.hex())
        return signature

    def _with_key(self, session, object_class: ObjectClass, key_ref: str, use):
        """Call `use(key)` with the cached key, or one looked up and then cached."""
        cache = self.connection.key_cache
        cache_key = (object_class, key_ref)
        if cache_key in cache:
            cache.move_to_end(cache_key)
            try:
                return use(cache[cache_key])
            except (KeyHandleInvalid, ObjectHandleInvalid):
                # Per PKCS#11 a session's handle stays valid while its object exists
                # and is accessible, so a search by this label could only find
                # a different key.
                del cache[cache_key]
                self._removed_keys.add(cache_key)
        if cache_key in self._removed_keys:
            raise SignerError(f"PKCS11: key {key_ref!r} was removed from the token")
        key = _get_key(session, object_class, key_ref)
        result = use(key)
        cache[cache_key] = key
        if len(cache) > self._key_cache_size:
            cache.popitem(last=False)
        return result


def _get_key(session, object_class: ObjectClass, key_ref: str):
    """`session.get_key` for the label `key_ref`, ending an ambiguous search here."""
    try:
        return session.get_key(object_class=object_class, label=key_ref)
    except MultipleObjectsReturned:
        pass
    # The original traceback keeps python-pkcs11's unfinished search, and the
    # session's operation lock, alive; leaving the handler drops it in this thread.
    raise MultipleObjectsReturned(f"More than one object labelled {key_ref!r}")


def _unwrap_ec_point(der: bytes) -> bytes:
    """DER OCTET STRING → raw SEC1 point (short-form length only)."""
    if len(der) < 2 or der[0] != _OCTET_STRING_TAG:
        raise SignerError("PKCS11 EC_POINT: not a DER OCTET STRING")
    length = der[1]
    if length & 0x80 or length != len(der) - 2:
        raise SignerError("PKCS11 EC_POINT: unexpected DER length encoding")
    return der[2:]


def _sec1_compress(point: bytes) -> bytes:
    """Compress a P-256 SEC1 point after checking its prefix and length."""
    if len(point) == 33 and point[0] in (0x02, 0x03):
        return point
    if len(point) != 65 or point[0] != 0x04:
        raise SignerError("PKCS11 EC_POINT: bad prefix/length for P-256")
    return bytes([0x02 | (point[-1] & 1)]) + point[1:33]


def _der_point_to_verkey(der: bytes) -> str:
    """PKCS#11 DER-wrapped EC point → base58(SEC1-compressed) verkey string."""
    return bytes_to_b58(_sec1_compress(_unwrap_ec_point(der)))
