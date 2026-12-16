"""Tests for PKCS11Signer and its reconnecting session, with python-pkcs11 mocked."""

import asyncio
import hashlib
import logging
from threading import Event, current_thread, main_thread
from unittest.mock import DEFAULT, MagicMock, patch

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from pkcs11 import Attribute, Mechanism, MechanismFlag, ObjectClass
from pkcs11.exceptions import (
    DeviceError,
    KeyHandleInvalid,
    MultipleObjectsReturned,
    NoSuchKey,
    ObjectHandleInvalid,
    OperationActive,
    PKCS11Error,
    PinIncorrect,
    UserAlreadyLoggedIn,
)

from acapy_agent.wallet.error import WalletError
from acapy_agent.wallet.key_type import ED25519, P256
from acapy_agent.wallet.util import b58_to_bytes

from pkcs11_signer.config import Pkcs11Config
from pkcs11_signer.signer import PKCS11Signer, _sec1_compress, _unwrap_ec_point

SIGNATURE = b"\x11" * 64


def _mock_token(slot_id: int = 0) -> MagicMock:
    token = MagicMock(label="test-token")
    token.slot.slot_id = slot_id
    token.slot.get_token.return_value = token
    token.open.side_effect = lambda **_: MagicMock()
    return token


def _make_signer(tokens=None, **kwargs) -> PKCS11Signer:
    with patch("pkcs11_signer.connection.pkcs11") as pkcs11_mod:
        pkcs11_mod.lib.return_value.get_tokens.return_value = (
            [_mock_token()] if tokens is None else tokens
        )
        return PKCS11Signer("/fake/lib.so", "test-token", "1234", **kwargs)


def _library(signer: PKCS11Signer) -> MagicMock:
    return signer.connection._lib


async def _wait_for_reconnect(signer: PKCS11Signer) -> None:
    async with asyncio.timeout(2):
        while (task := signer.connection._reconnect_task) is None:
            await asyncio.sleep(0.01)
        await task


def _ec_point_der() -> bytes:
    """A real P-256 public point, DER-wrapped as PKCS#11 returns CKA_EC_POINT."""
    point = (
        ec.generate_private_key(ec.SECP256R1())
        .public_key()
        .public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
    )
    return bytes([0x04, len(point)]) + point


# ---- EC point encoding


def test_sec1_compress_uses_y_parity():
    x = b"\x01" * 32
    assert _sec1_compress(b"\x04" + x + b"\x02" * 32) == b"\x02" + x
    assert _sec1_compress(b"\x04" + x + b"\x02" * 31 + b"\x03") == b"\x03" + x
    compressed = b"\x02" + x
    assert _sec1_compress(compressed) is compressed


@pytest.mark.parametrize(
    ("decode", "data", "message"),
    [
        (_sec1_compress, b"\x05" + b"\x00" * 32, "bad prefix/length"),
        (_sec1_compress, b"\x02", "bad prefix/length"),
        (_sec1_compress, b"\x04", "bad prefix/length"),
        (_unwrap_ec_point, b"\x30\x03abc", "not a DER OCTET STRING"),
        (_unwrap_ec_point, b"\x04\x05abc", "unexpected DER length"),
    ],
)
def test_ec_point_decoding_rejects_malformed_input(decode, data, message):
    with pytest.raises(WalletError, match=message):
        decode(data)


# ---- Startup


def test_from_config_opens_the_configured_slot_without_querying_others():
    tokens = [_mock_token(slot_id=1), _mock_token(slot_id=3)]
    tokens[0].slot.get_token.side_effect = DeviceError()
    cfg = Pkcs11Config(
        provider="hsm-a",
        library_path="/x",
        token_name="test-token",
        pin="the-pin",
        slot=3,
        key_cache_size=7,
    )
    with patch("pkcs11_signer.connection.pkcs11") as pkcs11_mod:
        library = pkcs11_mod.lib.return_value
        library.get_slots.return_value = [token.slot for token in tokens]
        # As the binding's get_tokens() does when any slot fails.
        library.get_tokens.side_effect = DeviceError()
        signer = PKCS11Signer.from_config(cfg)

    pkcs11_mod.lib.assert_called_once_with("/x")
    tokens[0].slot.get_token.assert_not_called()
    tokens[1].open.assert_called_once_with(user_pin="the-pin", rw=True)
    assert signer.connection._session is not None
    assert signer.connection.state == "connected"
    assert signer._provider_name == "hsm-a"
    assert signer._key_cache_size == 7


def test_init_reuses_existing_token_login():
    token = _mock_token()
    token.open.side_effect = [UserAlreadyLoggedIn(), MagicMock()]
    signer = _make_signer([token])

    assert [call.kwargs for call in token.open.call_args_list] == [
        {"user_pin": "1234", "rw": True},
        {"rw": True},
    ]
    assert signer.connection.state == "connected"


def test_init_with_ambiguous_token_fails():
    with pytest.raises(WalletError, match="matched 2 tokens"):
        _make_signer([_mock_token(slot_id=1), _mock_token(slot_id=3)])


# ---- Signer operations


async def test_generate_keypair_creates_a_non_extractable_signing_only_key():
    signer = _make_signer()
    session = signer.connection._session
    session.get_key.side_effect = NoSuchKey()
    public_key = MagicMock()
    public_key.__getitem__.return_value = _ec_point_der()
    session.generate_keypair.return_value = (public_key, MagicMock())

    raw = b58_to_bytes(await signer.generate_keypair("k", P256))

    assert len(raw) == 33 and raw[0] in (2, 3)
    kwargs = session.generate_keypair.call_args.kwargs
    assert kwargs["capabilities"] == MechanismFlag.SIGN | MechanismFlag.VERIFY
    assert kwargs["private_template"] == {
        Attribute.SENSITIVE: True,
        Attribute.EXTRACTABLE: False,
    }


async def test_generation_is_audited_before_reading_the_public_point(caplog):
    signer = _make_signer()
    session = signer.connection._session
    session.get_key.side_effect = NoSuchKey()
    public_key = MagicMock()
    public_key.__getitem__.side_effect = DeviceError()
    session.generate_keypair.return_value = (public_key, MagicMock())
    caplog.set_level(logging.INFO, logger="pkcs11_signer.audit")

    with pytest.raises(WalletError, match="PKCS11 generate_keypair: DeviceError"):
        await signer.generate_keypair("k", P256)
    await _wait_for_reconnect(signer)

    audit = [r for r in caplog.records if r.name == "pkcs11_signer.audit"]
    assert [(r.event, r.key_ref) for r in audit] == [("generate_keypair", "k")]
    assert audit[0].getMessage() == (
        "pkcs11_signer generate_keypair provider='pkcs11' key_ref='k' key_type='p256'"
    )


async def test_generate_keypair_rejects_duplicate_label():
    signer = _make_signer()
    with pytest.raises(WalletError, match="already exists"):
        await signer.generate_keypair("dupe", P256)
    signer.connection._session.generate_keypair.assert_not_called()


@pytest.mark.parametrize("op", ["generate_keypair", "get_public_key", "sign"])
async def test_rejects_unsupported_key_type(op):
    args = ("k", b"m", ED25519) if op == "sign" else ("k", ED25519)
    with pytest.raises(WalletError, match="unsupported key_type"):
        await getattr(_make_signer(), op)(*args)


async def test_sign_rejects_multi_message():
    with pytest.raises(WalletError, match="multi-message"):
        await _make_signer().sign("k", [b"a", b"b"], P256)


async def test_sign_signs_and_audits_the_sha256_digest(caplog):
    signer = _make_signer()
    key = signer.connection._session.get_key.return_value
    key.sign.return_value = SIGNATURE
    caplog.set_level(logging.INFO, logger="pkcs11_signer.audit")

    assert await signer.sign("k", b"hello", P256) == SIGNATURE

    digest = hashlib.sha256(b"hello").digest()
    key.sign.assert_called_once_with(digest, mechanism=Mechanism.ECDSA)
    (audit,) = [r for r in caplog.records if r.name == "pkcs11_signer.audit"]
    assert audit.message_digest == digest.hex()
    assert audit.getMessage() == (
        "pkcs11_signer sign provider='pkcs11' key_ref='k' key_type='p256' "
        f"message_digest={digest.hex()!r}"
    )


@pytest.mark.parametrize(
    ("error", "message"),
    [
        (NoSuchKey(), "no key on token"),
        (MultipleObjectsReturned(), "'k' is ambiguous"),
        (OperationActive(), "PKCS11 sign: OperationActive"),
    ],
)
async def test_key_error_keeps_session_and_connection(error, message):
    signer = _make_signer()
    signer._sign_digest_sync = MagicMock(side_effect=error)

    with pytest.raises(WalletError, match=message):
        await signer.sign("k", b"message", P256)

    assert signer.connection._session is not None
    assert not signer.connection._lease.locked()
    assert signer.connection._reconnect_task is None


async def test_ambiguous_key_search_ends_in_the_worker():
    signer = _make_signer()
    ended_on = []

    class Search:
        def __del__(self):
            ended_on.append(current_thread())

    def get_key(**_kwargs):
        # Held by this frame, like python-pkcs11's unfinished search iterator.
        search = Search()
        raise MultipleObjectsReturned()

    signer.connection._session.get_key.side_effect = get_key

    with pytest.raises(WalletError, match="is ambiguous"):
        await signer.sign("k", b"message", P256)

    assert ended_on and ended_on[0] is not main_thread()


async def test_sign_reuses_the_cached_key():
    signer = _make_signer()
    session = signer.connection._session
    session.get_key.return_value.sign.return_value = SIGNATURE

    for _ in range(3):
        assert await signer.sign("k", b"message", P256) == SIGNATURE

    session.get_key.assert_called_once_with(
        object_class=ObjectClass.PRIVATE_KEY, label="k"
    )
    assert session.get_key.return_value.sign.call_count == 3


async def test_get_public_key_reuses_the_cached_key():
    signer = _make_signer()
    session = signer.connection._session
    point = _ec_point_der()
    session.get_key.return_value.__getitem__.return_value = point

    first = await signer.get_public_key("k", P256)
    assert await signer.get_public_key("k", P256) == first

    session.get_key.assert_called_once_with(
        object_class=ObjectClass.PUBLIC_KEY, label="k"
    )


@pytest.mark.parametrize(
    ("cache_size", "key_refs", "lookups"),
    [(2, "abacab", "abcb"), (0, "aa", "aa")],
)
async def test_key_cache_evicts_the_least_recently_used_key(
    cache_size, key_refs, lookups
):
    signer = _make_signer(key_cache_size=cache_size)
    session = signer.connection._session
    session.get_key.return_value.sign.return_value = SIGNATURE

    for key_ref in key_refs:
        assert await signer.sign(key_ref, b"message", P256) == SIGNATURE

    labels = [c.kwargs["label"] for c in session.get_key.call_args_list]
    assert "".join(labels) == lookups


@pytest.mark.parametrize("stale_error", [KeyHandleInvalid, ObjectHandleInvalid])
async def test_removed_key_is_not_replaced_by_a_same_label_key(stale_error):
    signer = _make_signer()
    session = signer.connection._session
    original, replacement = MagicMock(), MagicMock()
    original.sign.side_effect = [SIGNATURE, stale_error()]
    session.get_key.side_effect = [original, replacement]

    assert await signer.sign("k", b"one", P256) == SIGNATURE
    with pytest.raises(WalletError, match="'k' was removed from the token"):
        await signer.sign("k", b"two", P256)
    # As a reconnect would: a new session with an empty key cache.
    new_session = MagicMock()
    signer.connection._set_session(new_session)
    with pytest.raises(WalletError, match="'k' was removed from the token"):
        await signer.sign("k", b"three", P256)

    assert session.get_key.call_count == 1
    new_session.get_key.assert_not_called()
    replacement.sign.assert_not_called()


async def test_cancelled_sign_keeps_session_until_worker_finishes():
    signer = _make_signer()
    first_started, release_first, second_started = Event(), Event(), Event()

    def sign_sync(_session, key_ref, *_args):
        if key_ref == "first":
            first_started.set()
            release_first.wait(5)
        else:
            second_started.set()
        return SIGNATURE

    signer._sign_digest_sync = MagicMock(side_effect=sign_sync)
    first = asyncio.create_task(signer.sign("first", b"x", P256))
    assert await asyncio.to_thread(first_started.wait, 2)
    first.cancel()
    with pytest.raises(asyncio.CancelledError):
        await first
    second = asyncio.create_task(signer.sign("second", b"y", P256))
    await asyncio.sleep(0.05)

    assert not second_started.is_set()
    release_first.set()
    assert await second == SIGNATURE


@pytest.mark.parametrize("op", ["generate_keypair", "sign"])
async def test_cancelled_call_is_still_audited(op, caplog):
    signer = _make_signer()
    session = signer.connection._session
    started, release = Event(), Event()

    def block(*_args, **_kwargs):
        started.set()
        release.wait(5)
        return DEFAULT

    if op == "generate_keypair":
        session.get_key.side_effect = NoSuchKey()
        public_key = MagicMock()
        public_key.__getitem__.return_value = _ec_point_der()
        token_call = session.generate_keypair
        token_call.return_value = (public_key, MagicMock())
        args = ("k", P256)
    else:
        token_call = session.get_key.return_value.sign
        token_call.return_value = SIGNATURE
        args = ("k", b"message", P256)
    token_call.side_effect = block
    caplog.set_level(logging.INFO, logger="pkcs11_signer.audit")

    task = asyncio.create_task(getattr(signer, op)(*args))
    assert await asyncio.to_thread(started.wait, 2)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    release.set()
    async with asyncio.timeout(2):
        while signer.connection._lease.locked():
            await asyncio.sleep(0.01)

    audit = [r for r in caplog.records if r.name == "pkcs11_signer.audit"]
    assert [r.event for r in audit] == [op]


# ---- Reconnect


async def test_sign_reconnects_and_retries_once():
    signer = _make_signer()
    old_session = signer.connection._session
    not_initialized = PKCS11Error(
        "Initialisation error (not initialized). Should never see this."
    )
    signer._sign_digest_sync = MagicMock(side_effect=[not_initialized, SIGNATURE])

    assert await signer.sign("k", b"message", P256) == SIGNATURE

    first, second = signer._sign_digest_sync.call_args_list
    assert first.args[0] is old_session and second.args[0] is not old_session
    _library(signer).reinitialize.assert_called_once_with()
    old_session.close.assert_not_called()


async def test_get_public_key_reconnects_and_retries_once():
    signer = _make_signer()
    signer._read_public_point_sync = MagicMock(
        side_effect=[DeviceError(), _ec_point_der()]
    )

    assert len(b58_to_bytes(await signer.get_public_key("k", P256))) == 33
    assert signer._read_public_point_sync.call_count == 2


async def test_generate_keypair_does_not_retry_connection_error():
    signer = _make_signer()
    signer._create_keypair_sync = MagicMock(side_effect=DeviceError())

    with pytest.raises(WalletError, match="PKCS11 generate_keypair"):
        await signer.generate_keypair("k", P256)

    assert signer._create_keypair_sync.call_count == 1
    await _wait_for_reconnect(signer)


async def test_sign_retries_only_once_but_still_reconnects():
    signer = _make_signer()
    signer._sign_digest_sync = MagicMock(side_effect=DeviceError())

    with pytest.raises(WalletError, match="PKCS11 sign"):
        await signer.sign("k", b"message", P256)
    await _wait_for_reconnect(signer)

    assert signer._sign_digest_sync.call_count == 2
    assert _library(signer).reinitialize.call_count == 2
    assert signer.connection.state == "connected"


async def test_cancelled_sign_that_loses_connection_still_reconnects():
    signer = _make_signer()
    started, release = Event(), Event()

    def sign_sync(*_args):
        started.set()
        release.wait(5)
        raise DeviceError()

    signer._sign_digest_sync = MagicMock(side_effect=sign_sync)
    task = asyncio.create_task(signer.sign("k", b"message", P256))
    assert await asyncio.to_thread(started.wait, 2)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    release.set()
    await _wait_for_reconnect(signer)

    _library(signer).reinitialize.assert_called_once_with()
    assert signer.connection.state == "connected"


async def test_reconnect_clears_the_key_cache():
    signer = _make_signer()
    old_key = signer.connection._session.get_key.return_value
    old_key.sign.side_effect = [SIGNATURE, DeviceError()]
    new_session = MagicMock()
    new_session.get_key.return_value.sign.return_value = SIGNATURE
    _library(signer).get_tokens.return_value[0].open.side_effect = lambda **_: new_session

    assert await signer.sign("k", b"one", P256) == SIGNATURE
    assert await signer.sign("k", b"two", P256) == SIGNATURE

    new_session.get_key.assert_called_once_with(
        object_class=ObjectClass.PRIVATE_KEY, label="k"
    )
    assert signer.connection.key_cache == {
        (ObjectClass.PRIVATE_KEY, "k"): new_session.get_key.return_value
    }


async def test_queued_signs_fail_fast_while_the_session_reconnects():
    signer = _make_signer()
    failing, release_failure, release_reconnect = Event(), Event(), Event()
    attempts = []

    def sign_sync(_session, key_ref, *_args):
        attempts.append(key_ref)
        if attempts == ["first"]:
            failing.set()
            release_failure.wait(5)
            raise DeviceError()
        return SIGNATURE

    signer._sign_digest_sync = MagicMock(side_effect=sign_sync)
    _library(signer).reinitialize.side_effect = lambda: release_reconnect.wait(5)
    first = asyncio.create_task(signer.sign("first", b"x", P256))
    assert await asyncio.to_thread(failing.wait, 2)
    queued = [
        asyncio.create_task(signer.sign(f"queued-{i}", b"y", P256)) for i in range(3)
    ]
    await asyncio.sleep(0.05)
    assert not any(task.done() for task in queued)
    release_failure.set()

    for task in queued:
        with pytest.raises(WalletError, match="is disconnected"):
            await task
    release_reconnect.set()

    assert await first == SIGNATURE
    assert attempts == ["first", "first"]


async def test_wrong_pin_during_reconnect_fails_permanently_without_relogin():
    signer = _make_signer()
    token = _library(signer).get_tokens.return_value[0]
    token.open.reset_mock()
    token.open.side_effect = PinIncorrect()
    signer._sign_digest_sync = MagicMock(side_effect=DeviceError())

    with pytest.raises(WalletError, match="reconnect failed: PinIncorrect"):
        await signer.sign("k", b"message", P256)
    with pytest.raises(WalletError, match="signer failed: PinIncorrect"):
        await signer.sign("k", b"message", P256)

    assert signer.connection.state == "failed"
    token.open.assert_called_once_with(user_pin="1234", rw=True)


async def test_unavailable_at_startup_reconnects_with_backoff():
    signer = _make_signer(tokens=[])
    library = _library(signer)
    assert signer.connection.state == "disconnected"
    library.get_tokens.return_value = [_mock_token()]
    library.reinitialize.side_effect = [DeviceError(), None]

    with patch("pkcs11_signer.connection._INITIAL_RECONNECT_DELAY", 0.01):
        signer.connection.start_reconnect_loop()
        await _wait_for_reconnect(signer)

    assert signer.connection.state == "connected"
    assert signer.connection.last_error is None
    assert library.reinitialize.call_count == 2
