"""PKCS#11 session that reconnects after the HSM connection is lost.

Calls run one at a time on a single session: python-pkcs11 initializes the
library with C_Initialize(NULL), which promises PKCS#11 no simultaneous calls.

States: `connected`; `disconnected` while a background loop reconnects with
backoff; `failed` after a reconnect hits a non-connection error such as a wrong
PIN, so no further login is attempted.
"""

import asyncio
import logging
from collections import OrderedDict
from typing import Any, Callable, Optional, TypeVar

import pkcs11
from pkcs11.exceptions import (
    DeviceError,
    DeviceRemoved,
    GeneralError,
    NoSuchToken,
    PKCS11Error,
    SessionClosed,
    SessionHandleInvalid,
    TokenNotPresent,
    TokenNotRecognised,
    UserAlreadyLoggedIn,
    UserNotLoggedIn,
)

from acapy_agent.wallet.error import WalletError

LOGGER = logging.getLogger(__name__)
_T = TypeVar("_T")

_INITIAL_RECONNECT_DELAY = 1
_MAX_RECONNECT_DELAY = 30

_CONNECTION_ERRORS = (
    DeviceError,
    DeviceRemoved,
    GeneralError,
    NoSuchToken,
    SessionClosed,
    SessionHandleInvalid,
    TokenNotPresent,
    TokenNotRecognised,
    UserNotLoggedIn,
)


class SignerError(WalletError):
    """A PKCS#11 backend failure exposed as an ACA-Py wallet error."""


def _is_connection_error(err: Optional[BaseException]) -> bool:
    # python-pkcs11 raises a bare PKCS11Error for CKR_CRYPTOKI_NOT_INITIALIZED.
    return isinstance(err, _CONNECTION_ERRORS) or (
        type(err) is PKCS11Error and "(not initialized)" in str(err)
    )


def describe_error(err: BaseException) -> str:
    """Exception class and message, or the class alone when there is no message."""
    return f"{type(err).__name__}: {err}" if str(err) else type(err).__name__


class PKCS11Connection:
    """Lend the token session to one worker thread at a time; reconnect when it fails."""

    def __init__(
        self,
        lib_path: str,
        token_label: str,
        pin: str,
        slot: Optional[int],
    ) -> None:
        self._lib_path = lib_path
        self._token_label = token_label
        self._pin = pin
        self._slot = slot
        self._lib: Any = None
        self._session: Any = None
        # FIFO: each release wakes only the next queued call.
        self._lease = asyncio.Lock()
        # Token objects found on the current session, keyed by (object class, label).
        self.key_cache: OrderedDict[tuple[Any, str], Any] = OrderedDict()
        self._attempts = 0
        self._changed = asyncio.Event()
        self._reconnect_task: Optional[asyncio.Task[None]] = None
        self.state = "connected"
        self.last_error: Optional[str] = None
        try:
            self._lib = pkcs11.lib(lib_path)
            self._set_session(self._open_session())
        except PKCS11Error as err:
            if not _is_connection_error(err):
                raise
            self._disconnect(err)

    def start_reconnect_loop(self) -> None:
        """Reconnect in the background while disconnected."""
        running = self._reconnect_task and not self._reconnect_task.done()
        if self.state == "disconnected" and not running:
            self._reconnect_task = asyncio.create_task(self._reconnect_loop())

    async def run(self, func: Callable[..., _T], *args: Any, retry: bool) -> _T:
        """Call `func(session, *args)` in a worker thread.

        With `retry`, a connection error waits for the next reconnect attempt
        and, if it succeeds, calls `func` once more.
        """
        try:
            return await self._run_once(func, *args)
        except PKCS11Error as err:
            if not (retry and _is_connection_error(err)):
                raise
        attempts = self._attempts
        await self._wait(lambda: self._attempts > attempts)
        if self.state != "connected":
            raise SignerError(f"PKCS11 reconnect failed: {self.last_error}")
        return await self._run_once(func, *args)

    async def _run_once(self, func: Callable[..., _T], *args: Any) -> _T:
        await self._lease.acquire()
        if self.state != "connected":
            # Pass the lease on so the calls queued behind this one fail fast too.
            self._lease.release()
            if self.state == "failed":
                raise SignerError(f"PKCS11 signer failed: {self.last_error}")
            raise SignerError("PKCS11 signer is disconnected")
        work = asyncio.create_task(asyncio.to_thread(func, self._session, *args))
        # A thread can't be interrupted, so keep the session leased until it returns.
        work.add_done_callback(self._release)
        return await asyncio.shield(work)

    def _release(self, work: "asyncio.Task[Any]") -> None:
        self._lease.release()
        err = None if work.cancelled() else work.exception()
        if _is_connection_error(err):
            self._disconnect(err)
            self.start_reconnect_loop()

    def _set_session(self, session: Any) -> None:
        # Cached objects belong to the session, and C_Finalize invalidates handles.
        self._session = session
        self.key_cache.clear()

    def _disconnect(self, err: BaseException) -> None:
        self.state = "disconnected"
        self.last_error = describe_error(err)
        # Dropped, not closed: closing the logged-in session logs it out.
        self._set_session(None)
        LOGGER.error(
            "pkcs11_signer: token %r unavailable: %s", self._token_label, self.last_error
        )

    async def _reconnect_loop(self) -> None:
        delay = _INITIAL_RECONNECT_DELAY
        while True:
            await self._reconnect_once()
            self._attempts += 1
            self._notify()
            if self.state != "disconnected":
                return
            LOGGER.debug("pkcs11_signer: reconnect failed: %s", self.last_error)
            await asyncio.sleep(delay)
            delay = min(delay * 2, _MAX_RECONNECT_DELAY)

    async def _reconnect_once(self) -> None:
        # No call is in flight: the session was released before the disconnect, so
        # C_Finalize can't race a call on the same library.
        try:
            session = await asyncio.to_thread(self._reinitialize_and_open)
        except Exception as err:
            self.last_error = describe_error(err)
            if not _is_connection_error(err):
                self.state = "failed"
                LOGGER.error("pkcs11_signer: reconnect stopped: %s", self.last_error)
            return
        self._set_session(session)
        self.state = "connected"
        self.last_error = None
        LOGGER.info("pkcs11_signer: reconnected to token %r", self._token_label)

    def _reinitialize_and_open(self) -> Any:
        if self._lib is None:
            self._lib = pkcs11.lib(self._lib_path)
        self._lib.reinitialize()
        return self._open_session()

    def _open_session(self) -> Any:
        if self._slot is None:
            tokens = list(self._lib.get_tokens(token_label=self._token_label))
        else:
            # Skip other slots' token and mechanism queries; get_slots() still reads
            # every slot's info, so any slot can fail this.
            slots = [s for s in self._lib.get_slots() if s.slot_id == self._slot]
            tokens = [s.get_token() for s in slots]
            tokens = [t for t in tokens if t.label == self._token_label]
        where = f"token_name={self._token_label!r} slot={self._slot!r}"
        if not tokens:
            raise TokenNotPresent(f"no token matches {where}")
        if len(tokens) > 1:
            raise SignerError(f"matched {len(tokens)} tokens for {where}, need exactly 1")
        try:
            return tokens[0].open(user_pin=self._pin, rw=True)
        except UserAlreadyLoggedIn:
            return tokens[0].open(rw=True)

    async def _wait(self, ready: Callable[[], object]) -> None:
        while not ready():
            await self._changed.wait()

    def _notify(self) -> None:
        self._changed.set()
        self._changed = asyncio.Event()
