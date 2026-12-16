"""Tests for pkcs11_signer setup()."""

import asyncio
from unittest.mock import MagicMock, patch

import pytest

from acapy_agent.config.injection_context import InjectionContext
from acapy_agent.core.event_bus import Event, EventBus
from acapy_agent.core.util import STARTUP_EVENT_TOPIC
from acapy_agent.wallet.signer_registry import SignerRegistry

from pkcs11_signer import setup
from pkcs11_signer.signer import PKCS11Signer

from .test_config import ENV_VARS


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    for var in ENV_VARS:
        monkeypatch.delenv(var, raising=False)


def _configure_env(monkeypatch, provider=None):
    if provider:
        monkeypatch.setenv("PKCS11_PROVIDER", provider)
    monkeypatch.setenv("PKCS11_LIBRARY_PATH", "/fake/lib.so")
    monkeypatch.setenv("PKCS11_TOKEN_NAME", "test")
    monkeypatch.setenv("PKCS11_PIN", "1234")


def _mock_pkcs11(pkcs11_mod):
    token = MagicMock()
    token.label = "test"
    token.slot.slot_id = 0
    pkcs11_mod.lib.return_value.get_tokens.return_value = iter([token])
    return token


async def test_not_configured_binds_empty_registry():
    ctx = InjectionContext(settings={})
    with pytest.raises(ValueError, match="loaded but not configured"):
        await setup(ctx)

    assert ctx.inject(SignerRegistry).names() == []


@pytest.mark.parametrize(("provider", "expected"), [(None, "pkcs11"), ("hsm", "hsm")])
async def test_registers_signer_under_provider(monkeypatch, provider, expected):
    _configure_env(monkeypatch, provider)
    ctx = InjectionContext(settings={})
    ctx.injector.bind_instance(EventBus, EventBus())

    with patch("pkcs11_signer.connection.pkcs11") as pkcs11_mod:
        _mock_pkcs11(pkcs11_mod)
        await setup(ctx)

    registry = ctx.inject(SignerRegistry)
    assert registry.names() == [expected]
    assert isinstance(registry.get(expected), PKCS11Signer)


async def test_reuses_existing_registry(monkeypatch):
    _configure_env(monkeypatch)
    ctx = InjectionContext(settings={})
    existing = SignerRegistry()
    existing.register("other", MagicMock())
    ctx.injector.bind_instance(SignerRegistry, existing)
    ctx.injector.bind_instance(EventBus, EventBus())

    with patch("pkcs11_signer.connection.pkcs11") as pkcs11_mod:
        _mock_pkcs11(pkcs11_mod)
        await setup(ctx)

    assert ctx.inject(SignerRegistry) is existing
    assert sorted(existing.names()) == ["other", "pkcs11"]


async def test_invalid_config_logged_and_aborts_setup(monkeypatch, caplog):
    monkeypatch.setenv("PKCS11_LIBRARY_PATH", "/x")
    monkeypatch.setenv("PKCS11_TOKEN_NAME", "t")
    ctx = InjectionContext(settings={})

    with pytest.raises(ValueError, match="PKCS11_PIN"):
        await setup(ctx)

    assert ctx.inject(SignerRegistry).names() == []
    assert "invalid config" in caplog.text
    assert "PKCS11_PIN" in caplog.text


async def test_library_load_failure_logged_and_aborts_setup(monkeypatch, caplog):
    _configure_env(monkeypatch)
    ctx = InjectionContext(settings={})

    with patch("pkcs11_signer.connection.pkcs11") as pkcs11_mod:
        pkcs11_mod.lib.side_effect = RuntimeError("cannot load library")
        with pytest.raises(RuntimeError, match="cannot load library"):
            await setup(ctx)

    assert ctx.inject(SignerRegistry).names() == []
    assert "could not open token" in caplog.text


async def test_unreachable_token_reconnects_after_startup(monkeypatch):
    from pkcs11.exceptions import DeviceError

    _configure_env(monkeypatch)
    ctx = InjectionContext(settings={})
    event_bus = EventBus()
    ctx.injector.bind_instance(EventBus, event_bus)

    with patch("pkcs11_signer.connection.pkcs11") as pkcs11_mod:
        pkcs11_mod.lib.return_value.get_tokens.side_effect = DeviceError()
        await setup(ctx)
        signer = ctx.inject(SignerRegistry).get("pkcs11")
        assert isinstance(signer, PKCS11Signer)
        connection = signer.connection
        assert connection.state == "disconnected"
        assert connection._reconnect_task is None

        pkcs11_mod.lib.return_value.get_tokens.side_effect = None
        _mock_pkcs11(pkcs11_mod)
        await event_bus.notify(MagicMock(), Event(STARTUP_EVENT_TOPIC, {}))
        async with asyncio.timeout(2):
            while connection._reconnect_task is None:
                await asyncio.sleep(0.01)
            await connection._reconnect_task

    assert connection.state == "connected"
    await event_bus.shutdown()


async def test_wrong_pin_aborts_setup(monkeypatch):
    from pkcs11.exceptions import PinIncorrect

    _configure_env(monkeypatch)
    ctx = InjectionContext(settings={})

    with patch("pkcs11_signer.connection.pkcs11") as pkcs11_mod:
        token = _mock_pkcs11(pkcs11_mod)
        token.open.side_effect = PinIncorrect()
        with pytest.raises(PinIncorrect):
            await setup(ctx)

    assert ctx.inject(SignerRegistry).names() == []
