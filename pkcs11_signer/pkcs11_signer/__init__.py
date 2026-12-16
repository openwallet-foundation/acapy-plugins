"""PKCS#11 signer plugin: ACA-Py keys held in an HSM."""

import logging

from acapy_agent.config.injection_context import InjectionContext
from acapy_agent.core.event_bus import EventBus
from acapy_agent.core.util import STARTUP_EVENT_PATTERN
from acapy_agent.wallet.signer_registry import SignerRegistry

from .config import Pkcs11Config
from .signer import PKCS11Signer

LOGGER = logging.getLogger(__name__)


def _get_or_create_registry(context: InjectionContext) -> SignerRegistry:
    registry = context.inject_or(SignerRegistry)
    if registry is None:
        registry = SignerRegistry()
        context.injector.bind_instance(SignerRegistry, registry)
    return registry


async def setup(context: InjectionContext) -> None:
    """Register a `PKCS11Signer` with ACA-Py's `SignerRegistry`."""
    registry = _get_or_create_registry(context)

    try:
        cfg = Pkcs11Config.from_settings(context.settings)
    except ValueError as err:
        LOGGER.error("pkcs11_signer: invalid config: %s", err)
        raise

    if cfg is None:
        raise ValueError("pkcs11_signer: plugin is loaded but not configured")

    try:
        signer = PKCS11Signer.from_config(cfg)
    except Exception:
        LOGGER.exception(
            "pkcs11_signer: could not open token %r (provider=%r)",
            cfg.token_name,
            cfg.provider,
        )
        raise

    event_bus = context.inject_or(EventBus)
    if event_bus:

        async def on_startup(_profile, _event):
            signer.connection.start_reconnect_loop()

        event_bus.subscribe(STARTUP_EVENT_PATTERN, on_startup)
    else:
        signer.connection.start_reconnect_loop()

    registry.register(cfg.provider, signer)
    context.injector.bind_instance(PKCS11Signer, signer)
    LOGGER.info(
        "pkcs11_signer: registered PKCS11Signer for token %r as provider=%r",
        cfg.token_name,
        cfg.provider,
    )
