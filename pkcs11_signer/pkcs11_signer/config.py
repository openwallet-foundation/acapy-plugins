"""pkcs11_signer plugin configuration.

Read from `settings["plugin_config"]["pkcs11"]` (via `--plugin-config` and
`-o key=value`) with `PKCS11_*` env vars as fallback.
"""

from dataclasses import dataclass
from os import getenv
from typing import Optional

from acapy_agent.config.base import BaseSettings

PLUGIN_CONFIG_KEY = "pkcs11"
DEFAULT_PROVIDER = "pkcs11"
DEFAULT_KEY_CACHE_SIZE = 256


class ConfigError(ValueError):
    """pkcs11_signer configuration error."""

    def __init__(self, var: str, env: str):
        """Initialize a ConfigError."""
        super().__init__(
            f"Invalid {var} specified for pkcs11_signer plugin; "
            f"use either {PLUGIN_CONFIG_KEY}.{var} plugin config value "
            f"or environment variable {env}"
        )


def _str_setting(plugin_settings: dict, var: str, env: str) -> Optional[str]:
    """`var` from plugin config, else env var `env`; rejects non-string values."""
    value = plugin_settings.get(var)
    # Plugin config is parsed as YAML: str() would turn [a] into "['a']" and 01 into "1".
    if value is not None and not isinstance(value, str):
        raise ConfigError(var, env)
    return value or getenv(env)


def _non_negative_int(
    plugin_settings: dict, var: str, env: str, default: Optional[int] = None
) -> Optional[int]:
    """`var` from plugin config, else env var `env`, as an int >= 0, or `default`."""
    raw = plugin_settings.get(var, getenv(env))
    if raw in (None, ""):
        return default
    if isinstance(raw, str):
        try:
            raw = int(raw)
        except ValueError:
            pass
    # bool is an int subclass, and int() would truncate floats.
    if isinstance(raw, int) and not isinstance(raw, bool) and raw >= 0:
        return raw
    raise ConfigError(var, env)


@dataclass(frozen=True)
class Pkcs11Config:
    """Resolved pkcs11_signer plugin configuration."""

    provider: str
    library_path: str
    token_name: str
    pin: str
    slot: Optional[int] = None
    key_cache_size: int = DEFAULT_KEY_CACHE_SIZE

    @classmethod
    def from_settings(cls, settings: BaseSettings) -> Optional["Pkcs11Config"]:
        """Read from settings; return None when the plugin isn't configured."""
        try:
            plugin_settings = settings.for_plugin(PLUGIN_CONFIG_KEY) or {}
        except AttributeError:
            plugin_settings = {}

        library_path = _str_setting(
            plugin_settings, "library_path", "PKCS11_LIBRARY_PATH"
        )
        token_name = _str_setting(plugin_settings, "token_name", "PKCS11_TOKEN_NAME")
        if not library_path and not token_name:
            return None
        if not library_path:
            raise ConfigError("library_path", "PKCS11_LIBRARY_PATH")
        if not token_name:
            raise ConfigError("token_name", "PKCS11_TOKEN_NAME")

        pin_env = plugin_settings.get("pin_env")
        if pin_env is not None and not isinstance(pin_env, str):
            raise ConfigError("pin_env", "PKCS11_PIN")
        pin = getenv(pin_env) if pin_env else getenv("PKCS11_PIN")
        if not pin:
            raise ConfigError("pin_env", pin_env or "PKCS11_PIN")

        provider = (
            _str_setting(plugin_settings, "provider", "PKCS11_PROVIDER")
            or DEFAULT_PROVIDER
        )

        slot = _non_negative_int(plugin_settings, "slot", "PKCS11_SLOT")
        key_cache_size = _non_negative_int(
            plugin_settings,
            "key_cache_size",
            "PKCS11_KEY_CACHE_SIZE",
            default=DEFAULT_KEY_CACHE_SIZE,
        )

        return cls(
            provider=provider,
            library_path=library_path,
            token_name=token_name,
            pin=pin,
            slot=slot,
            key_cache_size=key_cache_size,
        )
