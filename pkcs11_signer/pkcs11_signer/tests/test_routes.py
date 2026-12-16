"""Tests for the PKCS#11 status route."""

import json
from unittest.mock import MagicMock

import pytest
from aiohttp import web
from aiohttp.test_utils import make_mocked_request

from pkcs11_signer import routes
from pkcs11_signer.signer import PKCS11Signer


class _Context:
    def __init__(self, signer):
        self.signer = signer

    def inject_or(self, typ):
        assert typ is PKCS11Signer
        return self.signer


def _signer(state, last_error=None):
    signer = MagicMock(spec=PKCS11Signer)
    signer.connection = MagicMock(state=state, last_error=last_error)
    return signer


def _auth_decorators(monkeypatch):
    def admin_authentication(handler):
        async def wrapped(request):
            if request.headers.get("x-api-key") == "admin":
                return await handler(request)
            raise web.HTTPUnauthorized()

        return wrapped

    def tenant_authentication(handler):
        async def wrapped(request):
            if request.headers.get("Authorization") == "Bearer tenant":
                return await handler(request)
            raise web.HTTPUnauthorized()

        return wrapped

    monkeypatch.setattr(routes, "admin_authentication", admin_authentication)
    monkeypatch.setattr(routes, "tenant_authentication", tenant_authentication)


@pytest.mark.parametrize(
    ("state", "last_error", "expected_tenant", "expected_admin"),
    [
        ("connected", None, {"state": "connected"}, {"state": "connected"}),
        (
            "disconnected",
            "DeviceError: offline",
            {"state": "disconnected"},
            {"state": "disconnected", "last_error": "DeviceError: offline"},
        ),
        (
            "failed",
            "PinIncorrect",
            {"state": "failed"},
            {"state": "failed", "reason": "PinIncorrect"},
        ),
    ],
)
async def test_status_exposes_error_details_only_to_admin(
    monkeypatch, state, last_error, expected_tenant, expected_admin
):
    _auth_decorators(monkeypatch)
    for headers, expected in (
        ({"Authorization": "Bearer tenant"}, expected_tenant),
        ({"x-api-key": "admin"}, expected_admin),
    ):
        request = make_mocked_request("GET", "/pkcs11/status", headers=headers)
        request["context"] = _Context(_signer(state, last_error))

        response = await routes.status_handler(request)

        assert response.status == (200 if state == "connected" else 503)
        assert json.loads(response.text) == expected


async def test_options_request_returns_no_state_without_credentials(monkeypatch):
    _auth_decorators(monkeypatch)
    request = make_mocked_request("OPTIONS", "/pkcs11/status")
    request["context"] = _Context(_signer("failed", "PinIncorrect"))

    response = await routes.status_handler(request)

    assert response.status == 200
    assert response.body is None


async def test_status_rejects_unauthenticated_request(monkeypatch):
    _auth_decorators(monkeypatch)
    request = make_mocked_request("GET", "/pkcs11/status")
    request["context"] = _Context(_signer("connected"))

    with pytest.raises(web.HTTPUnauthorized):
        await routes.status_handler(request)


async def test_status_unavailable_when_signer_not_registered(monkeypatch):
    _auth_decorators(monkeypatch)
    request = make_mocked_request("GET", "/pkcs11/status", headers={"x-api-key": "admin"})
    request["context"] = _Context(None)

    with pytest.raises(web.HTTPServiceUnavailable):
        await routes.status_handler(request)


def test_post_process_routes_adds_tag_once():
    app = web.Application()
    app._state["swagger_dict"] = {}

    routes.post_process_routes(app)
    routes.post_process_routes(app)

    assert [tag["name"] for tag in app._state["swagger_dict"]["tags"]] == ["pkcs11"]
