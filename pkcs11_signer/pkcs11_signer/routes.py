"""Admin routes for the PKCS#11 signer."""

from acapy_agent.admin.decorators.auth import admin_authentication, tenant_authentication
from aiohttp import web
from aiohttp_apispec import docs, response_schema
from marshmallow import Schema, fields

from .signer import PKCS11Signer


class PKCS11StatusSchema(Schema):
    """PKCS#11 signer status response."""

    state = fields.Str(required=True)
    last_error = fields.Str()
    reason = fields.Str()


async def _allow(_request: web.Request) -> web.Response:
    return web.Response()


async def _is_admin(request: web.Request) -> bool:
    """Accept admin credentials, else tenant credentials; raise for neither."""
    try:
        await admin_authentication(_allow)(request)
    except (web.HTTPUnauthorized, web.HTTPForbidden):
        await tenant_authentication(_allow)(request)
        return False
    return True


@docs(tags=["pkcs11"], summary="Get PKCS#11 signer connection status")
@response_schema(PKCS11StatusSchema(), 200)
@response_schema(PKCS11StatusSchema(), 503)
async def status_handler(request: web.Request) -> web.Response:
    """Return signer state, with error details limited to admins."""
    # ACA-Py's auth decorators let OPTIONS through without credentials.
    if request.method == "OPTIONS":
        return web.Response()
    is_admin = await _is_admin(request)
    signer = request["context"].inject_or(PKCS11Signer)
    if signer is None:
        raise web.HTTPServiceUnavailable(reason="PKCS#11 signer is not registered")

    connection = signer.connection
    body = {"state": connection.state}
    if is_admin and connection.last_error:
        body["reason" if connection.state == "failed" else "last_error"] = (
            connection.last_error
        )
    return web.json_response(body, status=200 if connection.state == "connected" else 503)


async def register(app: web.Application) -> None:
    """Register plugin admin routes."""
    app.add_routes([web.get("/pkcs11/status", status_handler, allow_head=False)])


def post_process_routes(app: web.Application) -> None:
    """Add the PKCS#11 tag to the generated Swagger document."""
    swagger = app._state["swagger_dict"]
    tags = swagger.setdefault("tags", [])
    if not any(tag.get("name") == "pkcs11" for tag in tags):
        tags.append({"name": "pkcs11", "description": "PKCS#11 HSM signer"})
