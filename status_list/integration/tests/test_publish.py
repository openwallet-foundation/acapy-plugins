import base64
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.x509.oid import NameOID

AGENT_URL = "http://agent:3001"
CERTIFICATE_PURPOSE = "sd_jwt_vc_issuer"
ISSUER_ID = "https://issuer.example.test"


def request_json(method, path, **kwargs):
    response = requests.request(method, f"{AGENT_URL}{path}", timeout=10, **kwargs)
    assert response.ok, f"{method} {path}: {response.status_code} {response.text}"
    return response.json()


def import_signer(multikey):
    result = request_json(
        "POST",
        "/x509/csr",
        json={"multikey": multikey, "subject": {"common_name": "Status List Signer"}},
    )
    csr = x509.load_pem_x509_csr(result["csr"].encode())
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Integration CA")])
    now = datetime.now(timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .issuer_name(ca_name)
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=2))
    )
    ca = (
        builder.subject_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    leaf = (
        builder.subject_name(csr.subject)
        .public_key(csr.public_key())
        .serial_number(x509.random_serial_number())
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    chain = leaf.public_bytes(serialization.Encoding.PEM) + ca.public_bytes(
        serialization.Encoding.PEM
    )
    request_json(
        "POST",
        "/x509/certificates",
        json={"chain": chain.decode(), "purpose": CERTIFICATE_PURPOSE},
    )
    return leaf


def decode_base64url(value):
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def test_publish_certificate_signed_status_list():
    multikey = request_json("POST", "/wallet/keys", json={"alg": "p256"})["multikey"]
    leaf = import_signer(multikey)
    definition = request_json(
        "POST",
        "/status-list/defs",
        json={
            "list_type": "ietf",
            "token_format": "jwt",
            "list_size": 1024,
            "shard_size": 1024,
            "signing_multikey": multikey,
            "certificate_purpose": CERTIFICATE_PURPOSE,
            "issuer_id": ISSUER_ID,
        },
    )
    result = request_json("PUT", f"/status-list/defs/{definition['id']}/publish")
    assert result["published"] is True

    list_number = definition["list_number"]
    token = Path(f"/published/{list_number}.jwt").read_text(encoding="ascii")
    header_segment, payload_segment, signature_segment = token.split(".")
    header = json.loads(decode_base64url(header_segment))
    assert header["typ"] == "statuslist+jwt"
    assert header["alg"] == "ES256"
    assert [base64.b64decode(cert) for cert in header["x5c"]] == [
        leaf.public_bytes(serialization.Encoding.DER)
    ]

    signature = decode_base64url(signature_segment)
    assert len(signature) == 64
    public_key = leaf.public_key()
    assert isinstance(public_key, ec.EllipticCurvePublicKey)
    public_key.verify(
        utils.encode_dss_signature(
            int.from_bytes(signature[:32], "big"),
            int.from_bytes(signature[32:], "big"),
        ),
        f"{header_segment}.{payload_segment}".encode("ascii"),
        ec.ECDSA(hashes.SHA256()),
    )
    claims = json.loads(decode_base64url(payload_segment))
    assert claims["iss"] == ISSUER_ID
    assert claims["sub"] == f"{ISSUER_ID}/status/{list_number}"
    assert claims["exp"] - claims["iat"] == 86400
