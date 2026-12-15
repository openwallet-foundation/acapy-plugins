#!/bin/sh
# Publishes the PKCS#11 client library on the shared volume and creates the
# token that alice's pkcs11_signer plugin logs into during agent startup, then
# reports ready and idles.
set -eu

BOUNCY_HSM_HTTP="${BOUNCY_HSM_HTTP:-http://bouncyhsm:8080}"
SHARED_LIB_DIR="${SHARED_LIB_DIR:-/shared}"
TOKEN_LABEL="${PKCS11_TOKEN_NAME:-pkcs11-test}"
USER_PIN="${PKCS11_PIN:-1234}"
SO_PIN="${PKCS11_SO_PIN:-12345678}"

cp /opt/bouncyhsm/BouncyHsm.Pkcs11Lib.so "${SHARED_LIB_DIR}/"
echo "hsm-init: published BouncyHsm.Pkcs11Lib.so to ${SHARED_LIB_DIR}"

until curl -sf "${BOUNCY_HSM_HTTP}/Slot" -o /tmp/slots.json; do
    echo "hsm-init: waiting for BouncyHsm at ${BOUNCY_HSM_HTTP}"
    sleep 2
done

# Idempotent: BouncyHsm allows duplicate labels, which would make the token
# lookup in PKCS11Signer ambiguous.
if jq -e --arg token_label "$TOKEN_LABEL" '
    if type == "array" then
        any(.[]; .Token.Label == $token_label)
    elif type == "object" and (.Slots | type) == "array" then
        any(.Slots[]; .Token.Label == $token_label)
    else
        error("unexpected /Slot response format")
    end
' /tmp/slots.json >/dev/null; then
    echo "hsm-init: token ${TOKEN_LABEL} already present"
else
    jq_status=$?
    if [ "$jq_status" -ne 1 ]; then
        echo "hsm-init: failed to inspect BouncyHsm slots (jq exit ${jq_status})" >&2
        exit "$jq_status"
    fi
    token_payload=$(jq -n \
        --arg token_label "$TOKEN_LABEL" --arg user_pin "$USER_PIN" --arg so_pin "$SO_PIN" '
        {
            Description: "pkcs11_signer integration test token",
            Token: {
                Label: $token_label,
                UserPin: $user_pin,
                SoPin: $so_pin,
                SerialNumber: "pkcs11test01",
                SimulateHwRng: false,
                SimulateQualifiedArea: false
            }
        }
    ')
    curl -fsS -X POST "${BOUNCY_HSM_HTTP}/Slot" \
        -H 'Content-Type: application/json' \
        --data-binary @- <<EOF
$token_payload
EOF
    echo "hsm-init: created token ${TOKEN_LABEL}"
fi

# `docker compose up --exit-code-from tests` aborts the whole stack the moment
# ANY container exits, so signal readiness through the healthcheck and idle.
touch /tmp/hsm-ready
exec tail -f /dev/null
