# client/client.py
import base64
import os
import sys
import time

import requests

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from client.fhe_encrypt import (
    create_context_with_secret,
    encrypt_vector_and_serialize,
    serialize_public_context,
)
from client.security import encrypt_payload

SERVER = "http://127.0.0.1:5000/infer"

def generate_nonce():
    return base64.b64encode(os.urandom(16)).decode()

def build_wrapped_payload(context_bytes: bytes, ciphertext_bytes: bytes):
    """
    For demo we build a simple concatenated payload and then AES-wrap it.
    Format used here:
      b"TS_CTX::" + base64(context_bytes) + b"::TS_CT::" + base64(ciphertext_bytes)
    This allows server to extract both easily after AES decryption.
    """
    ctx_b64 = base64.b64encode(context_bytes)
    ct_b64 = base64.b64encode(ciphertext_bytes)
    payload_bytes = b"TS_CTX::" + ctx_b64 + b"::TS_CT::" + ct_b64
    return payload_bytes

def send_encrypted_request(vector):
    # 1) create client TenSEAL context (secret)
    ctx = create_context_with_secret()

    # 2) prepare serialized public context (for server)
    public_ctx_bytes = serialize_public_context(ctx)

    # 3) encrypt input vector and serialize ciphertext
    fhe_ct_bytes = encrypt_vector_and_serialize(ctx, vector)

    # 4) build payload (concatenate and AES-wrap)
    payload_bytes = build_wrapped_payload(public_ctx_bytes, fhe_ct_bytes)
    iv_b64, ct_b64 = encrypt_payload(payload_bytes)

    json_data = {
        "nonce": generate_nonce(),
        "timestamp": time.time(),
        "payload": {
            "iv": iv_b64,
            "ct": ct_b64
        }
        # note: we do not add explicit fhe_context/ciphertext fields, since they are inside AES-wrapped payload
    }

    # 5) send to server
    r = requests.post(SERVER, json=json_data, timeout=10)
    print("STATUS:", r.status_code)
    resp = r.json()
    print("SERVER RESPONSE:", resp)

    if r.status_code != 200:
        return

    # 6) decrypt and deserialize result
    result_b64 = resp.get("result")
    if not result_b64:
        print("no result")
        return

    result_bytes = base64.b64decode(result_b64)

    # load result as CKKS vector under *client* context (ctx)
    import tenseal as ts
    res_vec = ts.ckks_vector_from(ctx, result_bytes)
    # decrypt (client has secret key)
    plaintext_result = res_vec.decrypt()
    print("DECRYPTED RESULT (approx):", plaintext_result)

if __name__ == "__main__":
    # example input vector length 2
    send_encrypted_request([1.5, 2.5])
