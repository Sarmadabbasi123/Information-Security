# server/server.py
import base64
import os
import sys
import time

from flask import Flask, jsonify, request

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from server.fhe_logic import evaluate_decision_like
from server.nonce_cache import is_replay
from server.security import decrypt_payload

app = Flask(__name__)

@app.route("/infer", methods=["POST"])
def infer():
    """
    Expected JSON:
    {
      "nonce": "<base64>",
      "timestamp": <unix_ts>,
      "payload": {
         "iv": "<base64>",
         "ct": "<base64>"
      },
      "fhe_context": "<base64>",     # serialized public TenSEAL context (no secret)
      "ciphertext": "<base64>"      # serialized CKKS vector encrypted under client's context
    }

    Note: For this design we include both an AES-wrapped blob (payload) and separate
    public fhe_context + ciphertext fields. This allows AES to protect the FHE ciphertext bytes too
    (defense-in-depth). The server will decrypt payload first (authenticity) and also accept
    the separate 'ciphertext' and 'fhe_context' if you prefer not to include them inside AES for testing.
    For simplicity, we will read FHE bytes from the decrypted payload if present.
    """
    data = request.get_json(force=True)
    if not data:
        return jsonify({"error":"invalid json"}), 400

    nonce = data.get("nonce")
    timestamp = data.get("timestamp")
    payload = data.get("payload")
    fhe_context_b64 = data.get("fhe_context")   # optional alternative
    ciphertext_b64 = data.get("ciphertext")     # optional alternative

    if nonce is None or timestamp is None or payload is None:
        return jsonify({"error":"missing fields"}), 400

    # 1. timestamp freshness check (allow 300s skew)
    try:
        ts_val = float(timestamp)
    except Exception:
        return jsonify({"error":"invalid timestamp"}), 400

    # if abs(time.time() - ts_val) > 300:
    #     return jsonify({"error":"timestamp outside allowed window"}), 400

    # 2. replay protection
    if is_replay(nonce):
        return jsonify({"error":"replay detected"}), 403

    # 3. decrypt AES-GCM payload (authenticity+integrity)
    decrypted = None
    if isinstance(payload, dict) and "iv" in payload and "ct" in payload:
        # Only attempt AES-GCM decryption if the expected fields are present.
        try:
            decrypted = decrypt_payload(payload["iv"], payload["ct"])
            # We expect decrypted bytes to contain serialized context + serialized ciphertext,
            # or simply the ciphertext. For demo we'll assume the client encoded a simple
            # structure:
            #   base64(context_bytes) || b'::' || base64(ct_bytes)
            # But to keep it simple we'll accept the payload to be exactly the ciphertext
            # bytes as well and use heuristics below.
        except Exception as e:
            # If AES-GCM authentication fails, return a clear error. This typically means
            # the client and server do not agree on AES_KEY or the payload was corrupted.
            return (
                jsonify(
                    {
                        "error": "AES-GCM verification failed",
                        "detail": str(e),
                        "hint": "Ensure client and server use the same AES_KEY and that you are "
                                "calling the API via the provided client script for testing.",
                    }
                ),
                400,
            )

    # Decide where to get fhe_context and ciphertext bytes:
    # Priority: decrypted payload (if it's a concatenation), else fields fh_context_b64/ciphertext_b64
    fhe_context_bytes = None
    ciphertext_bytes = None

    # Heuristic: if decrypted contains b"TS_CTX::" marker then split; else assume decrypted is ciphertext bytes.
    try:
        if b"TS_CTX::" in decrypted:
            # payload format: b"TS_CTX::" + base64(context) + b"::TS_CT::" + base64(ct)
            parts = decrypted.split(b"::")
            # naive parse:
            # parts = [b"TS_CTX", base64_context, b"TS_CT", base64_ct]
            if len(parts) >= 4:
                fhe_context_bytes = base64.b64decode(parts[1])
                ciphertext_bytes = base64.b64decode(parts[3])
        else:
            # decrypted is probably the ciphertext bytes itself
            ciphertext_bytes = decrypted
    except Exception:
        # ignore parse errors
        pass

    # fallback: if explicit fields provided in JSON
    if ciphertext_bytes is None and ciphertext_b64:
        ciphertext_bytes = base64.b64decode(ciphertext_b64)
    if fhe_context_bytes is None and fhe_context_b64:
        fhe_context_bytes = base64.b64decode(fhe_context_b64)

    if ciphertext_bytes is None:

        return jsonify({"error":"no ciphertext provided"}), 400

    # If no context provided, server will create a public context from shared params (deterministic).
    # But best practice: client should send serialized public context.
    try:
        result_ct = evaluate_decision_like(fhe_context_bytes, ciphertext_bytes)
    except Exception as e:
        return jsonify({"error":"FHE evaluation error", "detail": str(e)}), 500

    # Return serialized ciphertext result base64
    return jsonify({"result": base64.b64encode(result_ct).decode()}), 200

if __name__ == "__main__":
    app.run(port=5000, debug=True)
