# server/nonce_cache.py
import time
from threading import Lock

NONCE_TTL = 60  # seconds
_nonce_store = {}
_lock = Lock()

def is_replay(nonce: str) -> bool:
    """
    Returns True if nonce was seen before (replay). Otherwise stores nonce and returns False.
    Nonces expire after NONCE_TTL seconds.
    """
    now = time.time()
    with _lock:
        # prune expired
        expired = [n for n, exp in _nonce_store.items() if exp < now]
        for n in expired:
            del _nonce_store[n]

        if nonce in _nonce_store:
            return True
        _nonce_store[nonce] = now + NONCE_TTL
        return False
