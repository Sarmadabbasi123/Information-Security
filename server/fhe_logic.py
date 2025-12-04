# server/fhe_logic.py
"""
Homomorphic evaluation logic.

This file demonstrates:
- Loading a public TenSEAL context from bytes (no secret key)
- Loading a serialized CKKS vector
- Performing homomorphic operations representing "model inference"

Here we demonstrate a simple homomorphic matrix-vector multiplication
(for a tiny 2x2 example) and a stub for "leaf node pruning".
Replace/expand with the paper's matrix scheme later.
"""
import tenseal as ts

def deserialize_context(context_bytes: bytes):
    # Loads a public TenSEAL context (without secret key)
    return ts.context_from(context_bytes)

def evaluate_decision_like(context_bytes: bytes, ct_bytes: bytes) -> bytes:
    """
    Given a serialized public TenSEAL context and a serialized CKKS vector (ciphertext),
    perform homomorphic evaluation and return serialized ciphertext result.
    """
    if not context_bytes:
        raise ValueError("Missing TenSEAL context bytes; client must send serialized context.")

    # 1) load context (public)
    ctx = deserialize_context(context_bytes)

    # 2) load ciphertext vector under ctx
    # ts.ckks_vector_from(ctx, serialized) returns a CKKSVector instance
    vec = ts.ckks_vector_from(ctx, ct_bytes)

    # Example: perform homomorphic matrix multiplication with a small matrix.
    # In a real decision tree mapping you'd create matrices that encode comparisons.
    # For demonstration we multiply by a 2x2 matrix:
    # Suppose input vector length is 2 for demo.
    # We simulate matrix M = [[2,0],[0,3]]; result = M * vec (elementwise scaling here)
    # If vec length > 2, we only scale first two elements (demo purposes).
    # A more general matrix multiply can be implemented via rotations + linear combinations.
    # Simpler: multiply vector by scalar or apply elementwise operations.
    try:
        # elementwise scaling: demonstrate (. * scalar) and addition
        # Multiply all slots by 2, then add 1 to each slot (just a demo model)
        vec *= 2.0        # homomorphic multiply-by-scalar
        vec += [1.0]      # homomorphic add (broadcast)
    except Exception as e:
        # If operations fail, rethrow for server to handle
        raise

    # Serialize and return
    return vec.serialize()
