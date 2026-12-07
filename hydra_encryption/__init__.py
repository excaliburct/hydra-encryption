"""Hydra-N: honey encryption with many heads and decoy keys.

Proof of concept. Not reviewed by cryptographers. Do not protect real secrets
with it.
"""

from .core import (
    DEFAULT_HEADS,
    MAX_DECOYS,
    HydraCiphertext,
    decrypt,
    encrypt,
    generate_key,
    head_index,
    keystream,
)
from .dte import DEFAULT_DTE, PinDTE, illustrative_weights, is_valid_pin
from .passwords import decrypt_with_password, derive_key, encrypt_with_password

__version__ = "0.1.0"

__all__ = [
    "DEFAULT_DTE",
    "DEFAULT_HEADS",
    "MAX_DECOYS",
    "HydraCiphertext",
    "PinDTE",
    "__version__",
    "decrypt",
    "decrypt_with_password",
    "derive_key",
    "encrypt",
    "encrypt_with_password",
    "generate_key",
    "head_index",
    "illustrative_weights",
    "is_valid_pin",
    "keystream",
]
