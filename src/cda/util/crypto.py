"""Encrypt the maintenance log: AES-256-GCM with a key derived from a passphrase (scrypt).

File layout: ``CDA1`` | 16-byte salt | 12-byte nonce | ciphertext + 16-byte GCM tag.
The passphrase is never stored. GCM authenticates the data, so a wrong passphrase
and any changed byte both fail the same way (``DecryptError``).
"""

from __future__ import annotations

import io
import os
import zipfile
from pathlib import Path, PurePosixPath

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

MAGIC = b"CDA1"
SALT_LEN = 16
NONCE_LEN = 12
MIN_PASSPHRASE = 8
# scrypt cost: 2**15 needs ~32 MB RAM and well under a second on a laptop.
SCRYPT_N, SCRYPT_R, SCRYPT_P = 2**15, 8, 1


class DecryptError(ValueError):
    """Wrong passphrase, tampered file, or not a CDA file."""


def _check_passphrase(passphrase: object) -> bytes:
    if not isinstance(passphrase, str) or len(passphrase) < MIN_PASSPHRASE:
        raise ValueError(f"passphrase must be at least {MIN_PASSPHRASE} characters")
    return passphrase.encode("utf-8")


def _key(passphrase: bytes, salt: bytes) -> bytes:
    return Scrypt(salt=salt, length=32, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P).derive(passphrase)


def encrypt(data: bytes, passphrase: str) -> bytes:
    secret = _check_passphrase(passphrase)
    salt, nonce = os.urandom(SALT_LEN), os.urandom(NONCE_LEN)
    # The header is authenticated too (associated data), so it cannot be swapped.
    return MAGIC + salt + nonce + AESGCM(_key(secret, salt)).encrypt(nonce, data, MAGIC)


def decrypt(blob: bytes, passphrase: str) -> bytes:
    header = len(MAGIC) + SALT_LEN + NONCE_LEN
    if len(blob) < header + 16 or not blob.startswith(MAGIC):
        raise DecryptError("not a CDA encrypted file")
    salt = blob[len(MAGIC) : len(MAGIC) + SALT_LEN]
    nonce = blob[len(MAGIC) + SALT_LEN : header]
    try:
        key = _key(passphrase.encode("utf-8"), salt)
        return AESGCM(key).decrypt(nonce, blob[header:], MAGIC)
    except InvalidTag:
        raise DecryptError("wrong passphrase, or the file was changed") from None


# --- folders <-> one blob -------------------------------------------------------------


def pack_folder(folder: Path) -> bytes:
    """Zip every file under ``folder`` (in memory) with paths relative to it."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for path in sorted(Path(folder).rglob("*")):
            if path.is_file():
                z.write(path, path.relative_to(folder).as_posix())
    return buf.getvalue()


def unpack_folder(data: bytes, out: Path) -> list[Path]:
    """Extract into ``out`` (must be new or empty). Refuses paths that escape it."""
    out = Path(out)
    if out.exists() and any(out.iterdir()):
        raise FileExistsError(f"{out} is not empty")
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        names = z.namelist()
        for name in names:
            parts = PurePosixPath(name).parts
            if name.startswith(("/", "\\")) or ".." in parts or ":" in name:
                raise DecryptError(f"unsafe path in archive: {name!r}")
        out.mkdir(parents=True, exist_ok=True)
        written = []
        for name in names:
            target = out / name
            if name.endswith("/"):
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(z.read(name))
            written.append(target)
    return written
