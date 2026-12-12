"""Evaluator-private storage: ground truth (scenario specs) and results are encrypted at rest (AES-256-GCM).

This is defence in depth, not the isolation boundary. The boundary is ``netlab.isolation``: every agent under test
runs in a kernel-enforced sandbox that cannot read ``$NETLAB_VAR``, which holds both these files and the key.
At-rest encryption additionally means that a process outside the sandbox that reads a scenario file directly sees
only ciphertext. A same-user process outside the sandbox that ALSO reads the key file can decrypt; protecting
against arbitrary same-user processes needs a separate OS user or host (see docs/ARCHITECTURE.md).
"""

from __future__ import annotations

import contextlib
import os
import secrets
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = b"NETLAB-SEALED-1\n"


def key_path(var: Path) -> Path:
    return var / "keys" / "evaluator.key"


def atomic_write(path: Path, data: bytes, *, replace: bool = True) -> None:
    """Publish only complete private files, even with concurrent writers."""
    fd, name = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        if replace:
            os.replace(name, path)
        else:
            os.link(name, path)
    finally:
        Path(name).unlink(missing_ok=True)


def _key(var: Path, *, create: bool = False) -> bytes:
    p = key_path(var)
    if create and not p.exists():
        p.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with contextlib.suppress(FileExistsError):
            atomic_write(p, secrets.token_bytes(32), replace=False)
    k = p.read_bytes()
    if len(k) != 32:
        raise ValueError(f"evaluator key {p} is corrupt")
    return k


def seal(var: Path, path: Path, text: str, *, replace: bool = True) -> Path:
    """Encrypt ``text`` to ``path`` (authenticated; the file name is bound as associated data)."""
    nonce = secrets.token_bytes(12)
    ct = AESGCM(_key(var, create=True)).encrypt(nonce, text.encode(), path.name.encode())
    atomic_write(path, MAGIC + nonce + ct, replace=replace)
    return path


def unseal(var: Path, path: Path) -> str:
    raw = path.read_bytes()
    if not raw.startswith(MAGIC):
        raise ValueError(f"{path} is not a sealed netlab file")
    body = raw[len(MAGIC) :]
    return AESGCM(_key(var)).decrypt(body[:12], body[12:], path.name.encode()).decode()
