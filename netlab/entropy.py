"""Record OS random bytes for exact replay. The transcript belongs in sealed evaluator state only."""

from __future__ import annotations

import base64
import random
import secrets


class EntropyTape(random.SystemRandom):
    """Use standard rejection sampling (choice, randint, sample) with recordable OS draws.

    A replay may neither read fresh randomness nor silently discard trailing bytes.
    """

    def __init__(self, transcript: str | None = None):
        self._record = transcript is None
        self._data = bytearray() if self._record else bytearray(base64.b64decode(transcript, validate=True))
        self._pos = 0

    def getrandbits(self, k: int) -> int:
        if k < 0:
            raise ValueError("negative bit count")
        size = (k + 7) // 8
        start = self._pos
        end = start + size
        if end > len(self._data):
            if not self._record:
                raise ValueError("entropy transcript exhausted")
            self._data.extend(secrets.token_bytes(max(256, size)))
        self._pos = end
        return int.from_bytes(self._data[start:end]) >> (8 * size - k)

    def random(self) -> float:
        return self.getrandbits(53) / (1 << 53)

    def randbytes(self, n: int) -> bytes:
        return self.getrandbits(8 * n).to_bytes(n)

    def finish(self) -> str:
        if not self._record and self._pos != len(self._data):
            raise ValueError("unused bytes in entropy transcript")
        return base64.b64encode(self._data[: self._pos]).decode("ascii")
