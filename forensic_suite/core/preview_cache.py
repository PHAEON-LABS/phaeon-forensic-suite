from __future__ import annotations

from collections import OrderedDict
from typing import Any


class ByteLimitedLRU:
    # LRU-Cache mit Begrenzung nach Anzahl und Speichergröße.

    def __init__(
        self,
        *,
        max_items: int = 8,
        max_bytes: int = 64 * 1024 * 1024,
    ):
        self.max_items = max(1, int(max_items))
        self.max_bytes = max(
            1 * 1024 * 1024,
            int(max_bytes),
        )
        self._items = OrderedDict()
        self._bytes = 0

    @staticmethod
    def image_bytes(image: Any) -> int:
        try:
            return max(0, int(image.nbytes))
        except (AttributeError, TypeError, ValueError):
            return 0

    @property
    def total_bytes(self) -> int:
        return self._bytes

    @property
    def total_mib(self) -> float:
        return self._bytes / (1024 * 1024)

    def __len__(self) -> int:
        return len(self._items)

    def __contains__(self, key: Any) -> bool:
        return key in self._items

    def get(self, key: Any, default=None):
        if key not in self._items:
            return default

        image = self._items.pop(key)
        self._items[key] = image
        return image

    def put(self, key: Any, image: Any) -> list[Any]:
        if key in self._items:
            previous = self._items.pop(key)
            self._bytes -= self.image_bytes(previous)

        self._items[key] = image
        self._bytes += self.image_bytes(image)

        evicted = []

        while (
            len(self._items) > self.max_items
            or (
                self._bytes > self.max_bytes
                and len(self._items) > 1
            )
        ):
            old_key, old_image = self._items.popitem(
                last=False
            )
            self._bytes -= self.image_bytes(old_image)
            evicted.append(old_key)

        self._bytes = max(0, self._bytes)
        return evicted

    def clear(self) -> None:
        self._items.clear()
        self._bytes = 0
