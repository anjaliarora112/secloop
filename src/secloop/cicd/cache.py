"""Analysis result caching keyed on code content hash.

Avoids redundant re-analysis of unchanged components (Challenge 5).
"""

from __future__ import annotations

import json
import logging
import time
from typing import TYPE_CHECKING, Any

import xxhash

if TYPE_CHECKING:
    from pathlib import Path

logger = logging.getLogger(__name__)


class AnalysisCache:
    """Persistent analysis result cache using content-hash keys."""

    def __init__(self, cache_dir: Path) -> None:
        self.cache_dir = cache_dir
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self._stats = {"hits": 0, "misses": 0}

    @property
    def hit_rate(self) -> float:
        total = self._stats["hits"] + self._stats["misses"]
        return self._stats["hits"] / max(total, 1)

    def content_hash(self, content: str) -> str:
        """Fast content hash using xxhash."""
        return xxhash.xxh64(content.encode()).hexdigest()

    def file_hash(self, path: Path) -> str:
        """Hash a file's contents."""
        content = path.read_text(errors="replace")
        return self.content_hash(content)

    def get(self, cache_key: str) -> dict[str, Any] | None:
        """Retrieve cached analysis results."""
        cache_file = self.cache_dir / f"{cache_key}.json"
        if cache_file.exists():
            try:
                data = json.loads(cache_file.read_text())
                ttl = data.get("_ttl", 0)
                if ttl and time.time() > ttl:
                    cache_file.unlink(missing_ok=True)
                    self._stats["misses"] += 1
                    return None
                self._stats["hits"] += 1
                result: dict[str, Any] = data
                return result
            except (json.JSONDecodeError, OSError):
                self._stats["misses"] += 1
                return None
        self._stats["misses"] += 1
        return None

    def put(self, cache_key: str, data: dict[str, Any], ttl_seconds: int = 86400) -> None:
        """Store analysis results in cache."""
        cache_data = dict(data)
        cache_data["_cached_at"] = time.time()
        if ttl_seconds > 0:
            cache_data["_ttl"] = time.time() + ttl_seconds

        cache_file = self.cache_dir / f"{cache_key}.json"
        try:
            cache_file.write_text(json.dumps(cache_data, default=str))
        except OSError as exc:
            logger.warning("Cache write failed: %s", exc)

    def invalidate(self, cache_key: str) -> bool:
        cache_file = self.cache_dir / f"{cache_key}.json"
        if cache_file.exists():
            cache_file.unlink()
            return True
        return False

    def clear(self) -> int:
        """Clear all cached results."""
        count = 0
        for f in self.cache_dir.glob("*.json"):
            f.unlink()
            count += 1
        self._stats = {"hits": 0, "misses": 0}
        return count

    def stats(self) -> dict[str, int | float]:
        return {
            "hits": self._stats["hits"],
            "misses": self._stats["misses"],
            "hit_rate": self.hit_rate,
            "cached_items": len(list(self.cache_dir.glob("*.json"))),
        }
