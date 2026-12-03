"""Обмеження швидкості: ковзне вікно на IP та захист /login від перебору паролів."""
import os
import threading
import time
from collections import defaultdict, deque


def _env(name, default):
    return int(os.environ.get(name, default))


class SlidingWindow:
    """Не більше `limit` запитів з одного ключа (IP) за `window` секунд."""

    def __init__(self, limit=None, window=None):
        self.limit = limit if limit is not None else _env("RL_MAX", 30)
        self.window = window if window is not None else _env("RL_WINDOW", 10)
        self._hits = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key):
        """Повертає (дозволено, секунд до наступної спроби)."""
        now = time.monotonic()
        with self._lock:
            hits = self._hits[key]
            while hits and now - hits[0] >= self.window:
                hits.popleft()
            if len(hits) >= self.limit:
                return False, max(1, int(self.window - (now - hits[0])) + 1)
            hits.append(now)
            return True, 0


class LoginGuard:
    """Рахує невдалі входи окремо за IP та за логіном; після ліміту блокує на `lock` секунд."""

    def __init__(self, max_fails=None, window=None, lock=None):
        self.max_fails = max_fails if max_fails is not None else _env("LOGIN_MAX_FAILS", 5)
        self.window = window if window is not None else _env("LOGIN_WINDOW", 60)
        self.lock_seconds = lock if lock is not None else _env("LOGIN_LOCK", 60)
        self._fails = defaultdict(deque)
        self._locked = {}
        self._lock = threading.Lock()

    def blocked(self, ip, username):
        """Секунди до кінця блокування (0, якщо вхід дозволено)."""
        now = time.monotonic()
        with self._lock:
            left = 0
            for key in (("ip", ip), ("user", username)):
                until = self._locked.get(key, 0)
                if until > now:
                    left = max(left, int(until - now) + 1)
                elif key in self._locked:
                    del self._locked[key]
            return left

    def fail(self, ip, username):
        """Фіксує невдалу спробу. Повертає True, якщо спрацювало блокування."""
        now = time.monotonic()
        triggered = False
        with self._lock:
            for key in (("ip", ip), ("user", username)):
                fails = self._fails[key]
                while fails and now - fails[0] >= self.window:
                    fails.popleft()
                fails.append(now)
                if len(fails) >= self.max_fails:
                    self._locked[key] = now + self.lock_seconds
                    fails.clear()
                    triggered = True
        return triggered

    def success(self, username):
        with self._lock:
            self._fails.pop(("user", username), None)
