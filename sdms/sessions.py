"""Server-side session store.

The browser only ever holds a random 256-bit session identifier in an
HttpOnly / SameSite=Strict cookie. Everything else - including the user's
*unlocked private keys* - lives only in this process's memory and is discarded
on logout, timeout, account disable or server restart. Private keys are never
written to disk in decrypted form.
"""
import secrets
import threading
import time


class Session:
    __slots__ = ("sid", "user_id", "csrf", "keyring", "created", "last_seen", "flashes")

    def __init__(self, user_id=None, keyring=None):
        self.sid = secrets.token_urlsafe(32)
        self.user_id = user_id
        self.csrf = secrets.token_urlsafe(32)
        self.keyring = keyring or {}
        self.created = self.last_seen = time.time()
        self.flashes = []


class SessionStore:
    def __init__(self, idle_timeout, absolute_timeout, max_sessions=20000):
        self.idle = idle_timeout
        self.absolute = absolute_timeout
        self.max_sessions = max_sessions
        self._sessions = {}
        self._lock = threading.Lock()

    def create(self, user_id=None, keyring=None) -> Session:
        s = Session(user_id, keyring)
        with self._lock:
            if len(self._sessions) >= self.max_sessions:
                self._prune_locked()
            self._sessions[s.sid] = s
        return s

    def get(self, sid):
        if not sid:
            return None
        with self._lock:
            s = self._sessions.get(sid)
            if s is None:
                return None
            t = time.time()
            if t - s.last_seen > self.idle or t - s.created > self.absolute:
                self._drop_locked(sid)
                return None
            s.last_seen = t
            return s

    def destroy(self, sid):
        with self._lock:
            self._drop_locked(sid)

    def destroy_user(self, user_id, except_sid=None) -> int:
        with self._lock:
            victims = [sid for sid, s in self._sessions.items() if s.user_id == user_id and sid != except_sid]
            for sid in victims:
                self._drop_locked(sid)
            return len(victims)

    def active_user_sessions(self, user_id) -> int:
        with self._lock:
            return sum(1 for s in self._sessions.values() if s.user_id == user_id)

    def _drop_locked(self, sid):
        s = self._sessions.pop(sid, None)
        if s is not None:
            s.keyring.clear()   # best effort: Python cannot guarantee memory wiping

    def _prune_locked(self):
        t = time.time()
        for sid in [k for k, s in self._sessions.items()
                    if t - s.last_seen > self.idle or t - s.created > self.absolute]:
            self._drop_locked(sid)
        if len(self._sessions) >= self.max_sessions:  # still full: evict oldest anonymous
            anon = sorted((s for s in self._sessions.values() if s.user_id is None), key=lambda s: s.last_seen)
            for s in anon[: max(1, len(anon) // 2)]:
                self._drop_locked(s.sid)
