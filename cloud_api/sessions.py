"""Server-side session tokens with expiry and logout revocation."""
import hashlib
import secrets
import threading
import time


class SessionStore:
    def __init__(self, ttl=900, clock=time.time, secure=True):
        self.ttl, self.clock, self.secure = ttl, clock, secure
        self._s = {}
        self._lock = threading.Lock()

    @staticmethod
    def _h(token):
        # Store only a hash, so raw tokens never sit in server memory or logs.
        return hashlib.sha256(token.encode()).hexdigest()

    def login(self, user):
        token = secrets.token_urlsafe(32)
        exp = self.clock() + self.ttl
        with self._lock:
            self._s[self._h(token)] = {'user': user, 'exp': exp, 'revoked': False}
        return token, exp

    def validate(self, token):
        """Return (user, None) if valid, else (None, reason)."""
        with self._lock:
            s = self._s.get(self._h(token or ''))
        if s is None:
            return None, 'invalid_token'
        if self.secure:  # vulnerable mode skips both checks
            if s['revoked']:
                return None, 'token_revoked'
            if self.clock() >= s['exp']:
                return None, 'token_expired'
        return s['user'], None

    def revoke(self, token):
        with self._lock:
            s = self._s.get(self._h(token or ''))
            if s:
                s['revoked'] = True