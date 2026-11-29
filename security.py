"""
Briques de sécurité partagées (Flask + bot Telegram).

- client_ip()        : IP du client (X-Forwarded-For uniquement via ProxyFix, voir keepalive.py)
- RateLimiter/Lockout: limiteurs à mémoire BORNÉE (pas de croissance infinie => pas de DoS mémoire)
- hash_token/new_token: secrets d'appareil (seul le hachage SHA-256 est stocké côté serveur)
- AdminSessions      : sessions admin CÔTÉ SERVEUR (le cookie ne contient qu'un identifiant
                       aléatoire) => même si la clé de signature Flask fuit, un cookie forgé
                       ne donne aucun droit admin.
- scrub_env()        : retire tous les secrets de l'environnement des scripts utilisateurs.
- write_json_private : écriture atomique avec permissions 0600.
"""

import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time


# ==================== IP CLIENT ====================
def client_ip() -> str:
    """IP du client. keepalive.py applique ProxyFix(x_for=TRUSTED_PROXIES) : on ne lit donc
    JAMAIS X-Forwarded-For à la main (un client pourrait l'inventer pour contourner les limites)."""
    from flask import request
    return request.remote_addr or "unknown"


# ==================== SECRETS ====================
def new_token() -> str:
    return secrets.token_urlsafe(32)


def hash_token(token: str) -> str:
    return hashlib.sha256((token or "").encode("utf-8")).hexdigest()


def safe_equal(a: str, b: str) -> bool:
    return hmac.compare_digest(str(a).encode("utf-8"), str(b).encode("utf-8"))


# ==================== LIMITEURS (mémoire bornée) ====================
class RateLimiter:
    """Fenêtre glissante : au plus `limit` événements par `window` secondes et par clé."""

    def __init__(self, limit: int, window: float, max_keys: int = 5000):
        self.limit, self.window, self.max_keys = limit, window, max_keys
        self._hits = {}
        self._lock = threading.Lock()

    def _prune(self, now: float) -> None:
        if len(self._hits) <= self.max_keys:
            return
        for k in [k for k, v in self._hits.items() if not v or now - v[-1] > self.window]:
            self._hits.pop(k, None)
        while len(self._hits) > self.max_keys:  # toujours trop : on évince les plus anciennes
            oldest = min(self._hits, key=lambda k: self._hits[k][-1] if self._hits[k] else 0)
            self._hits.pop(oldest, None)

    def hit(self, key: str) -> bool:
        """Enregistre un événement ; False si la limite est dépassée."""
        now = time.time()
        with self._lock:
            hits = [t for t in self._hits.get(key, []) if now - t < self.window]
            if len(hits) >= self.limit:
                self._hits[key] = hits
                return False
            hits.append(now)
            self._hits[key] = hits
            self._prune(now)
            return True


class Lockout:
    """Verrouillage après `max_fail` échecs : la clé est bloquée `lock_s` secondes."""

    def __init__(self, max_fail: int, lock_s: float, max_keys: int = 5000):
        self.max_fail, self.lock_s, self.max_keys = max_fail, lock_s, max_keys
        self._rec = {}
        self._lock = threading.Lock()

    def locked(self, key: str) -> bool:
        with self._lock:
            rec = self._rec.get(key)
            return bool(rec and rec["until"] > time.time())

    def fail(self, key: str) -> None:
        now = time.time()
        with self._lock:
            rec = self._rec.setdefault(key, {"count": 0, "until": 0.0, "last": now})
            rec["count"] += 1
            rec["last"] = now
            if rec["count"] >= self.max_fail:
                rec["until"], rec["count"] = now + self.lock_s, 0
            if len(self._rec) > self.max_keys:
                for k in [k for k, v in self._rec.items() if v["until"] < now and now - v["last"] > self.lock_s]:
                    self._rec.pop(k, None)
                while len(self._rec) > self.max_keys:
                    self._rec.pop(next(iter(self._rec)), None)

    def reset(self, key: str) -> None:
        with self._lock:
            self._rec.pop(key, None)


# ==================== SESSIONS ADMIN CÔTÉ SERVEUR ====================
ADMIN_SESSION_TTL_S = int(os.environ.get("ADMIN_SESSION_HOURS") or 12) * 3600


class AdminSessions:
    def __init__(self):
        self._s = {}  # sha256(sid) -> {"user", "main", "exp"}
        self._lock = threading.Lock()

    def create(self, user: str, main: bool) -> str:
        sid = secrets.token_urlsafe(32)
        now = time.time()
        with self._lock:
            for k in [k for k, v in self._s.items() if v["exp"] < now]:
                self._s.pop(k, None)
            self._s[hash_token(sid)] = {"user": user, "main": bool(main), "exp": now + ADMIN_SESSION_TTL_S}
        return sid

    def get(self, sid):
        if not sid:
            return None
        key = hash_token(sid)
        with self._lock:
            rec = self._s.get(key)
            if not rec:
                return None
            if rec["exp"] < time.time():
                self._s.pop(key, None)
                return None
            return dict(rec)

    def revoke(self, sid) -> None:
        if sid:
            with self._lock:
                self._s.pop(hash_token(sid), None)

    def revoke_user(self, user: str) -> None:
        with self._lock:
            for k in [k for k, v in self._s.items() if v["user"] == user and not v["main"]]:
                self._s.pop(k, None)


admin_sessions = AdminSessions()


# ==================== ENVIRONNEMENT DES SCRIPTS ====================
_SECRET_NAME_RE = re.compile(r"(TOKEN|SECRET|PASSW|PASSWD|API_?KEY|PRIVATE|CREDENTIAL)", re.I)
_ALWAYS_REMOVED = {"ADMIN_IDS", "ALLOWED_DEVICE_IDS", "WEB_ADMIN_USER", "TELEGRAM_BOT_TOKEN",
                   "MURAD_SETUP_PASSWORD", "WEB_ADMIN_PASSWORD", "WEB_SECRET_KEY"}


def scrub_env(env: dict) -> dict:
    """Copie de `env` sans aucun secret du bot (token, mots de passe, clés, IDs admin)."""
    return {k: v for k, v in env.items()
            if k not in _ALWAYS_REMOVED and not _SECRET_NAME_RE.search(k)}


# ==================== FICHIERS PRIVÉS ====================
def write_json_private(path: str, data, **dump_kw) -> None:
    """Écriture atomique, permissions 0600 (illisible par les autres utilisateurs du système)."""
    tmp = f"{path}.{secrets.token_hex(4)}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, **dump_kw)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise


def clean_text(value, limit: int) -> str:
    """Texte inconnu (User-Agent...) : caractères de contrôle retirés + longueur bornée."""
    return re.sub(r"[\x00-\x1f\x7f]", "", str(value or ""))[:limit]
