"""
Stockage persistant et thread-safe pour l'interface web :
appareils autorisés / bannis, demandes d'accès en attente, comptes admin web.

Fichiers JSON (permissions 0600) dans DATA_DIR. Utilisé à la fois par Flask (threads) et par le
bot Telegram (boutons ✅ ❌ 🚫).

Identité d'un appareil (anti-usurpation) :
  - l'identifiant « simple_id » (16 hex) est PUBLIC : il est affiché à l'écran, dans Telegram, dans
    la liste admin. Il n'est donc jamais une preuve d'identité ;
  - la preuve est un SECRET aléatoire (cookie HttpOnly) émis par le serveur à la première demande ;
    seul son hachage SHA-256 est stocké. Un appareil n'est « autorisé » que s'il présente le secret
    lié à son identifiant.
  - Les identifiants ajoutés à la main (panneau admin / ALLOWED_DEVICE_IDS) n'ont pas encore de secret :
    ils sont liés au PREMIER appareil qui les présente (trust-on-first-use). Préférez l'approbation
    depuis Telegram, qui lie directement le secret du demandeur.
"""

import json
import os
import re
import secrets
import threading
import time
from datetime import datetime

from werkzeug.security import check_password_hash, generate_password_hash

from keepalive import DATA_DIR, add_log
from security import RateLimiter, clean_text, hash_token, safe_equal, write_json_private

_lock = threading.RLock()

ALLOWED_FILE = os.path.join(DATA_DIR, "allowed_devices.json")
BANNED_FILE = os.path.join(DATA_DIR, "banned_users.json")
PENDING_FILE = os.path.join(DATA_DIR, "pending_requests.json")
WEBADMINS_FILE = os.path.join(DATA_DIR, "web_admins.json")
OWNERS_FILE = os.path.join(DATA_DIR, "folder_owners.json")

DEVICE_ID_RE = re.compile(r"^[0-9a-f]{16}$")
MAX_PENDING = 100                 # plafond global de demandes en attente
MAX_PENDING_PER_IP = 3            # demandes en attente simultanées par IP
MAX_NEW_REQUESTS_PER_IP = 5       # par heure et par IP
PENDING_TTL_S = 24 * 3600         # une demande non traitée expire après 24 h
PROCESSED_TTL_S = 24 * 3600       # les demandes traitées sont purgées après 24 h

_ip_limiter = RateLimiter(MAX_NEW_REQUESTS_PER_IP, 3600)
_global_limiter = RateLimiter(30, 600)     # au plus 30 nouvelles demandes / 10 min, toutes IP confondues
_notify_limiter = RateLimiter(10, 600)     # au plus 10 notifications Telegram / 10 min (anti-spam admins)

_notifier = None                  # callback(req: dict) appelé pour chaque nouvelle demande


def set_notifier(cb) -> None:
    global _notifier
    _notifier = cb


# ==================== FICHIERS ====================
def _load(path, default):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def _save(path, data) -> None:
    try:
        write_json_private(path, data, indent=2, ensure_ascii=False)
    except OSError as e:
        add_log(f"[WebStore] cannot write {path}: {e}")


def norm(device_id) -> str:
    return str(device_id or "").strip().lower()


_allowed = _load(ALLOWED_FILE, {})
_allowed.setdefault("allowed_ids", [])
_allowed.setdefault("added_dates", {})
_allowed.setdefault("token_hashes", {})     # device_id -> sha256(secret)
_banned_data = _load(BANNED_FILE, {})
_banned = set(_banned_data.get("banned", []))
_banned_tokens = dict(_banned_data.get("banned_tokens", {}))   # sha256(secret) -> device_id
_pending = _load(PENDING_FILE, {})
_webadmins = _load(WEBADMINS_FILE, {"sub_admins": {}})
_webadmins.setdefault("sub_admins", {})
_owners = _load(OWNERS_FILE, {})

# Appareils autorisés au premier démarrage (variable d'environnement, facultatif)
for _d in (os.environ.get("ALLOWED_DEVICE_IDS") or "").replace(" ", "").split(","):
    _d = norm(_d)
    if DEVICE_ID_RE.match(_d) and _d not in _allowed["allowed_ids"]:
        _allowed["allowed_ids"].append(_d)
        _allowed["added_dates"][_d] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
_save(ALLOWED_FILE, _allowed)


def _save_banned() -> None:
    _save(BANNED_FILE, {"banned": sorted(_banned), "banned_tokens": _banned_tokens})


# ==================== APPAREILS ====================
def new_device_id() -> str:
    """Identifiant public aléatoire généré par le SERVEUR (plus d'empreinte de navigateur devinable)."""
    return secrets.token_hex(8)


def is_allowed(device_id) -> bool:
    d = norm(device_id)
    with _lock:
        return d in _allowed["allowed_ids"]


def is_banned(device_id) -> bool:
    with _lock:
        return str(device_id) in _banned or norm(device_id) in _banned


def device_state(token: str, claimed_id: str = ""):
    """Statut d'un appareil d'après son SECRET. Retourne (état, device_id).

    état : "allowed" | "banned" | "pending" | "unknown".
    « allowed » n'est accordé que si le secret présenté correspond à l'appareil : connaître
    ou deviner le simple_id ne suffit plus (usurpation d'appareil impossible).
    `claimed_id` ne sert qu'à lier (une fois) un identifiant ajouté manuellement et non encore lié.
    """
    th = hash_token(token) if token else ""
    claimed = norm(claimed_id)
    with _lock:
        if th and th in _banned_tokens:
            return "banned", _banned_tokens[th]
        if th:
            for did, h in _allowed["token_hashes"].items():
                if safe_equal(h, th) and did in _allowed["allowed_ids"]:
                    if is_banned(did):
                        return "banned", did
                    return "allowed", did
        # liaison unique d'un identifiant pré-autorisé (ajout manuel / ALLOWED_DEVICE_IDS)
        if (th and DEVICE_ID_RE.match(claimed) and claimed in _allowed["allowed_ids"]
                and claimed not in _allowed["token_hashes"] and not is_banned(claimed)):
            _allowed["token_hashes"][claimed] = th
            _save(ALLOWED_FILE, _allowed)
            add_log(f"[WebStore] pre-authorised device {claimed} bound to its first secret")
            return "allowed", claimed
        if th:
            for r in _pending.values():
                if r.get("status") == "pending" and safe_equal(r.get("token_hash", ""), th):
                    return "pending", r["simple_id"]
    return "unknown", ""


def allowed_list() -> list:
    with _lock:
        return [{"id": i, "added_date": _allowed["added_dates"].get(i, ""),
                 "bound": i in _allowed["token_hashes"]}
                for i in _allowed["allowed_ids"]]


def add_allowed(device_id, token_hash=None) -> bool:
    d = norm(device_id)
    with _lock:
        if token_hash:
            _allowed["token_hashes"][d] = token_hash
        if d in _allowed["allowed_ids"]:
            _save(ALLOWED_FILE, _allowed)
            return False
        _allowed["allowed_ids"].append(d)
        _allowed["added_dates"][d] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        _banned.discard(d)
        for h in [h for h, i in _banned_tokens.items() if i == d]:
            _banned_tokens.pop(h, None)
        _save(ALLOWED_FILE, _allowed)
        _save_banned()
        return True


def remove_allowed(device_id) -> bool:
    d = norm(device_id)
    with _lock:
        if d not in _allowed["allowed_ids"]:
            return False
        _allowed["allowed_ids"].remove(d)
        _allowed["added_dates"].pop(d, None)
        _allowed["token_hashes"].pop(d, None)
        _save(ALLOWED_FILE, _allowed)
        return True


def ban(ident) -> None:
    """Bannit un appareil ou un identifiant utilisateur (retire l'accès, y compris par secret)."""
    i = str(ident).strip()
    low = i.lower()
    with _lock:
        _banned.add(i)
        _banned.add(low)
        h = _allowed["token_hashes"].pop(low, None)
        if h:
            _banned_tokens[h] = low
        for r in _pending.values():
            if r.get("simple_id") == low and r.get("token_hash"):
                _banned_tokens[r["token_hash"]] = low
        if low in _allowed["allowed_ids"]:
            _allowed["allowed_ids"].remove(low)
            _allowed["added_dates"].pop(low, None)
        _save(ALLOWED_FILE, _allowed)
        _save_banned()


def unban(ident) -> None:
    i = str(ident).strip()
    with _lock:
        _banned.discard(i)
        _banned.discard(i.lower())
        for h in [h for h, d in _banned_tokens.items() if d == i.lower()]:
            _banned_tokens.pop(h, None)
        _save_banned()


def banned_list() -> list:
    with _lock:
        return sorted(_banned)


# ==================== PROPRIÉTÉ DES DOSSIERS WEB ====================
def folder_owner_ok(folder: str, device_id: str) -> bool:
    """Un dossier de scripts web appartient au premier appareil qui l'utilise : un autre appareil
    ne peut ni lire, ni lancer, ni supprimer les scripts d'autrui en devinant son user_id."""
    with _lock:
        owner = _owners.get(folder)
        if owner is None:
            _owners[folder] = device_id
            _save(OWNERS_FILE, _owners)
            return True
        return owner == device_id


# ==================== DEMANDES EN ATTENTE ====================
def _purge_locked() -> None:
    now = datetime.now()
    changed = False
    for k, v in list(_pending.items()):
        try:
            age = (now - datetime.fromisoformat(v.get("processed_date") or v.get("date"))).total_seconds()
        except (TypeError, ValueError):
            age = PENDING_TTL_S + 1
        if v.get("status") == "pending" and age > PENDING_TTL_S:
            _pending.pop(k, None)
            changed = True
        elif v.get("status") != "pending" and age > PROCESSED_TTL_S:
            _pending.pop(k, None)
            changed = True
    if changed:
        _save(PENDING_FILE, _pending)


def add_pending(ip, user_agent, token_hash):
    """Crée une demande (l'identifiant public est généré ici). Retourne (dict, None) ou (None, raison)."""
    with _lock:
        _purge_locked()
        pend = [r for r in _pending.values() if r.get("status") == "pending"]
        if len(pend) >= MAX_PENDING:
            return None, "too_many"
        if sum(1 for r in pend if r.get("ip_address") == ip) >= MAX_PENDING_PER_IP:
            return None, "rate_limited"
        if not _ip_limiter.hit(ip) or not _global_limiter.hit("all"):
            return None, "rate_limited"
        rid = secrets.token_hex(4)
        req = {
            "request_id": rid, "simple_id": new_device_id(), "token_hash": token_hash,
            "ip_address": clean_text(ip, 64), "user_agent": clean_text(user_agent, 120) or "unknown",
            "date": datetime.now().isoformat(), "status": "pending",
        }
        _pending[rid] = req
        _save(PENDING_FILE, _pending)
    if _notifier and _notify_limiter.hit("notify"):
        try:
            _notifier({k: v for k, v in req.items() if k != "token_hash"})
        except Exception as e:
            add_log(f"[WebStore] notifier failed: {e}")
    return req, None


def get_request(rid):
    with _lock:
        r = _pending.get(rid)
        return dict(r) if r else None


def set_status(rid, status, by="") -> bool:
    with _lock:
        r = _pending.get(rid)
        if not r:
            return False
        r["status"] = status
        r["processed_by"] = str(by)
        r["processed_date"] = datetime.now().isoformat()
        # minimisation des données : IP / User-Agent / secret ne servent plus une fois la demande traitée
        r["ip_address"] = None
        r["user_agent"] = None
        r["token_hash"] = ""
        _save(PENDING_FILE, _pending)
        return True


def pending_list() -> list:
    with _lock:
        _purge_locked()
        return [{k: v for k, v in r.items() if k != "token_hash"}
                for r in _pending.values() if r.get("status") == "pending"]


def counts() -> dict:
    with _lock:
        out = {"allowed": len(_allowed["allowed_ids"]), "banned": len(_banned),
               "pending": 0, "accepted": 0, "rejected": 0}
        for v in _pending.values():
            s = v.get("status")
            if s in out:
                out[s] += 1
        return out


# ==================== ADMINS WEB ====================
def sub_admins_public() -> dict:
    with _lock:
        return {u: {"added_date": v.get("added_date", "")} for u, v in _webadmins["sub_admins"].items()}


def add_sub_admin(username, password) -> None:
    with _lock:
        _webadmins["sub_admins"][username] = {
            "pw_hash": generate_password_hash(password),
            "added_date": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        }
        _save(WEBADMINS_FILE, _webadmins)


def remove_sub_admin(username) -> bool:
    with _lock:
        if username not in _webadmins["sub_admins"]:
            return False
        del _webadmins["sub_admins"][username]
        _save(WEBADMINS_FILE, _webadmins)
        return True


_DUMMY_HASH = generate_password_hash(secrets.token_hex(8))


def sub_admin_exists(username) -> bool:
    with _lock:
        return username in _webadmins["sub_admins"]


def check_sub_admin(username, password) -> bool:
    with _lock:
        rec = _webadmins["sub_admins"].get(username)
    # Un hachage est toujours calculé (même si le compte n'existe pas) : pas d'énumération par le temps de réponse
    ok = check_password_hash(rec["pw_hash"] if rec else _DUMMY_HASH, password)
    return bool(rec and ok)
