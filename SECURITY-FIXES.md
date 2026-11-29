# Correctifs de sécurité

| # | Faille | Correctif |
|---|--------|-----------|
| 1 | Fuite du token / privilèges admin | `WEB_ADMIN_PASSWORD`, `ADMIN_IDS`, clés et tout `*TOKEN*/*SECRET*/*PASSW*` retirés de l'environnement des scripts (Telegram **et** web) ; garde d'exécution (hook d'audit) interdisant aux scripts non-admin de lire les fichiers de `DATA_DIR` et `/proc/*/environ` ; plus d'admin Telegram codé en dur ; `/api/admin/add-admin-id` réservé à l'admin principal ; code non-admin web limité (seul l'admin principal exécute sans garde). |
| 2 | Service interne exposé | `EXTRA_PORTS` désactivé par défaut ; `/api/status` minimal ; `/api/system-info` réduit pour les non-admins ; domaine public mémorisé une seule fois (plus de SSRF via l'en-tête `Host`) ; dossiers de scripts liés à l'appareil propriétaire (plus d'IDOR). |
| 3 | Mot de passe codé en dur | `moon2026` supprimé : mot de passe aléatoire à chaque démarrage si `MURAD_SETUP_PASSWORD` est vide. |
| 4 | Fuite IP / User-Agent | IP lue uniquement via `ProxyFix` (`TRUSTED_PROXIES`) ; IP/UA effacés dès que la demande est traitée et purgés après 24 h ; fichiers JSON en `0600` ; Dockerfile n'ouvre plus `/app` à tous ; géolocalisation serveur en HTTPS seulement (`DISABLE_GEOIP=1` possible). |
| 5 | API d'enregistrement / DoS | Limites par IP, globales et de notifications Telegram ; plafond de demandes en attente par IP ; expiration 24 h ; limiteurs à mémoire bornée. |
| 6 | Usurpation d'appareil | L'identifiant devient public et généré par le serveur ; la preuve est un secret aléatoire en cookie HttpOnly (seul son SHA-256 est stocké), lié lors de l'approbation Telegram. |
| 7 | Faille logique admin | Verrouillage par IP **et** par utilisateur, vérifications sans court-circuit, sessions révoquées à la suppression/changement de mot de passe d'un sous-admin, déconnexion en POST, rejet des requêtes `Sec-Fetch-Site: cross-site`. |
| 8 | Cookies | `Secure` automatique en HTTPS (ou forcé via `SESSION_COOKIE_SECURE`), `HttpOnly`, `SameSite=Strict`, durée 12 h, en-têtes de sécurité (HSTS, nosniff, X-Frame-Options...). |
| 9 | Falsification de session | Sessions admin **côté serveur** : le cookie ne porte qu'un identifiant aléatoire ; une clé de signature divulguée ne suffit plus. La clé n'est plus écrite sur disque (`WEB_SECRET_KEY` optionnelle). |

## Limites connues
- Les scripts utilisateurs tournent sous le même utilisateur système que le bot : aucune garde logicielle Python n'est une vraie isolation (ctypes, binaires externes...). Pour une isolation réelle : conteneur/utilisateur séparé par script.
- Les identifiants d'appareil ajoutés à la main (ou via `ALLOWED_DEVICE_IDS`) sont liés au premier appareil qui les présente ; préférez l'approbation depuis Telegram.
- Les sessions admin sont en mémoire : un redémarrage déconnecte les admins.
- L'ancien `APP_URL` écrit dans le Dockerfile n'est pas un secret mais est propre à votre déploiement.
