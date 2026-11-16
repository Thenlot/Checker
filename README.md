# Checker

**Checker** est un outil de supervision réseau open source, pensé pour aider les
petites entreprises, associations ou petites collectivités à surveiller leur
infrastructure (switches, pare-feux, routeurs, serveurs, onduleurs, copieurs,
sites web...) via une **carte interactive et personnalisable**, sans dépendre
d'une solution SaaS externe.

## Fonctionnalités

- 🗺️ Carte réseau interactive (glisser-déposer, sites, équipements, liens)
- 📡 Supervision par ping avec intervalle et seuil d'erreur configurables par équipement
- 🟢🔴 État en temps réel (en ligne / hors ligne) de chaque équipement
- 📧 Alertes e-mail automatiques (panne + rétablissement) via un relais SMTP
- 📜 Journal détaillé des erreurs et rétablissements par équipement
- 💾 Export / import de la carte au format JSON (sauvegarde, migration, partage)
- 🔒 Authentification avec mot de passe initial aléatoire et changement obligatoire à la première connexion
- 🛡️ Données chiffrées au repos (AES-256-GCM), sessions à durée limitée, anti brute-force par IP
- 🐳 Déploiement simple via Docker / Docker Compose
- 🌐 Application web légère, aucune dépendance à un service tiers

## Architecture

```
.
├── backend/
│   └── server.cpp       # Serveur HTTP en C++ (API + ping + alertes SMTP)
├── frontend/
│   ├── index.html        # Interface web (carte, modales, authentification)
│   ├── script.js          # Logique client (carte SVG, appels API, import/export)
│   └── style.css          # Feuille de style
├── tests/                 # Tests de sécurité automatisés
├── Dockerfile
├── docker-entrypoint.sh   # Prépare le volume puis abandonne les droits root
├── docker-compose.yaml
├── docker-compose.https.yaml  # Variante HTTPS (Caddy)
└── Caddyfile
```

Dans l'image Docker, `frontend/` est copié dans `/app/public/` : c'est le **seul**
dossier servi par le serveur HTTP. Le dossier `data/` n'est jamais exposé.

Le serveur est une application C++ autonome (aucun framework externe requis à
l'exécution) qui sert à la fois l'API REST et les fichiers statiques du frontend.
Les données (sites, équipements, liens, journaux, paramètres SMTP) sont
persistées sur disque dans le dossier `data/`.

## Où placer les fichiers

Tout le projet doit tenir dans **un seul dossier** (ici `Checker/`), avec exactement
cette organisation. Docker construit l'image à partir de ce dossier : un fichier au mauvais
endroit fait échouer le build.

```
Checker/
├── Dockerfile
├── docker-compose.yaml
├── docker-compose.https.yaml    (optionnel : HTTPS)
├── Caddyfile                    (optionnel : HTTPS)
├── docker-entrypoint.sh
├── README.md  SECURITY.md  LICENSE
├── .dockerignore  .gitignore
├── backend/
│   ├── server.cpp
│   └── httplib.h                <- à côté de server.cpp
├── frontend/
│   ├── index.html
│   ├── script.js
│   ├── style.css
│   └── logo.png                 (facultatif : votre logo)
└── tests/
    └── test_security.py
```

Les fichiers `.dockerignore` et `.gitignore` commencent par un point : ils sont masqués,
affichez-les avec `ls -a`.

### Nouvelle installation

```bash
cd Checker
docker compose up -d --build
```

### Mise à jour d'une installation existante

Si votre dossier actuel contient les fichiers « à plat » (`server.cpp`, `index.html`... côte à
côte), recopiez le contenu du zip par-dessus, puis supprimez les anciens fichiers à la racine :

```bash
cd ~/Checker                          # votre dossier actuel
docker compose down                   # JAMAIS "-v" : cela supprimerait vos données
docker compose up -d --build
docker compose logs checker           # nouveau mot de passe éventuel
```

Vos données (volume `checker_data`) sont conservées. Si vous aviez un `logo.png`, placez-le
dans `frontend/`.

## Démarrage rapide (Docker)

```bash
git clone <url-de-votre-fork>
cd Checker
docker compose up -d --build
docker compose logs checker      # récupérer le mot de passe initial
```

L'application est alors accessible sur **http://localhost:8081**.

Au tout premier démarrage, un compte `admin` est créé avec un **mot de passe
aléatoire affiché une seule fois dans les logs** (commande ci-dessus). L'application
vous impose de le changer dès la première connexion, et le serveur refuse toute
autre requête tant que ce n'est pas fait. Vous pouvez aussi imposer le mot de passe
initial avec la variable `CHECKER_ADMIN_PASSWORD`.

> **Sans HTTPS, le mot de passe et le jeton de session circulent en clair sur le
> réseau.** Pour tout usage autre qu'un test local, utilisez la variante HTTPS
> (voir ci-dessous).

## Configuration

Vous pouvez ajouter votre propre logo en plaçant un fichier `logo.png` dans
le dossier `frontend/` avant de construire l'image (il est référencé par
`index.html`).

Les alertes e-mail se configurent directement depuis l'interface
(⚙ *Paramètre Alertes e-mail*) : hôte et port du relais SMTP, adresse
d'expédition et destinataires.

## Sécurité

### HTTPS

```bash
CHECKER_DOMAIN=supervision.exemple.fr docker compose -f docker-compose.https.yaml up -d --build
```

Caddy obtient le certificat automatiquement et Checker n'est alors plus publié
directement. Sur un réseau local sans nom de domaine public, décommentez `tls internal`
dans le `Caddyfile`. Dans cette configuration, `CHECKER_TRUST_PROXY=1` est activé pour que
le blocage anti brute-force s'applique à l'adresse réelle de chaque client.
**N'activez cette variable que si Checker n'est joignable que par le proxy.**

### Clé de chiffrement hors du volume (recommandé)

Par défaut, la clé de chiffrement est stockée dans `data/data.key`, à côté des données :
une copie du volume contient donc la clé *et* les données. Pour les séparer :

```bash
mkdir -p secrets && openssl rand -hex 32 > secrets/checker_key && chmod 600 secrets/checker_key
```

puis décommentez les lignes `CHECKER_DATA_KEY_FILE` et `secrets` dans `docker-compose.yaml`.
La variable `CHECKER_DATA_KEY` (64 caractères hexadécimaux) est aussi acceptée.

**Migrer une installation existante** : mettez dans la clé externe le contenu actuel de
`data/data.key` (`docker compose exec checker od -An -tx1 -v data/data.key | tr -d ' \n'`),
redémarrez, puis supprimez `data/data.key`. Si la clé fournie est différente de celle des
données, ou invalide, le serveur **refuse de démarrer** au lieu d'écraser vos données.

**Sauvegardez cette clé** : sans elle, les données chiffrées sont irrécupérables.

### Variables d'environnement

| Variable | Rôle |
|---|---|
| `CHECKER_ADMIN_PASSWORD` | Mot de passe initial (premier démarrage uniquement ; 8 caractères minimum). Changement tout de même exigé. |
| `CHECKER_DATA_KEY` / `CHECKER_DATA_KEY_FILE` | Clé de chiffrement externe (voir ci-dessus). |
| `CHECKER_TRUST_PROXY` | `1` derrière un reverse proxy de confiance (lit `X-Forwarded-For`). |
| `CHECKER_PUBLIC_DIR` | Dossier de l'interface web (défaut : `public`). Le démarrage est refusé s'il contient `data/`. |

### Ce qui est en place

- Seul le dossier `public/` est servi ; `data/` et le binaire ne sont jamais accessibles.
- Mot de passe initial aléatoire ; mots de passe triviaux refusés ; PBKDF2-HMAC-SHA256.
- Sessions : expiration après 8 h d'inactivité et 24 h maximum ; flux temps réel ouvert
  par un ticket à usage unique (le jeton de session n'apparaît jamais dans une URL).
- Blocage anti brute-force par adresse IP (60 s, doublé à chaque série, 15 min maximum).
  Les échecs sont écrits dans les logs (`[SECURITE] Échec de connexion depuis ...`),
  utilisables avec fail2ban.
- Hôtes/IP, adresses e-mail et textes validés côté serveur (pas d'injection dans `ping` ni
  dans les commandes ou en-têtes SMTP) ; contenu des e-mails HTML échappé.
- En-têtes de sécurité (CSP, `X-Frame-Options`, `nosniff`...), taille des requêtes limitée.
- Conteneur sans root, avec uniquement les droits nécessaires au ping.

### Limites connues

- Le relais SMTP se parle en clair, sans STARTTLS ni authentification : à réserver à un
  relais interne de confiance.
- Un seul compte administrateur, pas de rôles.
- La CSP autorise encore les scripts inline (`onclick="..."` dans `index.html`).

Voir aussi [SECURITY.md](SECURITY.md).

## Tests

```bash
g++ -O1 -std=c++17 backend/server.cpp -o Checker_server -lssl -lcrypto -lpthread
python3 tests/test_security.py
```

La suite démarre de vrais serveurs temporaires (ports 8080) et vérifie l'authentification,
la validation des entrées, la gestion des clés et l'expiration des sessions.

## Build manuel (sans Docker)

```bash
g++ -O2 -std=c++17 backend/server.cpp -o Checker_server -lssl -lcrypto -lpthread
CHECKER_PUBLIC_DIR=frontend ./Checker_server
```

Dépendances système : OpenSSL (`libssl-dev`), et `iputils-ping` disponible
dans le `PATH` pour la supervision par ping.

## Contribuer

Les contributions sont les bienvenues : rapports de bugs, suggestions de
fonctionnalités, ou pull requests. N'hésitez pas à ouvrir une *issue* pour
en discuter avant un développement conséquent.

## Licence

Ce projet est distribué sous licence MIT — voir le fichier [LICENSE](LICENSE).
