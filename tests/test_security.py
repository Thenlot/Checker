#!/usr/bin/env python3
"""Tests de sécurité de Checker : lance de vrais serveurs et vérifie chaque protection."""
import http.client, json, os, re, shutil, signal, socket, subprocess, sys, time

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
NEW = os.environ.get("CHECKER_BIN", os.path.join(ROOT, "Checker_server"))
OLD = os.environ.get("CHECKER_OLD_BIN", "")   # binaire d'une ancienne version (optionnel : active le scénario [B])
SHORT = "/tmp/checker_short_sessions"
PUB = os.path.join(ROOT, "frontend")
PORT = 8080
RESULTS = []


def check(name, cond, detail=""):
    RESULTS.append(bool(cond))
    print(("  PASS  " if cond else "  FAIL  ") + name + ((" -> " + str(detail)) if (detail and not cond) else ""))


class Srv:
    def __init__(self, workdir, binary=NEW, env=None, public=True):
        self.dir, self.binary, self.env, self.public = workdir, binary, env or {}, public
        self.proc = None

    def start(self, wait=True):
        os.makedirs(self.dir, exist_ok=True)
        shutil.copy(self.binary, os.path.join(self.dir, "Checker_server"))
        if self.public:
            pdir = os.path.join(self.dir, "public")
            if not os.path.isdir(pdir):
                shutil.copytree(PUB, pdir)
        env = dict(os.environ)
        env.update(self.env)
        self.logf = open(os.path.join(self.dir, "server.log"), "ab")
        self.proc = subprocess.Popen(["./Checker_server"], cwd=self.dir, env=env,
                                     stdout=self.logf, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
        if not wait:
            return
        for _ in range(60):
            if self.proc.poll() is not None:
                return
            try:
                socket.create_connection(("127.0.0.1", PORT), timeout=0.3).close()
                return
            except OSError:
                time.sleep(0.1)

    def log(self):
        self.logf.flush()
        return open(os.path.join(self.dir, "server.log"), encoding="utf-8", errors="replace").read()

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        return self.proc.returncode if self.proc else None


def req(method, path, body=None, token=None, headers=None, raw=None):
    c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=10)
    h = dict(headers or {})
    if token:
        h["Authorization"] = "Bearer " + token
    data = raw
    if body is not None:
        data = json.dumps(body)
        h["Content-Type"] = "application/json"
    c.request(method, path, body=data, headers=h)
    r = c.getresponse()
    txt = r.read().decode("utf-8", "replace")
    hd = {k.lower(): v for k, v in r.getheaders()}
    c.close()
    try:
        js = json.loads(txt)
    except Exception:
        js = None
    return r.status, hd, txt, js


def login(user, pw, headers=None):
    return req("POST", "/api/login", {"user": user, "pass": pw}, headers=headers)


def initial_password(log):
    m = re.search(r"Mot de passe : (\S+)", log)
    return m.group(1) if m else None


def fresh(path):
    shutil.rmtree(path, ignore_errors=True)
    return path


# =====================================================================
def scenario_main():
    print("\n[A] Premier démarrage, authentification, validation des entrées")
    srv = Srv(fresh("/tmp/t_main"))
    srv.start()
    try:
        log = srv.log()
        pw0 = initial_password(log)
        check("mot de passe initial aléatoire affiché dans les logs", pw0 and len(pw0) == 16, log[:200])
        check("'admin123' n'est plus accepté", login("admin", "admin123")[0] == 401)
        st, _, _, js = login("admin", pw0)
        check("connexion avec le mot de passe initial", st == 200 and js and js.get("mustChangePassword") is True)
        tok0 = js["token"]

        # --- obligation de changer le mot de passe appliquée CÔTÉ SERVEUR
        check("session 'à changer' refusée sur /api/sites", req("GET", "/api/sites", token=tok0)[0] == 401)
        check("session 'à changer' refusée sur /api/machines", req("GET", "/api/machines", token=tok0)[0] == 401)
        check("session 'à changer' refusée sur /api/settings", req("GET", "/api/settings", token=tok0)[0] == 401)
        check("session 'à changer' refusée pour écrire un site",
              req("POST", "/api/sites", {"name": "x", "logoUrl": "generique", "x": 1, "y": 1}, token=tok0)[0] == 401)
        check("session 'à changer' ne peut pas ouvrir le flux temps réel", req("POST", "/api/events-ticket", token=tok0)[0] == 401)

        # --- changement de mot de passe : refus des mots de passe faibles
        def chg(cur, new, tok=tok0):
            return req("POST", "/api/change-password", {"currentPassword": cur, "newPassword": new}, token=tok)
        check("refus: trop court", chg(pw0, "abc")[0] == 400)
        check("refus: 'admin123'", chg(pw0, "admin123")[0] == 400)
        check("refus: 'Password' (casse ignorée)", chg(pw0, "Password")[0] == 400)
        check("refus: même caractère répété", chg(pw0, "aaaaaaaaaa")[0] == 400)
        check("refus: identique à l'actuel", chg(pw0, pw0)[0] == 400)
        check("refus: mot de passe actuel faux", chg("pas-le-bon", "Nouveau-MdP-2026")[0] == 401)

        # mot de passe avec guillemet, antislash et accent : il doit être pris EN ENTIER
        STRONG = 'Str"ong\\Pass12é€'
        st, _, txt, _ = chg(pw0, STRONG)
        check("changement avec guillemet, antislash et accents accepté", st == 200, txt)
        check("la session courante reste valide et n'est plus 'à changer'", req("GET", "/api/sites", token=tok0)[0] == 200)
        check("l'ancien mot de passe ne marche plus", login("admin", pw0)[0] == 401)
        # variantes tronquées (ce que l'ancien code aurait réellement stocké)
        check("le mot de passe tronqué au guillemet ne marche pas", login("admin", "Str")[0] == 401)
        st, _, _, js = login("admin", STRONG)
        check("reconnexion avec le mot de passe complet (guillemet, \\, accents)", st == 200 and js.get("mustChangePassword") is False)
        tokA = js["token"]
        # même mot de passe encodé comme le fait un navigateur (UTF-8 brut, pas \uXXXX)
        raw = '{"user":"admin","pass":"Str\\"ong\\\\Pass12é€"}'.encode("utf-8")
        st, *_ = req("POST", "/api/login", raw=raw, headers={"Content-Type": "application/json"})
        check("même mot de passe envoyé en UTF-8 brut (comme un navigateur)", st == 200)

        # --- validation des hôtes (injection d'option / de commande dans ping)
        st, _, _, site = req("POST", "/api/sites", {"name": 'Ma "maison" \\ test', "logoUrl": "generique", "x": 50, "y": 50}, token=tokA)
        check("création d'un site dont le nom contient guillemets et antislash", st == 200 and site["name"] == 'Ma "maison" \\ test', site)
        sid = site["id"]

        def addm(host, **kw):
            body = {"siteId": sid, "name": "Eq", "type": "Serveur", "hostOrIp": host, "port": 80,
                    "pingInterval": 10, "errorThreshold": 1, "x": 10, "y": 10}
            body.update(kw)
            return req("POST", "/api/machines", body, token=tokA)
        for bad in ["-f", "--help", "-I eth0", "8.8.8.8;id", "a b", "$(id)", "`id`", "x|y", "a&b", "../etc", "", "\"x\"", "-"]:
            check("hôte refusé: %r" % bad, addm(bad)[0] == 400, addm(bad)[2][:80])
        for good in ["8.8.8.8", "127.0.0.1", "mon-serveur.exemple.fr", "srv_01.local", "::1", "2001:db8::1"]:
            st, *_ = addm(good)
            check("hôte accepté: %r" % good, st == 200)
        st, _, _, m = addm("127.0.0.1", name='A\r\nBcc: x@y.z "q"', type="Switch")
        check("retours à la ligne retirés du nom", st == 200 and "\n" not in m["name"] and "\r" not in m["name"], m)
        st, _, _, m = addm("127.0.0.1", pingInterval=0, errorThreshold=99999999)
        check("intervalle borné (>=1) et seuil borné (<=1000)", st == 200 and m["pingInterval"] >= 1 and m["errorThreshold"] <= 1000, m)
        st, _, _, m = addm("127.0.0.1", name="N" * 5000, type="T" * 500)
        check("longueurs bornées", st == 200 and len(m["name"].encode()) <= 100 and len(m["type"].encode()) <= 40, (len(m["name"]), len(m["type"])))
        # modification (PUT) : mêmes règles
        st, *_ = req("PUT", "/api/machines/details", {"id": m["id"], "siteId": sid, "name": "ok", "type": "Switch",
                     "hostOrIp": "-f", "port": 80, "pingInterval": 10, "errorThreshold": 1}, token=tokA)
        check("PUT: hôte '-f' refusé", st == 400)
        st, *_ = req("PUT", "/api/machines/details", {"id": m["id"], "siteId": sid, "name": "ok", "type": "Switch",
                     "hostOrIp": "10.0.0.9", "port": 80, "pingInterval": 10, "errorThreshold": 1}, token=tokA)
        check("PUT: hôte valide accepté", st == 200)
        st, _, txt, lst = req("GET", "/api/machines", token=tokA)
        check("GET machines renvoie du JSON valide", st == 200 and isinstance(lst, list), txt[:100])

        # --- paramètres SMTP : injection de commandes / d'en-têtes
        base = {"relayHost": "smtp.exemple.fr", "relayPort": 25, "fromEmail": "sup@exemple.fr", "toEmail": "a@exemple.fr; b@exemple.fr"}
        def put_settings(**kw):
            b = dict(base); b.update(kw)
            return req("PUT", "/api/settings", b, token=tokA)
        check("SMTP: configuration valide acceptée", put_settings()[0] == 200)
        check("SMTP: injection CRLF dans l'expéditeur refusée", put_settings(fromEmail="a@b.fr\r\nRCPT TO:<x@y.z>")[0] == 400)
        check("SMTP: chevrons dans un destinataire refusés", put_settings(toEmail="<a@b.fr>")[0] == 400)
        check("SMTP: espace dans l'hôte du relais refusé", put_settings(relayHost="evil host")[0] == 400)
        check("SMTP: hôte du relais commençant par '-' refusé", put_settings(relayHost="-bad")[0] == 400)
        check("SMTP: deux '@' refusés", put_settings(toEmail="a@b@c.fr")[0] == 400)

        # --- flux temps réel : ticket à usage unique, plus de jeton dans l'URL
        st, _, _, js = req("POST", "/api/events-ticket", token=tokA)
        ticket = js["ticket"] if js else ""
        check("ticket SSE délivré", st == 200 and len(ticket) == 48)
        c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=5)
        c.request("GET", "/api/events?ticket=" + ticket)
        r = c.getresponse()
        check("flux SSE ouvert avec le ticket", r.status == 200 and "text/event-stream" in (r.getheader("Content-Type") or ""))
        check("flux SSE: Cache-Control no-cache (pas de doublon)", r.getheader("Cache-Control") == "no-cache", r.getheader("Cache-Control"))
        c.close()
        check("ticket déjà utilisé refusé", req("GET", "/api/events?ticket=" + ticket)[0] == 401)
        check("ancien mode '?token=' refusé", req("GET", "/api/events?token=" + tokA)[0] == 401)
        check("ticket inventé refusé", req("GET", "/api/events?ticket=" + "0" * 48)[0] == 401)

        # --- fermeture du flux à la déconnexion
        st, _, _, js = req("POST", "/api/events-ticket", token=tokA)
        c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=30)
        c.request("GET", "/api/events?ticket=" + js["ticket"])
        r = c.getresponse()
        st, _, _, jb = login("admin", STRONG)
        tokB = jb["token"]
        req("POST", "/api/logout", token=tokA)
        check("déconnexion: le jeton est invalidé", req("GET", "/api/sites", token=tokA)[0] == 401)
        req("POST", "/api/sites", {"name": "reveil", "logoUrl": "generique", "x": 1, "y": 1}, token=tokB)  # réveille le flux
        t0 = time.time()
        closed = False
        try:
            while True:
                chunk = r.read(64)
                if not chunk:
                    closed = True
                    break
                if time.time() - t0 > 25:
                    break
        except Exception:
            closed = True
        check("déconnexion: le flux temps réel de cette session est coupé", closed and time.time() - t0 < 25, "%.1fs" % (time.time() - t0))
        c.close()

        # --- anti brute-force par IP
        st, hd, _, _ = (None, None, None, None)
        codes = [login("admin", "mauvais-%d" % i)[0] for i in range(5)]
        check("5 échecs: 401 à chaque fois", codes == [401] * 5, codes)
        st, hd, _, _ = login("admin", "encore-faux")
        check("6e tentative: 429 + Retry-After", st == 429 and hd.get("retry-after", "").isdigit(), (st, hd.get("retry-after")))
        st, *_ = login("admin", STRONG)
        check("même le bon mot de passe est bloqué pendant le verrouillage de CETTE IP", st == 429)
        st, *_ = req("POST", "/api/change-password", {"currentPassword": "x", "newPassword": "Autre-MdP-2026"}, token=tokB)
        check("change-password soumis au même verrouillage (pas d'oracle)", st == 429)

        # --- taille des requêtes
        big = '{"user":"admin","pass":"' + "a" * (3 * 1024 * 1024) + '"}'
        try:
            st, *_ = req("POST", "/api/login", raw=big, headers={"Content-Type": "application/json"})
        except Exception:
            st = 413
        check("requête > 2 Mo refusée", st in (413, 400), st)

        # --- arrêt propre sur SIGTERM
    finally:
        rc = srv.stop()
    check("arrêt propre sur SIGTERM (code 0)", rc == 0, rc)


# =====================================================================
def scenario_legacy():
    print("\n[B] Migration depuis l'ancienne version")
    if not (OLD and os.path.exists(OLD)):
        print("  (ignoré : définissez CHECKER_OLD_BIN avec un binaire compilé depuis une ancienne version)")
        return
    # B1 : installation jamais sécurisée (admin123 toujours actif)
    d = fresh("/tmp/t_legacy1")
    old = Srv(d, binary=OLD, public=False)
    old.start()
    os.makedirs(os.path.join(d, "public"), exist_ok=True)
    for f in os.listdir(PUB):
        shutil.copy(os.path.join(PUB, f), os.path.join(d, "public", f))
    st, _, _, js = login("admin", "admin123")
    check("[ancienne version] admin123 fonctionne bien (point de départ)", st == 200 and js["mustChangePassword"] is True)
    old.stop()
    new = Srv(d)
    new.start()
    try:
        log = new.log()
        pw = initial_password(log.split("Nouvelle")[-1] if False else log[log.rfind("Mot de passe"):] if "Mot de passe" in log else "")
        check("[nouvelle version] 'admin123' détecté et remplacé au démarrage", "ÉTAIT ENCORE ACTIF" in log, log[-300:])
        check("admin123 refusé", login("admin", "admin123")[0] == 401)
        check("nouveau mot de passe aléatoire valable", pw and login("admin", pw)[0] == 200, pw)
    finally:
        new.stop()

    # B2 : mot de passe contenant un guillemet, enregistré (tronqué) par l'ancienne version
    d = fresh("/tmp/t_legacy2")
    old = Srv(d, binary=OLD, public=False)
    old.start()
    os.makedirs(os.path.join(d, "public"), exist_ok=True)
    for f in os.listdir(PUB):
        shutil.copy(os.path.join(PUB, f), os.path.join(d, "public", f))
    REAL = 'abcdefgh"ijklmn'
    st, _, _, js = login("admin", "admin123")
    tok = js["token"]
    st, _, txt, _ = req("POST", "/api/change-password", {"currentPassword": "admin123", "newPassword": REAL}, token=tok)
    check("[ancienne version] le mot de passe à guillemet est accepté (tronqué en interne)", st == 200, txt)
    old.stop()
    new = Srv(d)
    new.start()
    try:
        st, _, _, js = login("admin", REAL)
        check("[nouvelle version] le VRAI mot de passe est reconnu (migration transparente)", st == 200, st)
        check("session de migration: pas de changement forcé", js and js.get("mustChangePassword") is False)
    finally:
        new.stop()
    new = Srv(d)
    new.start()
    try:
        check("après redémarrage, le vrai mot de passe fonctionne toujours (hash recalculé)", login("admin", REAL)[0] == 200)
        check("et la version tronquée ne donne plus accès", login("admin", "abcdefgh\\")[0] == 401)
    finally:
        new.stop()


# =====================================================================
def scenario_key():
    print("\n[C] Clé de chiffrement externe")
    KEY = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
    d = fresh("/tmp/t_key")
    s1 = Srv(d, env={"CHECKER_DATA_KEY": KEY})
    s1.start()
    try:
        pw = initial_password(s1.log())
        check("clé externe: démarrage OK", pw is not None)
        check("clé externe: AUCUN data/data.key créé à côté des données", not os.path.exists(os.path.join(d, "data", "data.key")))
        st, _, _, js = login("admin", pw)
        check("clé externe: connexion", st == 200)
        tok = js["token"]
        req("POST", "/api/change-password", {"currentPassword": pw, "newPassword": "Mdp-Solide-2026"}, token=tok)
    finally:
        s1.stop()

    s2 = Srv(d, env={"CHECKER_DATA_KEY": KEY})
    s2.start()
    try:
        check("clé externe: les données survivent à un redémarrage", login("admin", "Mdp-Solide-2026")[0] == 200)
    finally:
        s2.stop()

    wrong = "ff" * 32
    s3 = Srv(d, env={"CHECKER_DATA_KEY": wrong})
    s3.start(wait=False)
    time.sleep(1.2)
    rc = s3.proc.poll()
    log = s3.log()
    check("mauvaise clé: le serveur REFUSE de démarrer (code != 0)", rc not in (None, 0), rc)
    check("mauvaise clé: message explicite, données intactes", "Rien n'a été modifié" in log, log[-200:])
    if rc is None:
        s3.stop()
    s4 = Srv(d, env={"CHECKER_DATA_KEY": KEY})
    s4.start()
    try:
        check("après la tentative avec la mauvaise clé, les vraies données sont intactes", login("admin", "Mdp-Solide-2026")[0] == 200)
    finally:
        s4.stop()

    s5 = Srv(d, env={"CHECKER_DATA_KEY": "pas-de-l-hexa"})
    s5.start(wait=False)
    time.sleep(1)
    check("clé mal formée: refus de démarrer", s5.proc.poll() not in (None, 0))
    if s5.proc.poll() is None:
        s5.stop()

    # clé dans un fichier (secret Docker)
    d = fresh("/tmp/t_keyfile")
    os.makedirs(d)
    open(os.path.join(d, "secret"), "w").write(KEY + "\n")
    s6 = Srv(d, env={"CHECKER_DATA_KEY_FILE": os.path.join(d, "secret")})
    s6.start()
    try:
        check("CHECKER_DATA_KEY_FILE (secret Docker) fonctionne", initial_password(s6.log()) is not None and not os.path.exists(os.path.join(d, "data", "data.key")))
    finally:
        s6.stop()

    # migration : data.key existant -> clé externe identique accepte, différente refuse
    d = fresh("/tmp/t_keymig")
    s7 = Srv(d)
    s7.start()
    s7.stop()
    real = subprocess.run(["od", "-An", "-tx1", "-v", os.path.join(d, "data", "data.key")], capture_output=True, text=True).stdout
    real = real.replace(" ", "").replace("\n", "")
    s8 = Srv(d, env={"CHECKER_DATA_KEY": real})
    s8.start()
    try:
        check("migration: clé externe identique à data.key acceptée", s8.proc.poll() is None)
        check("migration: avertissement 'supprimez data.key'", "Supprimez-le" in s8.log())
    finally:
        s8.stop()
    s9 = Srv(d, env={"CHECKER_DATA_KEY": KEY})
    s9.start(wait=False)
    time.sleep(1)
    check("migration: clé externe DIFFÉRENTE de data.key refusée", s9.proc.poll() not in (None, 0))
    if s9.proc.poll() is None:
        s9.stop()


# =====================================================================
def scenario_misc():
    print("\n[D] Dossier public, mot de passe imposé, proxy")
    d = fresh("/tmp/t_pub")
    s = Srv(d, env={"CHECKER_PUBLIC_DIR": "."})
    s.start(wait=False)
    time.sleep(1.2)
    rc = s.proc.poll()
    check("CHECKER_PUBLIC_DIR='.' (exposerait data/) : démarrage refusé", rc not in (None, 0), rc)
    check("message explicite", "contient le dossier de données" in s.log())
    if rc is None:
        s.stop()
    d = fresh("/tmp/t_pub2")
    os.makedirs(d)
    s = Srv(d, env={"CHECKER_PUBLIC_DIR": d})  # dossier parent de data/
    s.start(wait=False)
    time.sleep(1.2)
    check("dossier public = parent de data/ : démarrage refusé", s.proc.poll() not in (None, 0))
    if s.proc.poll() is None:
        s.stop()

    d = fresh("/tmp/t_envpw")
    s = Srv(d, env={"CHECKER_ADMIN_PASSWORD": "Imposé-Par-Admin-1"})
    s.start()
    try:
        check("CHECKER_ADMIN_PASSWORD: pas de mot de passe aléatoire affiché", initial_password(s.log()) is None)
        st, _, _, js = login("admin", "Imposé-Par-Admin-1")
        check("CHECKER_ADMIN_PASSWORD: connexion OK, changement quand même exigé", st == 200 and js["mustChangePassword"] is True)
    finally:
        s.stop()
    d = fresh("/tmp/t_envpw2")
    s = Srv(d, env={"CHECKER_ADMIN_PASSWORD": "admin123"})
    s.start()
    try:
        check("CHECKER_ADMIN_PASSWORD trivial ignoré -> mot de passe aléatoire", initial_password(s.log()) is not None)
    finally:
        s.stop()

    # blocage par IP derrière un proxy de confiance
    d = fresh("/tmp/t_proxy")
    s = Srv(d, env={"CHECKER_TRUST_PROXY": "1"})
    s.start()
    try:
        pw = initial_password(s.log())
        atk = {"X-Forwarded-For": "6.6.6.6"}
        for i in range(5):
            login("admin", "faux%d" % i, headers=atk)
        check("proxy: l'attaquant 6.6.6.6 est bloqué", login("admin", "faux", headers=atk)[0] == 429)
        check("proxy: l'admin légitime (autre IP) N'EST PAS verrouillé par l'attaquant", login("admin", pw, headers={"X-Forwarded-For": "7.7.7.7"})[0] == 200)
        spoof = {"X-Forwarded-For": "7.7.7.7, 6.6.6.6"}
        check("proxy: une IP forgée en tête de X-Forwarded-For ne contourne pas le blocage", login("admin", pw, headers=spoof)[0] == 429)
    finally:
        s.stop()
    d = fresh("/tmp/t_noproxy")
    s = Srv(d)  # sans CHECKER_TRUST_PROXY, X-Forwarded-For est ignoré
    s.start()
    try:
        pw = initial_password(s.log())
        for i in range(5):
            login("admin", "faux%d" % i, headers={"X-Forwarded-For": "1.1.%d.1" % i})
        check("sans proxy de confiance, X-Forwarded-For forgé ne contourne pas le blocage",
              login("admin", pw, headers={"X-Forwarded-For": "9.9.9.9"})[0] == 429)
    finally:
        s.stop()


# =====================================================================
def scenario_expiry():
    print("\n[E] Expiration des sessions (binaire de test: inactivité 3 s, durée max 8 s)")
    src = open(os.path.join(ROOT, "backend", "server.cpp"), encoding="utf-8").read()
    src = src.replace("SESSION_IDLE_TIMEOUT_SEC = 8 * 3600;", "SESSION_IDLE_TIMEOUT_SEC = 3;")
    src = src.replace("SESSION_MAX_LIFETIME_SEC = 24 * 3600;", "SESSION_MAX_LIFETIME_SEC = 8;")
    os.makedirs("/tmp/short_src/backend", exist_ok=True)
    open("/tmp/short_src/backend/server.cpp", "w", encoding="utf-8").write(src)
    shutil.copy(os.path.join(ROOT, "backend", "httplib.h"), "/tmp/short_src/backend/httplib.h")
    r = subprocess.run(["g++", "-O0", "-std=c++17", "/tmp/short_src/backend/server.cpp", "-o", SHORT, "-lssl", "-lcrypto", "-lpthread"],
                       capture_output=True, text=True)
    if r.returncode != 0:
        check("compilation du binaire de test", False, r.stderr[-300:])
        return
    d = fresh("/tmp/t_exp")
    s = Srv(d, binary=SHORT)
    s.start()
    try:
        pw = initial_password(s.log())
        st, _, _, js = login("admin", pw)
        tok = js["token"]
        req("POST", "/api/change-password", {"currentPassword": pw, "newPassword": "Mdp-Solide-2026"}, token=tok)
        check("session fraîche valide", req("GET", "/api/sites", token=tok)[0] == 200)
        time.sleep(4)
        check("session inactive plus de 3 s: expirée (401)", req("GET", "/api/sites", token=tok)[0] == 401)
        st, _, _, js = login("admin", "Mdp-Solide-2026")
        tok = js["token"]
        t0 = time.time()
        alive = []
        while time.time() - t0 < 10:
            alive.append((round(time.time() - t0, 1), req("GET", "/api/sites", token=tok)[0]))
            time.sleep(1.5)
        early = [c for t, c in alive if t < 7]
        late = [c for t, c in alive if t >= 9]
        check("session ACTIVE reste valide avant la durée maximale", early and all(c == 200 for c in early), alive)
        check("session active expire quand même après la durée maximale absolue", late and all(c == 401 for c in late), alive)
    finally:
        s.stop()


if __name__ == "__main__":
    only = sys.argv[1:] or ["main", "legacy", "key", "misc", "expiry"]
    if not os.path.exists(NEW):
        sys.exit("Binaire introuvable : %s (compilez-le, ou définissez CHECKER_BIN)" % NEW)
    for name in only:
        {"main": scenario_main, "legacy": scenario_legacy, "key": scenario_key,
         "misc": scenario_misc, "expiry": scenario_expiry}[name]()
    ok, total = sum(RESULTS), len(RESULTS)
    print("\n%d/%d tests réussis" % (ok, total))
    sys.exit(0 if ok == total else 1)
