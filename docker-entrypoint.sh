#!/bin/sh
# Démarre Checker en tant qu'utilisateur "checker" (sans privilèges).
# Le conteneur démarre en root uniquement pour préparer le volume de données,
# puis abandonne ses droits avant de lancer le serveur.
set -eu

DATA_DIR=/app/data
APP_UID=10001

if [ "$(id -u)" = "0" ]; then
    mkdir -p "$DATA_DIR"
    # Volume existant créé par une ancienne version (propriétaire root) : on
    # le confie à l'utilisateur "checker". Rien à faire s'il lui appartient déjà.
    if [ "$(stat -c %u "$DATA_DIR")" != "$APP_UID" ]; then
        chmod 700 "$DATA_DIR"
        chown -R "$APP_UID:$APP_UID" "$DATA_DIR"
    fi

    # "ping" a besoin de CAP_NET_RAW : on la transmet à l'utilisateur sans
    # privilèges sous forme de capacité "ambiante" (héritée par ping).
    if setpriv --reuid="$APP_UID" --regid="$APP_UID" --clear-groups \
               --inh-caps=+net_raw --ambient-caps=+net_raw true 2>/dev/null; then
        exec setpriv --reuid="$APP_UID" --regid="$APP_UID" --clear-groups \
                     --inh-caps=+net_raw --ambient-caps=+net_raw "$@"
    fi
    echo "ATTENTION: capacité NET_RAW indisponible : la supervision par ping risque d'échouer." >&2
    echo "           Vérifiez 'cap_add: [NET_RAW]' dans docker-compose.yaml." >&2
    exec setpriv --reuid="$APP_UID" --regid="$APP_UID" --clear-groups "$@"
fi

exec "$@"
