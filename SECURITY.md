# Sécurité

## Signaler une vulnérabilité

Merci de ne pas ouvrir d'*issue* publique pour une faille de sécurité : contactez
le mainteneur en privé (messagerie privée du dépôt ou adresse indiquée sur son profil).

## Mise à jour depuis une version antérieure

Les anciennes versions servaient tout le dossier de travail du serveur sans
authentification : **`/data/data.key` (clé de chiffrement) et `/data/data_*.json`
(données et hash du mot de passe) pouvaient être téléchargés par n'importe qui** ayant
accès au port de l'application. Si votre instance a été joignable depuis un réseau non
fiable (Internet, Wi-Fi invités...), considérez ces éléments comme compromis :

1. Mettez à jour et reconstruisez : `docker compose up -d --build`.
2. Changez le mot de passe administrateur (vérifiez `docker compose logs checker` : si
   l'ancien mot de passe par défaut était encore actif, un nouveau est généré).
3. Si l'instance était exposée, reconsidérez aussi ce que contiennent vos données
   (topologie, adresses IP, destinataires d'alertes) et les identifiants du relais SMTP.
4. Vérifiez : `curl -I http://VOTRE_HOTE:8081/data/data.key` doit répondre `404`.
5. Ensuite, placez la clé hors du volume et activez HTTPS (voir README).

Le dossier `data/` d'un volume existant est automatiquement confié à l'utilisateur
non-root du conteneur au premier démarrage.
