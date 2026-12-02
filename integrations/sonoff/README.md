# Sonoff (eWeLink) en mode LAN

Les relais Sonoff appairés à un compte eWeLink, pilotés **sur le réseau local**, sans cloud : JSON
sur HTTP (port 8081), `POST /zeroconf/<commande>`. Pour un appareil appairé (pas en mode DIY), les
données sont chiffrées en AES-128-CBC avec `md5(devicekey)`, un IV aléatoire et un bourrage PKCS#7,
le tout en base64 ; la réponse à une commande porte le nouvel état, chiffré de la même façon.

- **Points** : `on` pour un relais seul (`switch`) ; `on_1` à `on_4` pour un appareil à plusieurs
  sorties (`switches`, la sortie 0 est `on_1`), nommées par `channel_names`.
- **Lecture** : `getState` toutes les `poll_seconds` (30 par défaut). Un appareil qui ne donne pas
  son état à `getState` garde celui de sa dernière commande.
- **Clés** : une par appareil, dans le coffre, `key-<deviceid>` (la `devicekey` du compte eWeLink,
  celle que l'intégration SonoffLAN de Home Assistant garde en cache). Sans clé : en clair (DIY).
- **Adresses** : données dans la configuration (réservation DHCP conseillée). Les annonces mDNS
  `_ewelink._tcp` ne sont pas écoutées : un conteneur derrière un NAT ne les entend pas.
- **Plusieurs clients** : le serveur web de l'appareil ne traite qu'une requête à la fois ; une
  connexion coupée est réessayée (3 fois). Home Assistant peut rester branché en parallèle.
- **Pas fait** : RF Bridge (télécommandes), TH10/TH16 (mesures), variateurs, ventilateurs,
  sous-appareils Zigbee d'un pont, écoute mDNS.

Connaissance du protocole : SonoffLAN d'AlexxIT (licence MIT), aucun code repris. Tests sur des
vecteurs publics (RFC 1321 pour MD5, NIST SP 800-38A pour AES-CBC) et des échanges construits.
