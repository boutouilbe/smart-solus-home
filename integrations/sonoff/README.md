# Sonoff (eWeLink) en mode LAN

Les relais Sonoff appairés à un compte eWeLink, pilotés **sur le réseau local**, sans cloud : JSON
sur HTTP (port 8081), `POST /zeroconf/<commande>`. Pour un appareil appairé (pas en mode DIY), les
données sont chiffrées en AES-128-CBC avec `md5(devicekey)`, un IV aléatoire et un bourrage PKCS#7,
le tout en base64 ; la réponse à une commande porte le nouvel état, chiffré de la même façon.

- **Points** : `on` pour un relais seul (`switch`) ; `on_1` à `on_4` pour un appareil à plusieurs
  sorties (`switches`, la sortie 0 est `on_1`), nommées par `channel_names`.
- **Lecture** : toutes les `poll_seconds` (30 par défaut), l'enregistrement TXT mDNS de l'appareil
  est demandé **en unicast** (`eWeLink_<deviceid>._ewelink._tcp.local`, depuis un port autre que
  5353 : la réponse revient à ce port et traverse le NAT) ; il porte l'état (`data1`… chiffré avec
  `iv`). Sinon, `info` dit seulement que l'appareil est là (les commandes eWeLink ne donnent pas
  l'état ; toute réponse, même un refus 422, vaut « en ligne ») et l'état reste celui de la
  dernière commande.
- **Clés** : une par appareil, dans le coffre, `key-<deviceid>` (la `devicekey` du compte eWeLink).
  `moli-os sonoff import` les y range depuis le compte de la personne, connectée sur la page OAuth
  2.0 d'eWeLink par l'application de l'installateur (centre développeur eWeLink) : pas de Home
  Assistant, pas de mot de passe dans Moli. Les appareils vont dans `devices_file`. Sans clé : en
  clair (DIY).
- **Adresses** : données dans la configuration (réservation DHCP conseillée). Les annonces mDNS
  multicast `_ewelink._tcp` ne sont pas écoutées : un conteneur derrière un NAT ne les entend pas.
- **Plusieurs clients** : le serveur web de l'appareil ne traite qu'une requête à la fois ; une
  connexion coupée est réessayée (3 fois). Home Assistant peut rester branché en parallèle.
- **Pas fait** : RF Bridge (télécommandes), TH10/TH16 (mesures), variateurs, ventilateurs,
  sous-appareils Zigbee d'un pont, écoute mDNS multicast.

Connaissance du protocole : SonoffLAN d'AlexxIT (licence MIT), aucun code repris. Tests sur des
vecteurs publics (RFC 1321 pour MD5, NIST SP 800-38A pour AES-CBC) et des échanges construits.
