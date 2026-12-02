# Onboarding : Sonoff (eWeLink) en mode LAN

Sans Home Assistant : le compte eWeLink de la personne donne les appareils et leurs clés.

1. **Application eWeLink (une fois pour l'installateur)** : dans le centre développeur eWeLink
   (dev.ewelink.cc), créer une application OAuth 2.0 (gratuite pour la marque Sonoff), y enregistrer
   l'adresse de retour (`redirect`). Ranger ses identifiants par un tube, jamais affichés :
   `… | moli-os secrets set <instance> app_id` et `… | moli-os secrets set <instance> app_secret`.
2. **Connexion de la personne** : `moli-os sonoff login-url --redirect <adresse>` donne la page de
   connexion d'eWeLink ; la personne s'y connecte (Moli ne voit jamais le mot de passe), le
   navigateur revient sur l'adresse avec `code` et `region`.
3. **Import** (le code ne sert qu'une fois, quelques minutes) :
   `moli-os sonoff import --redirect <adresse> --callback '<adresse complète de retour>'`
   (`--summary` d'abord pour voir sans écrire). Les clés vont au coffre, les appareils dans
   `sonoff.json` (relais, sorties et leurs noms ; les ponts RF, capteurs et caméras sont listés
   « not driven »).
4. **Adresses** : en attendant l'écoute mDNS, donner l'adresse de chaque relais (réservation DHCP)
   dans `sonoff.json` (`"host": "192.168.1.x"`) ; un nouvel import les garde.
5. Déclarer l'instance, `moli-os check-config`, redémarrer :
   ```toml
   [[driver]]
   id = "sonoff"
   kind = "sonoff"
   [driver.options]
   poll_seconds = 30
   devices_file = "/data/sonoff.json"
   ```
   Un `[[driver.options.device]]` (id, host, name, channels, channel_names) reste possible à la main
   et l'emporte sur le fichier.
6. Commander une sortie neutre avec la personne présente, et vérifier dans l'application eWeLink.
