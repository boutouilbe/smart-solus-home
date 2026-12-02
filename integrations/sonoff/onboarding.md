# Onboarding : Sonoff (eWeLink) en mode LAN

1. Pour chaque appareil : son identifiant eWeLink (`1000xxxxxx`), son adresse (réservation DHCP),
   le nombre de sorties (0 pour un relais seul) et leurs noms. Les diagnostics de l'intégration
   SonoffLAN de Home Assistant les donnent (`host`, `uiid`).
2. Ranger chaque clé par un tube, jamais affichée : `… | moli-os secrets set <instance> key-<id>`
   (la `devicekey` du cache SonoffLAN : `/config/.storage/sonoff/<compte>.json`).
3. Déclarer l'instance :
   ```toml
   [[driver]]
   id = "sonoff"
   kind = "sonoff"
   [driver.options]
   poll_seconds = 30
   [[driver.options.device]]
   id = "1000aaaaaa"
   host = "192.168.1.x"
   name = "Lumières extérieures"
   channels = 4
   channel_names = ["Télé", "Terrasse", "Jardin", "Portail"]
   ```
   `moli-os check-config`, redémarrer.
4. Vérifier en lecture (états identiques à l'application), puis commander une sortie neutre avec la
   personne présente.
