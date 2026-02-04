# mini_protocol — AES-256-GCM + tests MITM

Mini-protocole client/serveur chiffré avec **AES-256-GCM**.  
Un script **MITM (Man-In-The-Middle)** permet de simuler des attaques actives (bitflip, modification AAD, replay, falsification IV, etc.) pour vérifier que le serveur détecte les messages altérés.

## Fichiers

- `client.py` : envoie un message chiffré au serveur (via le MITM)
- `serveur.py` : reçoit, vérifie, déchiffre, puis répond (chiffré)
- `mitm.py` : proxy MITM qui intercepte et applique une attaque
- `proto.py` : logique protocolaire (état, `encrypt_message`, `decrypt_message`)
- `crypto_utils.py` : dérivation IV + construction AAD
- `network_utils.py` : envoi/réception JSON sur TCP (longueur + payload)
- `key.txt` : clé AES-256 en hex (partagée client/serveur)

## Principe du protocole

Chaque message contient :
- `ver` : version (1)
- `type` : type applicatif (`DATA`, `REPLY`, etc.)
- `seq` : numéro de séquence (anti-rejeu / anti-réorganisation)
- `ts` : timestamp
- `nonce` : nonce aléatoire (anti-rejeu strict)
- `iv` : IV AES-GCM (12 octets) **dérivé** via HMAC-SHA256
- `ciphertext` : données chiffrées
- `tag` : tag GCM (16 octets)

### IV
L’IV est dérivé ainsi :

`IV = HMAC(key, b"IV" || role || seq)[:12]`

→ garantit un IV unique par message (dépend du rôle et de `seq`).

### AAD
L’AAD authentifiée mais non chiffrée :

`AAD = "ver|type|seq|ts|nonce"`

Toute modification de ces champs casse le tag GCM.

### Vérifications côté réception (`decrypt_message`)
- version correcte (`ver`)
- séquence strictement croissante (`seq`)
- nonce jamais vu (`nonce`)
- IV reçu = IV attendu (dérivation)  
- tag AES-GCM valide (sinon attaque/altération)

## Prérequis

- Python 3.10+
- Librairie `cryptography`

Installation :

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install cryptography
