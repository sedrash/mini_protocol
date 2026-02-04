# ================================================================================
# proto.py — définitions du protocole (état + chiffrement + déchiffrement)
# ================================================================================

import os, time, json
from dataclasses import dataclass, field
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

from crypto_utils import derive_iv, build_aad


# ================================================================================
# EndpointState : représente l’état complet d’un client ou d’un serveur
# ================================================================================
@dataclass
class EndpointState:
    """
    - role        : "client" ou "server"
    - peer_role   : rôle de l'entité distante
    - key         : clé AES-256 partagée
    - version     : version du proto (ici 1)
    - seq_out     : numéro de séquence pour messages envoyés
    - seq_in_last : dernier seq reçu → anti-replay + anti-reordering
    - seen_nonces : ensemble des NONCE vus → anti-replay
    """
    role: str
    peer_role: str
    key: bytes
    version: int = 1
    seq_out: int = 0
    seq_in_last: int = -1
    seen_nonces: set = field(default_factory=set)


# ================================================================================
# encrypt_message() — construit + chiffre un message AES-GCM
# ================================================================================
def encrypt_message(state: EndpointState, msg_type: str, payload: dict) -> dict:

    # 1) Le numéro de séquence augmente
    state.seq_out += 1
    seq = state.seq_out

    # 2) Timestamp de sécurité (anti-replay temporel)
    ts = int(time.time())

    # 3) NONCE aléatoire (unique par message)
    nonce = os.urandom(8).hex()

    # 4) IV dérivé de (clé + rôle + seq)
    iv = derive_iv(state.key, state.role, seq)

    # 5) Construction de l’AAD :
    #    authentifié mais non chiffré
    aad = build_aad(state.version, msg_type, seq, ts, nonce)

    # 6) Sérialisation du payload en JSON
    plaintext = json.dumps(payload).encode()

    # 7) Chiffrement AES-256-GCM
    aesgcm = AESGCM(state.key)
    ct_with_tag = aesgcm.encrypt(iv, plaintext, aad)

    # Séparation ciphertext / tag
    tag = ct_with_tag[-16:]
    ciphertext = ct_with_tag[:-16]

    # 8) Construction du message final JSONifiable
    return {
        "ver": state.version,
        "type": msg_type,
        "seq": seq,
        "ts": ts,
        "nonce": nonce,
        "iv": iv.hex(),
        "ciphertext": ciphertext.hex(),
        "tag": tag.hex(),
    }


# ================================================================================
# decrypt_message() — vérifie + déchiffre un message AES-GCM
# ================================================================================
def decrypt_message(state: EndpointState, msg: dict) -> dict:

    # Extraction des champs
    ver = msg["ver"]
    msg_type = msg["type"]
    seq = msg["seq"]
    ts = msg["ts"]
    nonce = msg["nonce"]

    iv_recv = bytes.fromhex(msg["iv"])
    ciphertext = bytes.fromhex(msg["ciphertext"])
    tag = bytes.fromhex(msg["tag"])

    # 1) Vérification VERSION (contre downgrade)
    if ver != state.version:
        raise ValueError("Version du protocole incorrecte")

    # 2) Vérification SEQ (anti-replay + anti-reordering)
    if seq <= state.seq_in_last:
        raise ValueError("Rejeu ou réorganisation détectée")
    state.seq_in_last = seq

    # 3) Vérification NONCE (anti-replay strict)
    if nonce in state.seen_nonces:
        raise ValueError("Nonce déjà vu — attaque replay")
    state.seen_nonces.add(nonce)

    # 4) Vérification IV dérivé (authentifie l'ordre)
    iv_expected = derive_iv(state.key, state.peer_role, seq)
    if iv_recv != iv_expected:
        raise ValueError("IV incohérent — trafic altéré")

    # 5) Reconstruction de l'AAD
    aad = build_aad(ver, msg_type, seq, ts, nonce)

    # 6) Déchiffrement AES-GCM (vérifie l’intégrité via le TAG)
    aesgcm = AESGCM(state.key)
    try:
        plaintext = aesgcm.decrypt(iv_recv, ciphertext + tag, aad)
    except InvalidTag:
        # Le TAG invalide = message modifié ou IV falsifié
        raise ValueError("TAG invalide — message modifié (attaque détectée)")

    # 7) Convertion JSON → dict Python
    return json.loads(plaintext.decode())
