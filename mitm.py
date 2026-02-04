# ==============================================================================
# mitm.py — Attaquant Man-In-The-Middle pour un mini-protocole AES-GCM
#
# Ce script implémente un attaquant MITM (Man-In-The-Middle) placé entre
# un client et un serveur.
#
# Le MITM :
#   - se fait passer pour le serveur auprès du client
#   - se fait passer pour le client auprès du serveur
#   - intercepte, modifie ou rejoue les messages échangés
#
# L’objectif est de tester la résistance du protocole face à différentes
# attaques actives.
#
# Modes d’attaque possibles :
#   - "none"      : aucun changement, simple proxy
#   - "bitflip"   : modification d’un bit du ciphertext
#   - "aad"       : modification d’un champ authentifié (AAD)
#   - "replay"    : renvoi du même message plusieurs fois
#   - "seq"       : modification du numéro de séquence
#   - "nonce"     : modification du nonce
#   - "iv"        : falsification de l’IV (IV forgery)
#   - "tamper"    : remplacement complet du ciphertext
#   - "drop"      : suppression du message
#   - "old_ts"    : modification du timestamp (message très ancien)
# ==============================================================================

import socket                      # Gestion des sockets TCP
import copy                        # Copie profonde des messages
from typing import Dict, Any       # Typage pour plus de clarté
from network_utils import send_json, recv_json
# send_json / recv_json : fonctions utilitaires pour envoyer/recevoir du JSON


# ------------------------------------------------------------------------------
# CONFIGURATION DU MITM
# ------------------------------------------------------------------------------

LISTEN_HOST = "127.0.0.1"   # Adresse sur laquelle le MITM écoute le client
LISTEN_PORT = 5001          # Port sur lequel le client se connecte au MITM

SERVER_HOST = "127.0.0.1"   # Adresse du vrai serveur
SERVER_PORT = 5000          # Port du vrai serveur

# Sélection du mode d’attaque (un seul à la fois)
# MODE = "none"
# MODE = "bitflip"
# MODE = "aad"
# MODE = "replay"
# MODE = "seq"
# MODE = "nonce"
# MODE = "iv"
# MODE = "tamper"
#MODE = "drop"
MODE = "old_ts"


# ------------------------------------------------------------------------------
# FONCTIONS D’ATTAQUE
# ------------------------------------------------------------------------------

def attack_bitflip(msg: Dict[str, Any]) -> Dict[str, Any]:
    """
    Attaque Bit-flip :
    - Modifie un seul bit du ciphertext
    - Le tag GCM devient invalide
    """
    attacked = copy.deepcopy(msg)  # Copie du message original

    # Conversion du ciphertext hexadécimal en tableau d’octets
    ct_bytes = bytearray(bytes.fromhex(attacked["ciphertext"]))

    # Modification d’un bit si le ciphertext n’est pas vide
    if len(ct_bytes) > 0:
        ct_bytes[0] ^= 0x01  # XOR sur le premier bit

    # Conversion inverse en hexadécimal
    attacked["ciphertext"] = ct_bytes.hex()

    print("[MITM] BITFLIP appliqué")
    return attacked


def attack_aad(msg: Dict[str, Any]) -> Dict[str, Any]:
    """
    Attaque AAD :
    - Modifie un champ authentifié (ex : type)
    - Le tag GCM ne correspond plus
    """
    attacked = copy.deepcopy(msg)
    old = attacked["type"]

    # Modification du champ AAD
    attacked["type"] = "HACKED"

    print(f"[MITM] AAD modifié : {old} → HACKED")
    return attacked


def attack_seq(msg: Dict[str, Any]) -> Dict[str, Any]:
    """
    Attaque sur le numéro de séquence :
    - Le SEQ est modifié
    - Déclenche le mécanisme anti-reordering
    """
    attacked = copy.deepcopy(msg)
    old = attacked["seq"]

    # Décrémentation du numéro de séquence
    attacked["seq"] = old - 1

    print(f"[MITM] SEQ modifié : {old} → {attacked['seq']}")
    return attacked


def attack_nonce(msg: Dict[str, Any]) -> Dict[str, Any]:
    """
    Attaque sur le nonce :
    - Remplacement par une valeur fixe
    - Détectée comme rejeu ou AAD invalide
    """
    attacked = copy.deepcopy(msg)
    old = attacked["nonce"]

    # Valeur arbitraire non valide
    attacked["nonce"] = "0000000000000000"

    print(f"[MITM] NONCE modifié : {old} → 0000000000000000")
    return attacked


def attack_iv(msg: Dict[str, Any]) -> Dict[str, Any]:
    """
    IV Forgery :
    - Falsification de l’IV
    - Le serveur dérive localement l’IV attendu
    - L’incohérence est détectée immédiatement
    """
    attacked = copy.deepcopy(msg)
    old_iv = attacked["iv"]

    # IV invalide (12 octets à zéro, format AES-GCM)
    attacked["iv"] = "00" * 12

    print(f"[MITM] IV forgery : {old_iv} → {attacked['iv']}")
    return attacked


def attack_tamper(msg: Dict[str, Any]) -> Dict[str, Any]:
    """
    Tampering complet :
    - Le ciphertext est entièrement remplacé
    - Le tag GCM devient invalide
    """
    attacked = copy.deepcopy(msg)
    old_ct = attacked["ciphertext"]

    # Remplacement complet du ciphertext par des données arbitraires
    attacked["ciphertext"] = "AA" * (len(old_ct) // 2)

    print("[MITM] Tampering complet : ciphertext remplacé")
    return attacked


def attack_old_ts(msg: Dict[str, Any]) -> Dict[str, Any]:
    """
    Attaque sur le TIMESTAMP :
    - Le timestamp est rendu très ancien
    - Détecté via l’AAD et/ou la fenêtre temporelle
    """
    attacked = copy.deepcopy(msg)

    # Vérification de la présence du champ ts
    if "ts" not in attacked:
        print("[MITM] OLD_TS : champ 'ts' absent")
        return attacked

    old_ts = attacked["ts"]

    # Timestamp très ancien
    attacked["ts"] = 1

    print(f"[MITM] TIMESTAMP modifié : {old_ts} → {attacked['ts']}")
    return attacked


# ------------------------------------------------------------------------------
# BOUCLE PRINCIPALE DU MITM
# ------------------------------------------------------------------------------

def mitm_loop():
    """
    Boucle principale du MITM :
    - accepte la connexion du client
    - se connecte au vrai serveur
    - intercepte un message
    - applique l’attaque choisie
    - relaie la réponse du serveur
    """

    print(f"[MITM] Mode d’attaque = {MODE}")
    print(f"[MITM] Écoute sur {LISTEN_HOST}:{LISTEN_PORT}")

    # Création du socket d’écoute (MITM joue le rôle du serveur)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s_listen:
        s_listen.bind((LISTEN_HOST, LISTEN_PORT))
        s_listen.listen(1)

        # Acceptation de la connexion du client
        client_sock, client_addr = s_listen.accept()
        print(f"[MITM] Client connecté : {client_addr}")

        with client_sock:
            # Connexion au vrai serveur
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s_server:
                s_server.connect((SERVER_HOST, SERVER_PORT))
                print("[MITM] Connecté au serveur réel")

                # Réception du message client
                msg_client = recv_json(client_sock)
                print("\n[MITM] Message reçu du client :")
                print(msg_client)

                # Sauvegarde du message original (utile pour replay)
                original = copy.deepcopy(msg_client)

                # Sélection de l’attaque
                if MODE == "none":
                    msg_to_server = msg_client
                elif MODE == "bitflip":
                    msg_to_server = attack_bitflip(msg_client)
                elif MODE == "aad":
                    msg_to_server = attack_aad(msg_client)
                elif MODE == "seq":
                    msg_to_server = attack_seq(msg_client)
                elif MODE == "nonce":
                    msg_to_server = attack_nonce(msg_client)
                elif MODE == "iv":
                    msg_to_server = attack_iv(msg_client)
                elif MODE == "tamper":
                    msg_to_server = attack_tamper(msg_client)
                elif MODE == "old_ts":
                    msg_to_server = attack_old_ts(msg_client)
                elif MODE == "replay":
                    msg_to_server = msg_client
                elif MODE == "drop":
                    print("[MITM] DROP : message supprimé")
                    return
                else:
                    msg_to_server = msg_client

                # Envoi du message modifié au serveur
                print("\n[MITM] Message MITM → Serveur :")
                print(msg_to_server)
                send_json(s_server, msg_to_server)

                # Cas du replay : renvoi du message original
                if MODE == "replay":
                    print("[MITM] REPLAY : envoi du message une seconde fois")
                    send_json(s_server, original)

                # Réception de la réponse du serveur
                reply = recv_json(s_server)
                print("\n[MITM] Réponse du serveur :")
                print(reply)

                # Transmission de la réponse au client
                send_json(client_sock, reply)
                print("[MITM] Réponse transmise au client.")


# Point d’entrée du programme
if __name__ == "__main__":
    mitm_loop()
