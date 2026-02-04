# ==============================================================================
# client.py — Client réseau pour le mini-protocole sécurisé AES-256-GCM
#
# Ce script implémente le client du mini-protocole.
#
# Rôle du client :
#   - se connecter au MITM (ou directement au serveur)
#   - construire un payload applicatif (ex: DATA)
#   - chiffrer le message avec AES-256-GCM via encrypt_message()
#   - envoyer le message au format JSON
#   - recevoir une réponse chiffrée
#   - déchiffrer et afficher la réponse
#
# Le client maintient aussi un état interne (EndpointState) :
#   - compteur de séquence sortant (seq_out)
#   - dernier seq entrant (seq_in_last)
#   - liste des NONCE déjà vus
#
# Ces éléments assurent : anti-rejeu, anti-réorganisation et cohérence du protocole.
# ==============================================================================

import socket
from proto import EndpointState, encrypt_message, decrypt_message
from network_utils import send_json, recv_json


# ------------------------------------------------------------------------------
# Chargement de la clé symétrique AES-256
# ------------------------------------------------------------------------------
def load_key() -> bytes:
    """
    Lit la clé AES-256 depuis le fichier key.txt.
    La clé est stockée en hexadécimal et convertie en bytes.
    Cette clé est partagée uniquement entre le client et le serveur.
    """
    with open("key.txt") as f:
        return bytes.fromhex(f.read().strip())


# ------------------------------------------------------------------------------
# Fonction principale du client
# ------------------------------------------------------------------------------
def main():
    # --------------------------------------------------------------------------
    # 1) Chargement de la clé symétrique
    # --------------------------------------------------------------------------
    key = load_key()

    # --------------------------------------------------------------------------
    # 2) Création de l'état interne du client
    #
    # - role       = "client"  → identité locale
    # - peer_role  = "server"  → identité attendue du pair
    # - key        = clé AES-256 partagée
    #
    # Cet état stocke aussi :
    # - seq_out : compteur de messages envoyés
    # - seq_in_last : dernier numéro de séquence reçu
    # - seen_nonces : NONCE déjà vus
    # --------------------------------------------------------------------------
    client_state = EndpointState(role="client", peer_role="server", key=key)

    print("[CLIENT] Connexion au MITM (qui relaie vers le serveur)...")

    # --------------------------------------------------------------------------
    # 3) Création du socket TCP et connexion
    #
    # IMPORTANT :
    # - Si on utilise le MITM, il écoute sur le port 5001
    # - Si on se connecte directement au serveur, utiliser le port 5000
    # --------------------------------------------------------------------------
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.connect(("127.0.0.1", 5001))
        print("[CLIENT] Connecté au MITM.")

        # ----------------------------------------------------------------------
        # 4) Construction du payload applicatif (données en clair côté application)
        # ----------------------------------------------------------------------
        payload = {
            "msg": "Bonjour, je suis le client",
            "amount": 123
        }

        # ----------------------------------------------------------------------
        # 5) Construction + chiffrement du message sécurisé
        #
        # encrypt_message() :
        #   - incrémente le SEQ sortant
        #   - génère un TIMESTAMP
        #   - génère un NONCE aléatoire
        #   - dérive un IV unique à partir (clé, rôle, SEQ)
        #   - construit l’AAD = {ver,type,seq,ts,nonce}
        #   - chiffre avec AES-256-GCM et produit ciphertext + TAG
        # ----------------------------------------------------------------------
        msg = encrypt_message(client_state, "DATA", payload)

        print("[CLIENT] Message chiffré envoyé :")
        print(msg)

        # ----------------------------------------------------------------------
        # 6) Envoi du message chiffré au MITM (puis au serveur)
        # ----------------------------------------------------------------------
        send_json(s, msg)

        # ----------------------------------------------------------------------
        # 7) Réception de la réponse chiffrée
        # (elle peut être modifiée ou bloquée si une attaque MITM est activée)
        # ----------------------------------------------------------------------
        reply = recv_json(s)
        print("\n[CLIENT] Réponse chiffrée reçue :")
        print(reply)

        # ----------------------------------------------------------------------
        # 8) Déchiffrement de la réponse + vérifications
        #
        # decrypt_message() :
        #   - vérifie VERSION
        #   - vérifie SEQ entrant (anti-rejeu / anti-réorganisation)
        #   - vérifie NONCE entrant (anti-rejeu strict)
        #   - vérifie IV attendu (dérivation cohérente)
        #   - vérifie TAG AES-GCM
        # Si tout est correct → retourne le payload en clair (dict).
        # ----------------------------------------------------------------------
        reply_payload = decrypt_message(client_state, reply)
        print("[CLIENT] Réponse déchiffrée :")
        print(reply_payload)


# ------------------------------------------------------------------------------
# Point d’entrée du programme
# ------------------------------------------------------------------------------
if __name__ == "__main__":
    main()
