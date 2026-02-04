# ==============================================================================
# serveur.py — Serveur réseau pour le mini-protocole sécurisé AES-256-GCM
#
# Ce script implémente le serveur du mini-protocole de communication sécurisé.
#
# Rôle du serveur :
#   - écouter les connexions entrantes (client ou MITM)
#   - recevoir des messages chiffrés AES-GCM
#   - vérifier toutes les règles de sécurité du protocole
#   - déchiffrer les messages valides
#   - rejeter toute tentative d’attaque ou de modification
#   - répondre avec un message chiffré
#
# Le serveur est le point central de sécurité :
# toutes les attaques actives sont détectées ici.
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
# Fonction principale du serveur
# ------------------------------------------------------------------------------
def main():
    # --------------------------------------------------------------------------
    # 1) Chargement de la clé symétrique
    # --------------------------------------------------------------------------
    key = load_key()

    # --------------------------------------------------------------------------
    # 2) Création de l’état interne du serveur
    #
    # - role       = "server"  → identité locale
    # - peer_role  = "client"  → identité attendue du pair
    # - key        = clé AES-256 partagée
    #
    # Cet état contient aussi :
    # - le dernier numéro de séquence reçu
    # - la liste des NONCE déjà vus
    # Ces informations sont utilisées pour l’anti-rejeu et l’anti-réorganisation.
    # --------------------------------------------------------------------------
    server_state = EndpointState(
        role="server",
        peer_role="client",
        key=key
    )

    print("[SERVEUR] Démarrage, écoute sur 127.0.0.1:5000...")

    # --------------------------------------------------------------------------
    # 3) Création du socket TCP du serveur
    # --------------------------------------------------------------------------
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 5000))
        s.listen(1)

        print("[SERVEUR] En attente de connexion...")
        conn, addr = s.accept()
        print(f"[SERVEUR] Client connecté depuis {addr}")

        # ----------------------------------------------------------------------
        # 4) Boucle principale de traitement des messages
        # ----------------------------------------------------------------------
        with conn:
            while True:
                try:
                    # Réception d’un message chiffré au format JSON
                    msg = recv_json(conn)
                except Exception:
                    # Connexion interrompue ou fermée
                    print("[SERVEUR] Connexion interrompue.")
                    break

                print("\n[SERVEUR] Message chiffré reçu :")
                print(msg)

                # ------------------------------------------------------------------
                # 5) Déchiffrement + vérifications de sécurité
                #
                # decrypt_message() effectue :
                #   - vérification de la version
                #   - vérification du numéro de séquence (SEQ)
                #   - vérification de l’unicité du NONCE
                #   - vérification de l’IV dérivé attendu
                #   - vérification du TAG AES-GCM
                #
                # Toute erreur signifie une attaque ou un message invalide.
                # ------------------------------------------------------------------
                try:
                    payload = decrypt_message(server_state, msg)
                    print("[SERVEUR] Message déchiffré :")
                    print(payload)
                except Exception as e:
                    print("[SERVEUR] ERREUR lors du déchiffrement / vérification :")
                    print("        ", e)
                    # Le message est rejeté sans réponse
                    continue

                # ------------------------------------------------------------------
                # 6) Construction de la réponse du serveur
                #
                # La réponse est elle aussi chiffrée avec AES-256-GCM
                # et respecte exactement les mêmes règles de sécurité.
                # ------------------------------------------------------------------
                reply_payload = {
                    "msg": "Message reçu correctement par le serveur",
                    "ok": True
                }

                reply = encrypt_message(server_state, "REPLY", reply_payload)

                # ------------------------------------------------------------------
                # 7) Envoi de la réponse chiffrée
                # ------------------------------------------------------------------
                send_json(conn, reply)
                print("[SERVEUR] Réponse chiffrée envoyée.")


# ------------------------------------------------------------------------------
# Point d’entrée du programme
# ------------------------------------------------------------------------------
if __name__ == "__main__":
    main()
