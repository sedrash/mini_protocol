# =====================================================================
# network_utils.py — utilitaires réseau (send/receive JSON via sockets)
# =====================================================================

import json
import struct


# ---------------------------------------------------------------------
# send_json(sock, data)
# Envoie un dictionnaire Python sur un socket TCP.
#
# Format utilisé :
#   [longueur sur 4 octets] + [données JSON]
#
# Pourquoi ?
#   → TCP est un flux continu, il ne connaît pas "où finit un message".
#   → On doit donc préciser la taille avant d'envoyer les données.
# ---------------------------------------------------------------------
def send_json(sock, data: dict):
    raw = json.dumps(data).encode()   # Convertit le dict en bytes JSON
    length = struct.pack("!I", len(raw))  # "!I" = entier non signé big-endian (4 octets)
    sock.sendall(length + raw)        # Envoi complet : taille + données


# ---------------------------------------------------------------------
# recv_json(sock)
# Reçoit un message JSON depuis un socket TCP.
#
# Étapes :
# 1) Lire les 4 octets de longueur
# 2) Lire exactement 'length' octets de données
# 3) Convertir en JSON / dict Python
# ---------------------------------------------------------------------
def recv_json(sock) -> dict:
    # Lire les 4 octets indiquant la taille du message
    header = sock.recv(4)
    if len(header) < 4:
        raise ConnectionError("Connexion fermée prématurément")

    (length,) = struct.unpack("!I", header)

    # Lire les données complètes du message
    raw = b""
    while len(raw) < length:
        chunk = sock.recv(length - len(raw))
        if not chunk:
            raise ConnectionError("Connexion interrompue")
        raw += chunk

    # Conversion bytes -> JSON -> dict Python
    return json.loads(raw.decode())
