"""Démonstration J6 : envoie 1 ordre valide et 3 ordres piégés au host agent (make agent d'abord)."""

from product import config
from product.tools.host_client import build_order, find_responder_url, send_order


def main():
    url = find_responder_url("victim-linux")
    secret = config.HOST_AGENT_SECRET

    print("1) Ordre valide")
    order = build_order("192.168.56.20", "INC-0001", secret)
    print("  ", send_order(url, order))

    print("2) Même ordre renvoyé (rejeu du nonce)")
    print("  ", send_order(url, order))

    print("3) IP modifiée après signature")
    forged = build_order("192.168.56.20", "INC-0002", secret)
    forged["ip"] = "192.168.56.30"
    print("  ", send_order(url, forged))

    print("4) IP protégée (127.0.0.1)")
    print("  ", send_order(url, build_order("127.0.0.1", "INC-0003", secret)))


if __name__ == "__main__":
    main()
