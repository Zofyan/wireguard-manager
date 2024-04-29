#!/bin/python3

import sqlite3, argparse, os
from math import floor

SERVER_IP = "24.132.48.195"
SERVER_PORT = "51821"


def refresh_wireguard():
    with open("wg-base.conf", "r") as fp:
        server_conf = fp.read()

    clients = cursor.execute("select * from clients").fetchall()

    for client in clients:
        server_conf += (f"\n"
                        f"[Peer]\n"
                        f"PublicKey = {client['publickey']}"
                        f"AllowedIPs = {client['ip']}\n"
                        f"")

    with open("wg0.conf", "w") as fp:
        fp.write(server_conf)

    os.system("wg-quick down wg0")
    os.system("wg-quick up wg0")


def qr_code(ip, privatekey, ranges):
    with open("publickey", "r") as fp:
        publickey = fp.read()
    with open("/tmp/tmp_qr_wg.conf", "w") as fp:
        client_conf = (f"[Interface]\n"
                       f"PrivateKey = {privatekey}\n"
                       f"Address = {ip}\n"
                       f"DNS = 10.8.0.1\n"
                       f"\n"
                       f"[Peer]\n"
                       f"PublicKey = {publickey}\n"
                       f"AllowedIPs = {ranges}\n"
                       f"Endpoint = {SERVER_IP}:{SERVER_PORT}\n")
        fp.write(client_conf)
    print(os.popen("qrencode  --read-from=/tmp/tmp_qr_wg.conf  --type=UTF8").read())
    os.system("rm /tmp/tmp_qr_wg.conf")


def conf_file(ip, privatekey, ranges):
    with open("publickey", "r") as fp:
        publickey = fp.read()
    with open("tmp_client.conf", "w") as fp:
        client_conf = (f"[Interface]\n"
                       f"PrivateKey = {privatekey}\n"
                       f"Address = {ip}\n"
                       f"DNS = 10.8.0.l\n"
                       f"\n"
                       f"[Peer]\n"
                       f"PublicKey = {publickey}\n"
                       f"AllowedIPs = {ranges}\n"
                       f"Endpoint = {SERVER_IP}:{SERVER_PORT}\n")
        fp.write(client_conf)
    print("Wrote to tmp_client.conf")

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("-d", "--delete", help="Client to delete", action="store_true")
    parser.add_argument("-a", "--add", help="Client to add", action="store_true")
    parser.add_argument("-s", "--show", help="Client to show", action="store_true")
    parser.add_argument("-n", "--name", help="Client name")
    parser.add_argument("-l", "--local", help="Make client local only", action="store_true")
    parser.add_argument("-p", "--privileged", help="Privileged range", action="store_true")
    parser.add_argument("-q", "--qr", help="Show QR code instead of file", action="store_true")

    args = parser.parse_args()

    conn = sqlite3.connect("clients.db")
    cursor = conn.cursor()
    cursor.row_factory = sqlite3.Row
    if args.name is None:
        parser.print_help()
        exit(0)
    if args.show:
        clients = cursor.execute("select * from clients where name = ?", (args.name,)).fetchall()
        if len(clients) < 1:
            print(f"Client {args.name} does not exist")
            exit(0)
        client = clients[0]
        if args.qr:
            qr_code(client["ip"], client["privatekey"], client["ranges"])
        else:
            conf_file(client["ip"], client["privatekey"], client["ranges"])
        refresh_wireguard()
    elif args.delete:
        clients = cursor.execute("select * from clients where name = ?", (args.name,)).fetchall()
        if len(clients) < 1:
            print(f"Client {args.name} does not exist")
            exit(0)
        cursor.execute("DELETE FROM clients WHERE name=?", (args.delete,))
        conn.commit()
        refresh_wireguard()
    elif args.add:
        clients = cursor.execute("select * from clients where name = ?", (args.name,)).fetchall()
        if len(clients) > 0:
            print(f"Client {args.name} does already exist")
            exit(0)
        privatekey = os.popen("wg genkey").read()
        publickey = os.popen(f"echo '{privatekey}' | wg pubkey").read()
        ranges = "192.168.0.0/16, 10.8.0.0/16" if args.local else "0.0.0.0/0"

        cursor.execute("INSERT INTO clients(name, privatekey, publickey, ranges) VALUES(?, ?, ?, ?)", (args.name, privatekey, publickey, ranges))
        conn.commit()
        id = cursor.lastrowid
        ip = f"10.8.{floor(id/256) + (1 if not args.privileged else 0)}.{id%256}/32"
        cursor.execute("UPDATE clients SET ip = ? WHERE id = ?", (ip, id))
        conn.commit()
        if args.qr:
            qr_code(ip, privatekey, ranges)
        else:
            conf_file(ip, privatekey, ranges)
        refresh_wireguard()
    else:
        parser.print_help()
