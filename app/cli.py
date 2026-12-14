import argparse
import os
import sys

# Ensure project root is in sys.path when invoked as `python app/cli.py`
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from kms.aes_kms import (
    KeyStore,
    enc_gcm,
    dec_gcm,
    enc_cbc_hmac,
    dec_cbc_hmac,
    read_container_header,
)

DATA = "data"
OUT = "outputs"
os.makedirs(DATA, exist_ok=True)
os.makedirs(OUT, exist_ok=True)


def key_cmd(args):
    ks = KeyStore(args.keystore)
    if args.action == "new":
        meta = ks.new_key(args.label, args.password)
        print("Created key:", meta)
    elif args.action == "rotate":
        meta = ks.rotate(args.label, args.password)
        print("Rotated; new active key:", meta)
    elif args.action == "list":
        with open(ks.path, "r", encoding="utf-8") as f:
            print(f.read())


def enc_cmd(args):
    ks = KeyStore(args.keystore)
    rec, key = ks.get_active_key(args.label, args.password)
    if args.mode == "gcm":
        enc_gcm(args.infile, args.outfile, key, rec["key_id"])
    elif args.mode == "cbc":
        enc_cbc_hmac(args.infile, args.outfile, key, rec["key_id"])
    ks.increment_uses(rec["key_id"])
    print(f"Encrypted ({args.mode.upper()}) with key_id={rec['key_id']}: {args.outfile}")


def dec_cmd(args):
    ks = KeyStore(args.keystore)
    try:
        hdr = read_container_header(args.infile)
        mode = hdr.get("mode")
        key_id = hdr.get("key_id")
        _, key = ks.get_key_by_id(key_id, args.password)
        if mode == "GCM":
            dec_gcm(args.infile, args.outfile, key)
            print(f"Decrypted (GCM) using key_id={key_id}: {args.outfile}")
        elif mode == "CBC-HMAC":
            dec_cbc_hmac(args.infile, args.outfile, key)
            print(f"Decrypted (CBC-HMAC) using key_id={key_id}: {args.outfile}")
        else:
            raise ValueError("Unsupported container mode")
    except Exception:
        print("Error: container authentication failed or invalid password/header", file=sys.stderr)
        sys.exit(1)


def tamper_cmd(args):
    with open(args.infile, "rb") as f:
        b = bytearray(f.read())
    if len(b) > 20:
        b[-1] ^= 0xFF
    with open(args.infile, "wb") as f:
        f.write(b)
    print("Tampered one byte in container:", args.infile)


def main():
    ap = argparse.ArgumentParser(description="AES-GCM / AES-CBC+HMAC KMS CLI")
    ap.add_argument("--keystore", default="kms/keystore.json", help="Path to keystore JSON")
    sp = ap.add_subparsers(dest="cmd", required=True)

    pk = sp.add_parser("key", help="Key management")
    sk = pk.add_subparsers(dest="action", required=True)
    sk.add_parser("list")
    pnew = sk.add_parser("new")
    pnew.add_argument("--label", required=True)
    pnew.add_argument("--password", required=True)
    prot = sk.add_parser("rotate")
    prot.add_argument("--label", required=True)
    prot.add_argument("--password", required=True)

    pe = sp.add_parser("enc", help="Encrypt file")
    pe.add_argument("--in", dest="infile", required=True)
    pe.add_argument("--out", dest="outfile", required=True)
    pe.add_argument("--mode", choices=["gcm", "cbc"], default="gcm")
    pe.add_argument("--label", required=True)
    pe.add_argument("--password", required=True)

    pd = sp.add_parser("dec", help="Decrypt file")
    pd.add_argument("--in", dest="infile", required=True)
    pd.add_argument("--out", dest="outfile", required=True)
    pd.add_argument("--label", required=False, default=None)
    pd.add_argument("--password", required=True)

    pt = sp.add_parser("tamper", help="Flip one byte in container for negative testing")
    pt.add_argument("--in", dest="infile", required=True)

    args = ap.parse_args()
    if args.cmd == "key":
        key_cmd(args)
    elif args.cmd == "enc":
        enc_cmd(args)
    elif args.cmd == "dec":
        dec_cmd(args)
    elif args.cmd == "tamper":
        tamper_cmd(args)


if __name__ == "__main__":
    main()
