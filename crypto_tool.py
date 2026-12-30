"""File Encryption & Decryption Tool

Encrypts and decrypts files using Fernet (AES-128-CBC + HMAC), with the key
derived from a user passphrase via PBKDF2-HMAC-SHA256.
"""
import argparse
import base64
import getpass
import os
import sys

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

MAGIC = b"FEDT1"  # file format marker: MAGIC + 16-byte salt + fernet token
SALT_SIZE = 16
KDF_ITERATIONS = 480_000


def derive_key(passphrase: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=KDF_ITERATIONS,
    )
    return base64.urlsafe_b64encode(kdf.derive(passphrase.encode()))


def encrypt_file(in_path: str, out_path: str, passphrase: str) -> None:
    salt = os.urandom(SALT_SIZE)
    key = derive_key(passphrase, salt)
    fernet = Fernet(key)

    with open(in_path, "rb") as f:
        plaintext = f.read()

    token = fernet.encrypt(plaintext)

    with open(out_path, "wb") as f:
        f.write(MAGIC + salt + token)


def decrypt_file(in_path: str, out_path: str, passphrase: str) -> None:
    with open(in_path, "rb") as f:
        data = f.read()

    if not data.startswith(MAGIC):
        raise ValueError("Not a valid file produced by this tool (missing header).")

    salt = data[len(MAGIC):len(MAGIC) + SALT_SIZE]
    token = data[len(MAGIC) + SALT_SIZE:]
    key = derive_key(passphrase, salt)
    fernet = Fernet(key)

    try:
        plaintext = fernet.decrypt(token)
    except InvalidToken:
        raise ValueError("Decryption failed: wrong passphrase or corrupted file.")

    # The decrypted file is secret, so only the current user may read it.
    fd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        if hasattr(os, "fchmod"):
            os.fchmod(f.fileno(), 0o600)  # the file may already have existed
        f.write(plaintext)


def main():
    parser = argparse.ArgumentParser(description="Encrypt or decrypt a file with a passphrase.")
    sub = parser.add_subparsers(dest="command", required=True)

    enc = sub.add_parser("encrypt", help="Encrypt a file")
    enc.add_argument("input", help="Path to the plaintext file")
    enc.add_argument("output", help="Path to write the encrypted file")

    dec = sub.add_parser("decrypt", help="Decrypt a file")
    dec.add_argument("input", help="Path to the encrypted file")
    dec.add_argument("output", help="Path to write the decrypted file")

    args = parser.parse_args()
    passphrase = getpass.getpass("Passphrase: ")
    if not passphrase:
        parser.error("the passphrase cannot be empty")
    if args.command == "encrypt" and passphrase != getpass.getpass("Repeat passphrase: "):
        parser.error("the passphrases do not match")

    try:
        if args.command == "encrypt":
            encrypt_file(args.input, args.output, passphrase)
            print(f"Encrypted -> {args.output}")
        else:
            decrypt_file(args.input, args.output, passphrase)
            print(f"Decrypted -> {args.output}")
    except (ValueError, OSError) as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
