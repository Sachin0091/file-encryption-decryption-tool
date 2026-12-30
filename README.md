# File Encryption & Decryption Tool

A CLI tool that encrypts and decrypts files using **Fernet** (AES-128-CBC with
HMAC authentication). The encryption key is derived from a user-supplied
passphrase using PBKDF2-HMAC-SHA256 (480,000 iterations) with a random
per-file salt, so the same passphrase never produces the same key twice.

## Features
- Authenticated encryption (tamper-evident — wrong key/corrupted file is detected)
- Passphrase-based key derivation (PBKDF2, no need to manage separate key files)
- Random salt stored alongside the ciphertext for correct decryption
- Passphrase entered via hidden prompt (never passed as a CLI argument)
  and asked for twice when encrypting, so a typo cannot lock you out
- Decrypted files are readable only by your own user account

## Usage
```bash
pip install -r requirements.txt

python crypto_tool.py encrypt secret.txt secret.txt.enc
python crypto_tool.py decrypt secret.txt.enc secret_decrypted.txt
```

## How it works
1. On encryption, a random 16-byte salt is generated and combined with your
   passphrase via PBKDF2 to derive a 256-bit key.
2. The file contents are encrypted with Fernet using that key.
3. The output file stores: `MAGIC header + salt + Fernet token`.
4. On decryption, the salt is read back out, the same key is re-derived from
   your passphrase, and the token is verified and decrypted.

## Requirements
Python 3.10+, `cryptography` (see `requirements.txt`).
