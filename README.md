# Vault

`vault` is a small C++ CLI password vault that stores encrypted entries in a SQLite database.

## Requirements

- CMake 3.16+
- C++17 compiler
- `argon2`
- `pkg-config`
- `openssl`
- `sqlite3`

## Recommended Usage

The simplest way to use this project is the Docker-backed wrapper script from the repo root:

```bash
./vault
```

The wrapper:

- mounts `./data` into the container at `/data`
- uses your current user and group IDs for file ownership
- forwards `VAULT_MASTER_PASSWORD` and `VAULT_ENTRY_PASSWORD` if they are set
- builds the Docker image automatically if it does not exist yet

The first real wrapper command will build the image automatically if needed.

## Quick Start

Initialize a new vault once:

```bash
./vault init
```

Add an entry:

```bash
./vault add github -u alice --note "personal account"
```

Read an entry:

```bash
./vault get github
```

Reveal the stored password explicitly:

```bash
./vault get github --show-password
```

List stored services:

```bash
./vault list
```

Replace an existing entry:

```bash
./vault set github -u alice --note "rotated password"
```

Remove an entry:

```bash
./vault remove github
```

Clear all stored entries but keep the vault initialized:

```bash
./vault clear
```

Important:

- Run `init` only once per database file.
- The default database file for the wrapper is `./data/vault.db`.
- If `./data/vault.db` already exists, use `add`, `get`, `list`, `set`, or `remove` instead of `init`.

## Wrapper Setup

The repo includes a wrapper script at [vault](/Users/robert/Documents/Development/c_plus_plus/vault/vault) so you can use short commands from the project root.

If you want to pre-build the image explicitly:

```bash
./vault build-image
```

If you want to use `vault ...` instead of `./vault ...`, symlink the wrapper into a directory already on your `PATH`:

```bash
mkdir -p "$HOME/.local/bin"
ln -sf "$PWD/vault" "$HOME/.local/bin/vault"
```

Then you can run:

```bash
vault list
vault add github -u alice
vault clear --yes
```

## Automation

For non-interactive use, pass secret values through environment variables instead of command-line arguments.

```bash
export VAULT_MASTER_PASSWORD='correct horse battery staple'
export VAULT_ENTRY_PASSWORD='S3cure!Passw0rd'

./vault --master-password-env VAULT_MASTER_PASSWORD \
  add github \
  -u alice \
  --entry-password-env VAULT_ENTRY_PASSWORD

./vault --master-password-env VAULT_MASTER_PASSWORD get github --show-password
```

## Help

Show CLI usage:

```bash
./vault --help
```

Show wrapper-specific help:

```bash
./vault --wrapper-help
```

## Raw Docker

Raw Docker commands still work if you prefer them:

```bash
docker build -t vault .

docker run --rm -it \
  -u "$(id -u):$(id -g)" \
  -v "$PWD/data:/data" \
  vault init
```

For non-interactive Docker runs, pass secrets with environment variables:

```bash
export VAULT_MASTER_PASSWORD='correct horse battery staple'
export VAULT_ENTRY_PASSWORD='S3cure!Passw0rd'

docker run --rm \
  -u "$(id -u):$(id -g)" \
  -v "$PWD/data:/data" \
  -e VAULT_MASTER_PASSWORD \
  -e VAULT_ENTRY_PASSWORD \
  vault \
  --master-password-env VAULT_MASTER_PASSWORD \
  add github \
  -u alice \
  --entry-password-env VAULT_ENTRY_PASSWORD
```

## CLI Reference

```text
vault [--db PATH] [--master-password-env VAR] init
vault [--db PATH] [--master-password-env VAR] add SERVICE [--username NAME|-u NAME] [--note TEXT] [--entry-password-env VAR]
vault [--db PATH] [--master-password-env VAR] set SERVICE [--username NAME|-u NAME] [--note TEXT] [--entry-password-env VAR]
vault [--db PATH] [--master-password-env VAR] get SERVICE [--show-password]
vault [--db PATH] [--master-password-env VAR] list
vault [--db PATH] [--master-password-env VAR] remove SERVICE
vault [--db PATH] [--master-password-env VAR] clear [--yes]
```

Notes:

- Inside the CLI, the database path defaults to `vault.db`.
- When you use the wrapper, that default file lives on the host at `./data/vault.db`.
- Override the database path with `--db /path/to/vault.db`.
- `add` fails if the service already exists.
- `set` inserts or replaces an existing entry.
- Use `--username` or `-u` to pass the username explicitly.
- If no username flag is provided, the CLI prompts for it.
- `get` hides the stored password by default; pass `--show-password` to print it.
- `clear` deletes all stored entries but leaves the vault initialized.
- `clear` asks for confirmation unless you pass `--yes`.
- Password prompts are hidden when run in a real terminal.

## Native Build

```bash
cmake -S . -B build
cmake --build build
```

The compiled binary is:

```bash
./build/vault
```

If you want to run the native binary directly instead of using Docker, the CLI syntax is the same:

```bash
./build/vault init
./build/vault add github -u alice
./build/vault get github --show-password
./build/vault clear --yes
```

## Test

Run the smoke test after building:

```bash
ctest --test-dir build --output-on-failure
```

## Security Features

Plain-language definitions for the crypto terms used below are included in the Terminology section later in this README.

This vault is designed to protect secrets at rest in a local SQLite database. The implementation currently provides:

- Argon2id key derivation for newly initialized vaults, using a random 16-byte salt plus stored time, memory, and parallelism parameters.
- Backward-compatible support for older vaults that were initialized with PBKDF2-HMAC-SHA256.
- A 32-byte master key derived from the master password, then split into separate logical keys for encryption and service lookup.
- A stored HMAC-based verifier so the vault can validate the master password without storing the password itself.
- AES-256-GCM encryption for each entry with a fresh random 12-byte nonce and a 16-byte authentication tag.
- Per-entry authenticated encryption, which means modified ciphertext, nonce, or tag data is detected during decryption.
- AES-GCM associated data bound to `service_hash` for newly initialized vaults, which prevents encrypted entry blobs from being swapped between service rows without detection.
- HMAC-SHA256 hashing of the service name for lookups, so service names are not stored in plaintext in the database.
- Hidden terminal input for passwords when the program is run in a real TTY.
- RAII-based wiping of sensitive in-memory buffers such as derived keys, serialized entry payloads, and prompted password strings on both success and exception paths.
- SQLite `secure_delete`, which asks SQLite to overwrite deleted content instead of leaving old ciphertext behind in freed pages.
- Restrictive database file permissions when possible: the vault attempts to set the database file to owner read/write only.

Compatibility note:

- Existing PBKDF2-based vaults remain readable and writable for backward compatibility.
- Argon2id metadata and `service_hash`-bound AES-GCM associated data are applied automatically only to vaults created with the current `init` command.
- There is no in-place migration command yet. To move an older vault to the newer format, create a new vault and re-add the entries there.

## Security Limitations

This is still a simple local vault, not a full password-manager platform. Important caveats:

- If an attacker gets the database file, they can still perform offline password guessing against the master password.
- `get` no longer prints the stored password unless `--show-password` is passed, but any revealed password still goes to stdout.
- The number of stored entries and entry update timestamps remain visible in SQLite metadata.
- Environment variables are convenient for automation, but on some systems they may be visible to other local processes or end up in shell history if used carelessly.
- The code makes a best effort to wipe sensitive data, but C++ and library internals can still leave extra copies in memory outside the program's control.

## Terminology

This section explains the main crypto and security terms used in this project in plain language.

### Argon2id

Argon2id is a modern password-based key derivation function.

What it does:

- Turns a password into a cryptographic key.
- Uses CPU work and memory usage to make offline password guessing more expensive.

Why it is used here:

- Newly initialized vaults derive their master key with Argon2id instead of PBKDF2.

### PBKDF2

PBKDF2 is a password-based key derivation function.

What it does:

- Takes a human password and turns it into a cryptographic key.
- Repeats hashing many times to make brute-force guessing slower.

Why it is used here:

- Older vaults may still use PBKDF2 for backward compatibility.

Limitation:

- PBKDF2 is not memory-hard, so modern password vaults often prefer Argon2.

### HMAC

HMAC stands for Hash-based Message Authentication Code.

What it does:

- Combines a secret key with input data and produces a fixed-size output.
- Lets you verify data in a way that depends on knowing the secret key.

Why it is used here:

- To verify the master password without storing the password itself.
- To derive service lookup values without storing service names in plaintext.

### SHA-256

SHA-256 is a cryptographic hash function.

What it does:

- Takes input data of any size and produces a 256-bit digest.
- Small input changes produce very different outputs.

Why it is used here:

- As the hash inside legacy PBKDF2 vaults.
- As the hash inside HMAC.

### AES-256-GCM

AES-256-GCM is an authenticated encryption algorithm.

Breakdown:

- `AES` is the block cipher.
- `256` means it uses a 256-bit key.
- `GCM` is the mode of operation that adds integrity checking.

What it does:

- Encrypts data so it cannot be read without the key.
- Detects tampering, so modified ciphertext fails to decrypt correctly.

Why it is used here:

- Each stored vault entry is encrypted with AES-256-GCM.

### Cipher

A cipher is an algorithm used to transform readable data into unreadable data and back again with the right key.

In this project:

- AES is the cipher.

### Authenticated Encryption

Authenticated encryption protects both confidentiality and integrity.

What that means:

- Confidentiality: attackers cannot read the plaintext.
- Integrity: attackers cannot change the encrypted data without detection.

In this project:

- AES-256-GCM provides authenticated encryption for each vault entry.

### Key Derivation

Key derivation is the process of turning one secret into one or more cryptographic keys.

In this project:

- The master password is converted into a master key with Argon2id for newly initialized vaults.
- Older vaults may still use PBKDF2.
- That master key is then used to derive separate keys for encryption and service lookup.

This separation helps avoid reusing one key for multiple purposes.

### Salt

A salt is random data added before password-based key derivation.

What it does:

- Ensures the same password does not always produce the same derived key.
- Prevents attackers from reusing precomputed lookup tables across many databases.

In this project:

- A random 16-byte salt is stored in the database metadata.

### Nonce

A nonce is a value that should be unique for a given key.

What it does:

- Prevents repeated encryption from producing predictable patterns.

In this project:

- Each entry encryption uses a fresh random 12-byte nonce for AES-GCM.

Important:

- Reusing a nonce with the same key in GCM is dangerous.

### Authentication Tag

An authentication tag is extra data produced during authenticated encryption.

What it does:

- Lets the decrypting side verify that the ciphertext and associated encryption state were not modified.

In this project:

- AES-GCM produces a 16-byte authentication tag for each entry.

### Associated Data

Associated data is data that is authenticated together with ciphertext but is not itself encrypted.

What it does:

- Ties encryption to extra context.
- Causes decryption to fail if that context does not match.

In this project:

- Newly initialized vaults bind AES-GCM authentication to the stored `service_hash`, so ciphertext copied to a different row will not authenticate.

### Plaintext and Ciphertext

- Plaintext: the original readable data.
- Ciphertext: the encrypted unreadable form of that data.

In this project:

- Service name, username, password, and note are serialized into plaintext before encryption.
- The database stores ciphertext, not the plaintext entry payload.

### Service Hash

The service hash is the keyed HMAC output used to look up an entry by service name.

Why it exists:

- So the database can find an entry without storing the service name in plaintext.

What it protects:

- Someone reading the raw SQLite file does not immediately see service names such as `github` or `gmail`.

What it does not hide:

- The number of entries.
- That the same service name will map to the same stored lookup value within the same vault.

### Constant-Time Comparison

Constant-time comparison is a way to compare secrets without exiting early on the first mismatch.

Why it matters:

- Early exits can sometimes leak information through timing differences.

In this project:

- It is used when comparing the expected and actual master-password verifier values.

### Offline Password Guessing

Offline password guessing means an attacker has a copy of the encrypted database and can test password guesses locally without talking to your system.

Why it matters:

- The attacker can try many guesses without rate limits from the application.

What helps:

- A strong master password.
- A memory-hard password-based key derivation step such as Argon2id.

### Memory-Hard

A memory-hard algorithm is designed to require substantial memory as well as CPU time.

Why this matters:

- It makes large-scale password guessing harder, especially on GPUs and specialized hardware.

Example:

- Argon2 is memory-hard.
- PBKDF2 is not memory-hard.

### secure_delete

`secure_delete` is a SQLite setting.

What it does:

- Tells SQLite to overwrite deleted content instead of leaving old bytes behind in freed database pages.

Why it matters:

- Deleted encrypted data is less likely to remain recoverable from the database file.

### TTY

TTY means an interactive terminal session.

Why it matters here:

- When the program detects a real terminal, it hides password input while you type.
- In non-interactive use, input may come from stdin or environment variables instead.

## Project Layout

```text
src/main.cpp       CLI entry point
src/vault.cpp      SQLite-backed vault operations
src/crypto.cpp     Key derivation, HMAC, and AES-GCM helpers
src/terminal.cpp   Interactive terminal input helpers
tests/smoke.sh     End-to-end smoke test
```
