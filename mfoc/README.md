# mfoc — MIFARE Offline Cracker

> Official source code: [https://github.com/nfc-tools/mfoc](https://github.com/nfc-tools/mfoc)

`mfoc` recovers all sector keys from a **MIFARE Classic NFC card** and dumps its full memory to a binary file.

It uses the **Nested Authentication Attack**: given at least one known sector key (factory default or user-supplied), it exploits a weakness in MIFARE Classic's PRNG to derive all remaining keys without brute force.

> **Limitation:** if the card's PRNG is hardened (non-predictable nonces), mfoc cannot proceed and exits with code 9.

---

## How it works

### 1. Key discovery

mfoc first tries 13 hardcoded default keys (e.g. `FFFFFFFFFFFF`, `A0A1A2A3A4A5`) plus any keys you supply. It needs at least one to succeed.

### 2. Nested attack

Using the known key, it authenticates to one sector, then sends a nested auth request to a locked sector. Because the card's PRNG is a predictable 16-bit LFSR, the encrypted nonce leaks enough information to recover the 48-bit Crypto1 key through LFSR reversal.

This is repeated for every locked sector (Key A and Key B separately).

### 3. Dump

Once all keys are found, every block is read and written to a flat binary file:

| Card type | Sectors | Output size |
|-----------|---------|-------------|
| 1K (S50)  | 16      | 1024 B      |
| 2K        | 32      | 2048 B      |
| 4K (S70)  | 40      | 4096 B      |

---

## Requirements

- Docker + Docker Compose
- An NFC reader connected via USB (e.g. ACR122U)
- A MIFARE Classic card placed on the reader

---

## Quick start

### 1. Plug in your NFC reader

Verify it is detected on the host:

```bash
lsusb
# Example: Bus 001 Device 003: ID 072f:2200 Advanced Card Systems, Ltd ACR122U
```

If `pcscd` is running on the host, it may block the reader. Stop it first:

```bash
sudo systemctl stop pcscd
```

### 2. Place the card on the reader, then run

```bash
docker compose run --rm mfoc
```

The dump is written to `./dumps/mycard.mfd` on your host.

---

## Common usage

**Custom output filename:**

```bash
docker compose run --rm mfoc -O /dumps/badge.mfd
```

**Supply an extra known key:**

```bash
docker compose run --rm mfoc -k A0A1A2A3A4A5 -O /dumps/mycard.mfd
```

**Load a key file** — place `keys.txt` in `./data/`, then:

```bash
docker compose run --rm mfoc -f /data/keys.txt -O /dumps/mycard.mfd
```

**Tune probe count and nonce tolerance:**

```bash
docker compose run --rm mfoc -P 50 -T 30 -O /dumps/mycard.mfd
```

**Show help:**

```bash
docker compose run --rm mfoc -h
```

---

## Volume mounts

| Host path | Container path | Purpose |
|-----------|----------------|---------|
| `./dumps` | `/dumps`       | Output dump files |
| `./data`  | `/data` (ro)   | Input files: key lists, libnfc config, etc. |

---

## Options

| Flag | Default | Description |
|------|---------|-------------|
| `-O <file>` | — | Output dump file **(required)** |
| `-k <key>` | — | Add a known key (12 hex chars, repeatable) |
| `-f <file>` | — | Load keys from a file (one per line) |
| `-P <n>` | 150 | Probes per sector |
| `-T <n>` | 20 | Nonce distance tolerance |
| `-D <file>` | — | Write partial info if card is not vulnerable (exit 9) |

---

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | Success — full dump written |
| 9 | Card PRNG not vulnerable to nested attack |
| 1 | Failure — no tag, no key found, or I/O error |

---

## Troubleshooting

| Symptom | Fix |
|---------|-----|
| `No NFC device found` | Check USB passthrough. Try replugging the reader. |
| `Unable to open NFC device` | Stop `pcscd` on the host: `sudo systemctl stop pcscd` |
| `WARNING: tag type is not supported` | Card is not MIFARE Classic — mfoc only targets this chip family |
| Exit code 9 | Card has a hardened PRNG; the nested attack does not apply |

---

## Advanced: libnfc configuration

If the reader is not detected automatically, place a `libnfc.conf` in `./data/` and mount it:

```bash
docker compose run --rm \
  -v "$(pwd)/data/libnfc.conf:/etc/nfc/libnfc.conf:ro" \
  mfoc -O /dumps/mycard.mfd
```

Minimal config for ACR122U:

```
device.name = "ACR122U"
device.connstring = "usb:072f/2200"
```
