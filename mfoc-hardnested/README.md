# mfoc-hardnested

> Official source code: [https://github.com/nfc-tools/mfoc-hardnested](https://github.com/nfc-tools/mfoc-hardnested)

A tool that recovers secret encryption keys from **MIFARE Classic NFC cards** and dumps their full memory contents. It requires physical access to the card via an NFC reader (e.g. ACR122U) and at least one known key to bootstrap the attack.

It combines two cryptanalytic attacks:
- **Nested attack** (Nethemba, 2008) — fast, works on cards with a predictable PRNG (original MIFARE Classic chips)
- **Hardnested attack** (Meijer & Verdult, 2015) — slower but works even when the PRNG is hardened (newer chips)

For a detailed technical explanation, see [How_it_works.md](How_it_works.md).

Based on the idea by vk496 to integrate mylazycracker into mfoc. For full credits see the AUTHORS file.

---

## Requirements

- Docker and Docker Compose
- A supported NFC reader (e.g. ACR122U) connected via USB
- At least one known sector key for the target card (the factory default `FFFFFFFFFFFF` is tried automatically)

---

## Quick Start

### 1. Build the image

```bash
docker compose build
```

### 2. Plug in your NFC reader

Make sure the reader is connected before running the container. The compose file passes through `/dev/bus/usb` so the container can access USB devices directly.

### 3. Dump a card

Place the card on the reader, then run:

```bash
docker compose run mfoc-hardnested -O /dumps/mycard.mfd
```

The dump will be saved to `./dumps/mycard.mfd` on your host machine.

---

## Usage

```
docker compose run mfoc-hardnested [options]
```

| Option | Description |
|--------|-------------|
| `-O <file>` | Output dump file path (e.g. `-O /dumps/card.mfd`) |
| `-k <key>` | Add a custom key in hex (e.g. `-k A0A1A2A3A4A5`) |
| `-f <file>` | Load keys from a file (one 12-hex-char key per line) |
| `-P <n>` | Number of probes for the nested attack (default: 150) |
| `-T <n>` | Nonce distance tolerance (default: 20) |
| `-C` | Skip default key testing |
| `-F` | Force hardnested attack (skip the nested attempt) |
| `-Z` | Low memory mode for hardnested (slower, uses less RAM) |
| `-h` | Show help |

### Examples

Dump with a custom key:
```bash
docker compose run mfoc-hardnested -k A0A1A2A3A4A5 -O /dumps/mycard.mfd
```

Load keys from a file:
```bash
docker compose run mfoc-hardnested -f /dumps/keys.txt -O /dumps/mycard.mfd
```

Force hardnested attack (for hardened cards):
```bash
docker compose run mfoc-hardnested -F -O /dumps/mycard.mfd
```

---

## Output

Dumps are saved as flat binary files in the `./dumps/` directory:

| Card type | Size |
|-----------|------|
| MIFARE Mini (S20) | 320 bytes |
| MIFARE Classic 1K (S50) | 1024 bytes |
| MIFARE Classic 4K (S70) | 4096 bytes |

---

## How it works (summary)

1. **Default key check** — tries 13+ common keys against every sector
2. **Nested attack** — uses a known sector key to cryptanalytically derive keys for remaining sectors (a few seconds per key; requires a weak/predictable PRNG)
3. **Hardnested attack** — falls back to a statistical ciphertext-only attack when the PRNG is hardened (seconds to minutes per key, always works)
4. **Dump** — reads all blocks with the recovered keys and writes a binary image

See [How_it_works.md](How_it_works.md) for the full technical breakdown including Crypto1 internals, SIMD brute-force details, and source code map.

---

## Troubleshooting

**Reader not found** — make sure the reader is plugged in before starting the container. If you get a permissions error, try running with `sudo` or add your user to the `plugdev` group.

**All keys unknown** — none of the default keys matched. Provide a known key with `-k` or load a key list with `-f`.

**Nested attack fails / hardnested is slow** — the card has a hardened PRNG. This is expected; the hardnested attack will still recover the keys but takes longer.

---

## Dependencies

- [libnfc](https://github.com/nfc-tools/libnfc/)
- [liblzma](https://tukaani.org/xz/)
