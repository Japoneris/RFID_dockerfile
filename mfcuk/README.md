# mfcuk — MiFare Classic Universal toolKit

> Official source code: [https://github.com/nfc-tools/mfcuk](https://github.com/nfc-tools/mfcuk)

`mfcuk` implements the **DarkSide attack** against MIFARE Classic NFC cards. Its key capability: **recover at least one sector key without knowing any key beforehand**. Once a first key is recovered, it can be chained with the nested attack (MFOC) to recover all remaining keys.

> Works on cards with a predictable (fixed-seed or low-entropy) PRNG. Newer hardened cards are immune.

---

## How it works

MIFARE Classic cards use the **Crypto1** cipher. Normally, attacking a sector requires already knowing a key for another sector. The DarkSide attack bypasses this entirely:

1. **Nonce fixation** — the tool power-cycles the RF field with precise timing to force the card's PRNG to produce the same nonce repeatedly.
2. **Encrypted NACK leak** — by sending a wrong authentication answer with carefully guessed parity bits, the card responds with an encrypted 4-bit error code (`0x5`). Each such response leaks one keystream bit.
3. **Key reconstruction** — after collecting 8 keystream bits across 8 variations of the reader nonce, `lfsr_common_prefix()` reconstructs the Crypto1 LFSR state and rolls it back to recover the 48-bit key.

Typical runtime: **~2 minutes** per sector on an ACR122U reader.

See [How_it_works.md](How_it_works.md) for a full technical breakdown.

---

## Requirements

- Docker and Docker Compose
- A supported USB NFC reader physically connected (e.g. **ACR122U**, SCL3711)
- Linux host (USB passthrough is straightforward; see [macOS/Windows notes](#macos--windows) below)

---

## Quick Start

```bash
# 1. Build the image
docker compose build

# 2. Verify the tool is working (shows help)
docker compose run mfcuk

# 3. Recover all keys from a card — place card on reader first
docker compose run mfcuk -C -R -1 -v 2
```

Output files (`.mfd` dumps) are saved to `./data/` on your host.

---

## Common Commands

### Recover all sector keys from scratch
```bash
docker compose run mfcuk -C -R -1 -v 2
```

### Recover a single sector key (sector 0, key A)
```bash
docker compose run mfcuk -C -R 0:A -v 2
```

### Save recovered keys to a dump file
```bash
docker compose run mfcuk -C -R -1 -o /data/card.mfd -v 2
```

### Resume from a previous snapshot (crash recovery)
```bash
docker compose run mfcuk -C -R -1 -I /data/snapshot.mfd -O /data/snapshot.mfd -v 2
```

### Adjust timing delays (helps with unstable readers)
```bash
# -s = sleep after field ON (ms), -S = sleep at field OFF (ms)
docker compose run mfcuk -C -R -1 -s 250 -S 250 -v 2
```

### Recover key from a Proxmark3 sniffed trace (no reader needed)
```bash
docker compose run mfcuk -P 0x5c72325e:0x50829cd6:0xb8671f76:0xe00eefc9:0x4888964f
```

---

## Output Files

The `./data/` directory is mounted into the container at `/data`. Use `/data/filename.mfd` in any `-o`, `-O`, `-i`, or `-I` flags so files persist after the container exits.

A `snapshot.mfd` is automatically saved after each key recovery attempt. If the tool is interrupted, restart with `-I /data/snapshot.mfd` to resume.

---

## Verifying Your NFC Reader

```bash
# List USB devices — confirm your reader appears
lsusb

# Test libnfc can see the reader (inside the container)
docker compose run --entrypoint nfc-list mfcuk
```

The compose file mounts `/dev/bus/usb` with `privileged: true` so libnfc can access the reader directly.

### Reader not detected?

Create a `libnfc.conf` file next to the `Dockerfile`:

```ini
# ACR122U example
device.name = "ACR122U"
device.connstring = "usb:072f/2200"
```

Common USB IDs:

| Reader             | Vendor:Product         |
|--------------------|------------------------|
| ACR122U            | 072f:2200              |
| SCL3711            | 04e6:5591              |
| PN532 (UART)       | uart:/dev/ttyUSB0:115200 |

Then add to the `Dockerfile` before `ENTRYPOINT`:
```dockerfile
COPY libnfc.conf /etc/nfc/libnfc.conf
```
And rebuild:
```bash
docker compose build
```

---

## macOS / Windows

USB passthrough is not natively supported by Docker Desktop on macOS or Windows.

- **macOS**: Run Docker inside a Linux VM with USB passthrough.
- **Windows (WSL2)**: Use [usbipd-win](https://github.com/dorssel/usbipd-win) to attach the USB device to WSL2, then run Docker from WSL2:
  ```powershell
  # In PowerShell (admin)
  usbipd list
  usbipd bind --busid <BUSID>
  usbipd attach --wsl --busid <BUSID>
  ```

---

## CLI Reference

```
mfcuk [options]

  -C              Connect to reader (required for live attacks)
  -R sector[:A/B] Recover key (-1 = all sectors)
  -V sector[:A/B[:key]] Verify key
  -D              Try default keys first
  -d <key>        Add a custom default key (12 hex chars)
  -i <file>       Load simple dump (.mfd)
  -I <file>       Load extended dump (.mfd_ext)
  -o <file>       Save simple dump
  -O <file>       Save extended dump
  -U <UID>        Force specific UID (8 hex chars)
  -M <type>       Force tag type (8 = 1K, 24 = 4K)
  -s <ms>         Sleep after field ON (default: 50 ms)
  -S <ms>         Sleep at field OFF (default: 10 ms)
  -P uid:Nt:Nr_enc:Ar:At  Recover key from Proxmark3 sniff (offline)
  -F <file>       Fingerprint a dump against known card templates
  -v <level>      Verbosity (0–3)
```
