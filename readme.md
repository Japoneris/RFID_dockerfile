# DockerFiles for NFC tools

Installing NFC tools sucks: lack of documentation, conflict between libraries, ...

Here, you will find dockerfiles + compose for the main tools:

- [mfoc](mfoc/README.md) — recover keys using the nested attack
- [mfoc-hardnested](mfoc-hardnested/README.md) — recover keys using the hardnested attack
- [mfcuk](mfcuk/README.md) — recover keys using the darkside attack
- [libnfc](libnfc/README.md) — read, write, and format MIFARE Classic cards via `nfc-mfclassic`

> **Note:** These files are tested with an ACR122U reader. There is no guarantee for other hardware.
> See [SETUP.md](SETUP.md) for driver setup and USB access configuration.

---

# Prerequisites

Before running any tool, **stop the `pcscd` daemon** — it conflicts with libnfc's direct USB access:

```bash
sudo systemctl stop pcscd
# or:
sudo killall pcscd
```

Verify the reader is found:
```bash
cd libnfc
docker compose run libnfc nfc-list
```

Expected output: one device listed, one tag found with the card's UID.
If you see `No NFC device found` → pcscd is still running or USB passthrough failed.

---

# How to Clone a Card

## Step 1 — Dump the source card

Use one of the three cracking tools to recover keys and dump the source card:

```bash
# mfoc (nested attack — most common)
cd mfoc
docker compose run mfoc mfoc -O /data/source.dmp

# mfoc-hardnested (if nested fails)
cd mfoc-hardnested
docker compose run mfoc-hardnested mfoc-hardnested -O /data/source.dmp

# mfcuk (darkside attack — last resort, slow)
cd mfcuk
docker compose run mfcuk mfcuk -C -R 0:A -s 250 -S 250 -o /data/source.dmp
```

## Step 2 — Copy the dump to the libnfc data folder

The Docker container only has access to `libnfc/data/` (mapped to `/data`).

```bash
cp <tool>/data/source.dmp libnfc/data/source.dmp
```

---

## Case A — Target card is blank (factory defaults)

The card has all-default keys (`FFFFFFFFFFFF`). Write directly:

```bash
cd libnfc

# Standard card
docker compose run libnfc nfc-mfclassic w a /data/source.dmp

# Magic/UID-writable card (also overwrites block 0 / UID)
docker compose run libnfc nfc-mfclassic w a u /data/source.dmp
```

Use lowercase `w` to write data only (keeps sector trailer keys).
Use uppercase `W` to also overwrite keys and access bits.

Verify:
```bash
docker compose run libnfc nfc-mfclassic R a /data/readback.dmp
python3 mifare_reader.py libnfc/data/readback.dmp
```

---

## Case B — Target card already has data (non-default keys)

You need the target card's current dump to authenticate its sectors.

### Step B1 — Dump the target card

Crack and dump the target card the same way as the source (Step 1), saving it separately:

```bash
cd mfoc
docker compose run mfoc mfoc -O /data/target_keys.dmp
cp mfoc/data/target_keys.dmp libnfc/data/target_keys.dmp
```

### Step B2 — Write the source data using the target's keys

```bash
cd libnfc

# Standard card
docker compose run libnfc nfc-mfclassic W a /data/source.dmp /data/target_keys.dmp

# Magic/UID-writable card
docker compose run libnfc nfc-mfclassic W a u /data/source.dmp /data/target_keys.dmp
```

The second dump file (`target_keys.dmp`) is used **only for authentication** — its data is not written.
Only the source dump's data is written to the card.

> **Note:** You should not be able to run the write command twice without re-authenticating.
> Expected output:
> ```
> Card unlocked
> Writing 64 blocks |................................................................|
> Done, 64 of 64 blocks written.
> ```

Verify:
```bash
docker compose run libnfc nfc-mfclassic R a /data/readback.dmp
python3 mifare_reader.py libnfc/data/readback.dmp
```

---

# How to Wipe a Card (Factory Reset)

Wipe = write all-zero data with default keys (`FFFFFFFFFFFF`) to every block.

You need the card's **current keys** to authenticate before wiping.
If you don't have a dump, crack it first with mfoc (see Step 1 above).

```bash
cp <your_card_dump.dmp> libnfc/data/current_keys.dmp
cd libnfc
```

## Method A — `f` (format) command — simplest

Resets all keys to `FFFFFFFFFFFF`, all data to `00`, and all ACLs to default.
**Two passes are required** (one per key type):

```bash
# Pass 1 — authenticate using Key A
docker compose run libnfc nfc-mfclassic f A u /data/current_keys.dmp /data/current_keys.dmp f

# Pass 2 — authenticate using Key B
docker compose run libnfc nfc-mfclassic f B u /data/current_keys.dmp /data/current_keys.dmp f
```

**Argument reference:**

| Position | Value | Meaning |
|----------|-------|---------|
| 1 | `f` | Format/wipe command |
| 2 | `A` / `B` | Which key to authenticate with (uppercase = tolerate sector errors) |
| 3 | `u` | Allow block 0 write (magic cards); safe to include on regular cards |
| 4 | `/data/current_keys.dmp` | Any valid MFD — its content is **ignored** by `f` |
| 5 | `/data/current_keys.dmp` | Keys used for authentication |
| 6 | `f` (trailing) | **Force** using the keyfile — **mandatory** for non-default keys |

> The trailing `f` is the most common mistake. Without it the tool only tries built-in default keys
> and silently fails on cards with custom keys.

## Method B — `W` command with explicit blank dump

Requires preparing a blank dump file first:

```bash
# blank_target.dmp = a zeroed 1K dump with FFFFFFFFFFFF keys
docker compose run libnfc nfc-mfclassic W a /data/blank_target.dmp /data/current_keys.dmp

# Magic/UID-writable card:
docker compose run libnfc nfc-mfclassic W a u /data/blank_target.dmp /data/current_keys.dmp
```

### Flag reference

| Flag | Meaning |
|------|---------|
| `W`  | Write data blocks **and** sector trailers (keys + access bits) |
| `w`  | Write data blocks only — sector trailers/keys are **not** changed |
| `a`  | Authenticate using Key A from the keys file |
| `b`  | Authenticate using Key B from the keys file |
| `u`  | Also write block 0 (UID + manufacturer data) — magic cards only |

## Verify the wipe

```bash
docker compose run libnfc nfc-mfclassic R a /data/readback.dmp
python3 mifare_reader.py libnfc/data/readback.dmp
```

Expected: all data blocks `00`, sector trailers with `FFFFFFFFFFFF` keys and access bits `FF 07 80 69`.

---

# Troubleshooting

| Error | Cause | Fix |
|---|---|---|
| `No NFC device found` | pcscd is running | `sudo systemctl stop pcscd` |
| `unable to select the initial sector` | Wrong keys file | Crack the card first with mfoc, use the recovered dump as keys file |
| `Sector X — Authentication failed` | Sector has different key | Use `extended-std.keys` with mfoc to recover all keys |
| Write succeeds but data not erased | Used `w` instead of `W` | Use uppercase `W` to also reset keys and access bits |
| `nfc-mfclassic: command not found` | Image not built | Run `docker compose build` first |
| `EBUSY` in Python/nfcpy | Kernel driver active | Blacklist `pn533_usb` (see SETUP.md) |
