# Running libnfc tools with Docker

libnfc needs direct access to your NFC reader (USB device). Docker can pass through USB devices, but requires specific flags.

---

## 1. Build the image

From the `libnfc/` directory:

```bash
docker compose build
```

---

## 2. Connect your NFC reader

Plug in your reader (e.g. ACR122U) before running the container. Identify it with:

```bash
lsusb
# Example output:
# Bus 001 Device 003: ID 072f:2200 Advanced Card Systems, Ltd ACR122U
```

> **Important:** the host `pcscd` daemon claims the ACR122U and conflicts with libnfc's direct USB access. Stop it before running any container command:
> ```bash
> systemctl stop pcscd
> ```

---

## 3. Docker Compose (recommended)

A `docker-compose.yml` is provided. The host `./data/` directory is mounted as `/data` inside the container — place input files there and write output files there.

**List available tools** (default command):

```bash
docker compose run --rm libnfc
```

**Scan for connected readers:**

```bash
docker compose run --rm libnfc nfc-scan-device -v
```

**Detect a card on the reader:**

```bash
docker compose run --rm libnfc nfc-list -v
```

---

## 4. Common usage examples

### MIFARE Classic — `nfc-mfclassic`

Read a card (data blocks only):

```bash
docker compose run --rm libnfc nfc-mfclassic r a u /data/mycard.mfd
```

Read a card (data + sector trailers / keys):

```bash
docker compose run --rm libnfc nfc-mfclassic R a u /data/mycard.mfd
```

Write a dump to a card (data blocks only, keys unchanged):

```bash
docker compose run --rm libnfc nfc-mfclassic w a /data/mycard.mfd /data/keys.mfd
```

Write a dump to a card (everything: data + sector trailers):

```bash
docker compose run --rm libnfc nfc-mfclassic W a /data/mycard.mfd /data/keys.mfd
```

Format/wipe a card (reset all data to `00`, all keys to `FFFFFFFFFFFF`, ACLs to default).
**Two passes required:**

```bash
docker compose run --rm libnfc nfc-mfclassic f A u /data/dummy.mfd /data/keys.mfd f
docker compose run --rm libnfc nfc-mfclassic f B u /data/dummy.mfd /data/keys.mfd f
```

`nfc-mfclassic` flag summary:

| Flag | Meaning |
|------|---------|
| `r` | Read data blocks only |
| `R` | Read data + sector trailers (unlocked, magic cards) |
| `w` | Write data blocks only (keys/ACLs unchanged) |
| `W` | Write everything incl. sector trailers (magic cards) |
| `f` | Format: zero all data, reset keys to `FFFFFFFFFFFF` |
| `a` / `A` | Authenticate with Key A (lowercase = halt on error) |
| `b` / `B` | Authenticate with Key B (lowercase = halt on error) |
| `u` | Use default UID |
| `f` (trailing) | Force using keyfile even if UID doesn't match |

---

### MIFARE Ultralight / NTAG — `nfc-mfultralight`

Use this for MIFARE Ultralight, Ultralight C, and NTAG21x cards (ATQA `00 44`, SAK `00`, 7-byte UID).

Read:

```bash
docker compose run --rm libnfc nfc-mfultralight r /data/mycard.dmp
```

Write:

```bash
docker compose run --rm libnfc nfc-mfultralight w /data/mycard.dmp
```

Read a password-protected card:

```bash
docker compose run --rm libnfc nfc-mfultralight r /data/mycard.dmp --pwd AABBCCDD
```

---

### Set UID on a magic card — `nfc-mfsetuid`

```bash
docker compose run --rm libnfc nfc-mfsetuid DEADBEEF
```

---

## 5. Bare `docker run` (without Compose)

Replace `docker compose run --rm libnfc <tool>` with:

```bash
docker run -it --rm \
    --privileged \
    -v /dev/bus/usb:/dev/bus/usb \
    -v "$(pwd)/data:/data" \
    libnfc <tool> [args]
```

`--privileged` + `/dev/bus/usb` passthrough lets libnfc detect the reader automatically.
Alternatively, pass only the specific device (more restrictive — node number changes on replug):

```bash
docker run -it --rm \
    --device=/dev/bus/usb/001/003 \
    -v "$(pwd)/data:/data" \
    libnfc <tool> [args]
```

---

## 6. How to identify your card type

Run `nfc-list -v` and check ATQA + SAK:

| ATQA    | SAK  | Card type |
|---------|------|-----------|
| `00 04` | `08` | MIFARE Classic 1K → use `nfc-mfclassic` |
| `00 02` | `18` | MIFARE Classic 4K → use `nfc-mfclassic` |
| `00 44` | `00` | MIFARE Ultralight / NTAG → use `nfc-mfultralight` |
| `03 44` | `20` | MIFARE DESFire → not supported by libnfc utils |

---

## 7. Troubleshooting

| Symptom | Fix |
|---------|-----|
| `No NFC device found` | Reader not plugged in, or USB passthrough missing. Check `lsusb`. Try `--privileged`. |
| `Unable to open NFC device` | `pcscd` is holding the reader. Run `systemctl stop pcscd` on the host. |
| `Error: unable to select the initial sector` | Wrong keys file. The card's current keys don't match. |
| Authentication failed on some sectors | Use uppercase key flag (`A`/`B`) to tolerate errors and continue. |
| `nfc-mfclassic` fails on Ultralight card | Wrong tool. Use `nfc-mfultralight` instead. |
| Container exits immediately | No command given — this is normal. The default command prints the tool list. |

---

## 8. libnfc configuration (advanced)

The container uses `libnfc.conf.sample` copied to `/etc/nfc/libnfc.conf` at build time.
To override it, mount a custom config:

```bash
docker run -it --rm \
    --privileged \
    -v /dev/bus/usb:/dev/bus/usb \
    -v "$(pwd)/data:/data" \
    -v "$(pwd)/libnfc.conf:/etc/nfc/libnfc.conf:ro" \
    libnfc nfc-list
```

Minimal `libnfc.conf` for ACR122U:

```
device.name = "ACR122U"
device.connstring = "usb:072f/2200"
```

To debug reader detection, set the log level:

```bash
docker compose run --rm libnfc sh -c "LIBNFC_LOG_LEVEL=3 nfc-list -v"
```
