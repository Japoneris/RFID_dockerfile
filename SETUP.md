# Setup Guide — RFID with ACR122U on Linux

## Hardware
- **Reader:** ACR122U (USB, ID `072f:2200`)
- **Cards:** MIFARE Classic (rewritable)

> **Note:** MIFARE Classic has limited phone compatibility — iOS does not support it at all.
> Android support depends on the NFC chip. For cards meant to be read by phones (business card,
> WiFi), NTAG213/215 cards are a better choice.

---

## 1. Install Python dependencies

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

---

## 2. Allow USB access without sudo

The ACR122U needs to be accessible by your user. Two steps:

**a) Add a udev rule**

```bash
cat <<'RULE' | sudo tee /etc/udev/rules.d/99-acr122u.rules
SUBSYSTEM=="usb", ATTR{idVendor}=="072f", ATTR{idProduct}=="2200", GROUP="plugdev", MODE="0664", RUN+="/bin/sh -c 'chown root:plugdev /sys%p/authorized && chmod g+w /sys%p/authorized'"
RULE

sudo udevadm control --reload-rules && sudo udevadm trigger
```

This rule does two things:
- Grants USB device access to the `plugdev` group (so scripts can talk to the reader)
- Makes the sysfs `authorized` file group-writable (so the auto-reset works without sudo)

Your user must be in the `plugdev` group (check with `groups $USER`).

> **After changing the udev rule, unplug and replug the reader** for it to take effect.

**b) Blacklist the kernel NFC driver**

The Linux kernel includes a built-in driver (`pn533_usb`) that claims the ACR122U before nfcpy
can reach it. Blacklist it:

```bash
echo 'blacklist pn533_usb' | sudo tee /etc/modprobe.d/nfcpy.conf
echo 'blacklist nfc'       | sudo tee -a /etc/modprobe.d/nfcpy.conf
sudo modprobe -r pn533_usb nfc
```

**Unplug and replug the ACR122U.** Both steps above persist across reboots.

---

## 3. Verify the reader is detected

```bash
source venv/bin/activate
python3 -c "import nfc; clf = nfc.ContactlessFrontend('usb'); print('OK'); clf.close()"
```

You should see `OK`. If you get `EBUSY`, the kernel driver is still loaded (recheck step 2b).
If you get `ENODEV`, the udev rule hasn't applied (replug the device).

---

## 4. Run a script

Each project lives in its own folder. Edit the file in `data/` first, then run `write.py`.

```bash
source venv/bin/activate

# Business card
cd business_card
# edit data/contact.vcf with your details
python3 write.py

# WiFi card
cd wifi_card
# edit data/network.json with your credentials
python3 write.py
```

Place the card flat on the reader when prompted.

---

## 5. Reset the reader (if it gets stuck)

The ACR122U's firmware can get stuck after an unclean exit. With the udev rule from step 2a,
all scripts **auto-reset** the reader on startup — no sudo or manual intervention needed.

You can also reset manually:

```bash
python3 reset_reader.py
```

> If the udev rule is missing or outdated, this will fail with "Permission denied".
> Re-apply the rule from step 2a and replug the reader.

---

## Troubleshooting

| Error | Cause | Fix |
|---|---|---|
| `No such device` on re-run | Reader firmware stuck | Auto-resets if udev rule is correct; or run `python3 reset_reader.py` |
| `No such device` on first run | udev rule not applied | Replug the ACR122U |
| `Device or resource busy` | Kernel driver active | Blacklist `pn533_usb` and replug |
| `Card is not NDEF formatted` | Blank card not formatted | Use pre-formatted NDEF cards |
| `Data too large` | Content exceeds card capacity | Shorten the vCard / use a larger card |
