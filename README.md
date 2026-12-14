# Ducky One 2 TKL (DKON1887) firmware downgrade

If your DKON1887 intermittently stops responding at computer startup, you may have factory firmware V1.01.01. Ducky's latest publicly available firmware for this model is V1.00.07, but the normal updater rejects the downgrade.

You can try downgrading using one of the methods below. Use these instructions **only for DKON1887**. The original firmware cannot be backed up or restored from the saved metadata alone; a failed update can leave your keyboard unusable. Do not disconnect it during flashing.

## Windows fix

Download [V1.00.07 from Ducky](https://cdn.shopify.com/s/files/1/0728/4382/1295/files/One2_TKL_NL_V1.00.07_295.exe?v=1744793115) and run the official updater with its undocumented `-force` option to bypass the version check. From PowerShell in the download directory:

```powershell
.\One2_TKL_NL_V1.00.07_295.exe -force
```

This option was verified in the executable but has not been tested on native Windows.

## Linux fix

You need Python 3 and the system libusb 1.0 library. No external tools are needed. Download `dkon1887.py`, connect only one DKON1887 directly to your computer, close any other updater and run this command from the script's directory:

```bash
sudo python3 dkon1887.py
```

Select **US** (horizontal Enter, long left Shift) or **EU** (tall Enter, short left Shift) according to your physical keyboard, not your operating system's language. Confirm the downgrade when prompted.

The script downloads the official firmware, verifies it, preserves the factory metadata format, flashes V1.00.07 and verifies that the application starts. It refuses to flash if your device's factory metadata does not match the tested V1.01.01 configuration. If an error occurs after flashing starts, keep the output and seek recovery advice rather than blindly retrying.

Optional: run `sudo python3 dkon1887.py --check` to identify your keyboard and installed firmware without resetting it or writing flash, or `sudo python3 dkon1887.py --probe` to test bootloader entry and exit without writing flash. If the download link stops working, obtain the exact official executable from [Ducky's download centre](https://ducky.global/pages/downloads) and use `--firmware One2_TKL_NL_V1.00.07_295.exe`.

## Verification and credits

The downgrade to V1.00.07 and the script's complete flashing procedure have been successfully tested on a US-layout DKON1887. EU layout has been validated offline but not yet on a physical keyboard. Whether the downgrade resolves intermittent startup failures remains unconfirmed.

This utility was developed with OpenAI ChatGPT (GPT-6.2), using the reverse-engineered programming protocol from [pok3rtool](https://github.com/pok3r-custom/pok3rtool). It is unofficial and licensed under GPL-3.0; see `LICENSE`. The firmware is supplied by Ducky, not redistributed here.

This is an unofficial community project and is not affiliated with or endorsed by Ducky.
