# VibeScan

What is on your network, and what is new.

VibeScan lists every device on your local network with its name, maker and open services, without
admin rights, and tells you when a device turns up that wasn't there before. Give a device your
own label and it keeps it. Printers get a chip that opens their web page, with the model when the
printer says it. A subnet calculator is built in, and so is Wake-on-LAN for a device it has seen.

## How it looks

On the network you pick (or a range you type), VibeScan asks each address the polite way:

- **ARP** on the local segment (finds devices that ignore ping, and gives the MAC), **ping** for
  latency and routed ranges, and Windows' own neighbour list (for IPv6 addresses).
- **Names** from reverse DNS, NetBIOS and mDNS (Bonjour), and the **maker** from the MAC, looked
  up in the IEEE list bundled in the app (`assets/oui/`). Phones' private Wi-Fi addresses say
  "private address" instead of a wrong maker.
- A quick **TCP connect check** of a short list of common ports (SSH, HTTP, RDP, SMB, printers and
  the like). A printer without a model from mDNS gets one IPP question for its make and model.

A scan is rate-limited, never a flood, and capped at 4096 addresses. A range outside private
address space gets a plain warning: scan only networks you're allowed to. No raw sockets, no OS
fingerprinting, no vulnerability checks: it's not a pentest tool.

## What it touches on your PC

Its settings live in `%APPDATA%\com.tedkj.vibescan`. What it has seen on each network (devices by
MAC, your labels, first and last seen) is kept in `%LOCALAPPDATA%\com.tedkj.vibescan\networks\`.
Export copies the list as text or saves it as CSV. The app never needs or asks for administrator
rights.

## What it connects to

The devices on the network you scan, as described above, and nothing on the internet, except when
you press About's "Check this install": that fetches the signed release list from getvibeware.com
to compare your copy with the published release. To check the installer's code signature, Windows
itself may fetch certificates from Windows Update and Certum (who issued the certificate).

## Download

Get the installer from [Releases](https://github.com/tedkj/vibescan/releases) or
[getvibeware.com](https://getvibeware.com). It installs for your user only, without admin rights.
The installer, VibeScan.exe and its uninstaller are code signed by "Open Source Developer Ted
Kenneth Johansen" (right-click › Properties › Digital Signatures). Compare the installer's SHA-256
with the one in `SHA256SUMS.txt` on the release page:

```powershell
Get-FileHash .\VibeScan_0.1.0-preview_x64-setup.exe
```

## Building from source

You need a current stable Rust toolchain on Windows (the MSVC target).

```sh
cargo build --release --locked
```

The app is then at `target\release\vibescan.exe`.

### Building the installer

`installer\build.ps1` builds the app and its installer,
`target\release\bundle\VibeScan_<version>_x64-setup.exe`. It needs the official NSIS 3.13:
download `nsis-3.13.zip` from SourceForge (SHA-256
`ba63dffc4410ee89193e1cb5a41989991bd77c61068da17e3156d136b7b0b3d8`) and unpack it to
`_tools\nsis-3.13` in the folder that holds this repository (`..\_tools\nsis-3.13`). The script
checks that whole folder against a pinned hash before it runs anything from it.
`installer\notices.ps1` writes `THIRD-PARTY-NOTICES.txt` for each build (every crate the app
links, with its licence text), and the installer puts it and `LICENSE` next to the app.

## License

[AGPL-3.0](LICENSE) (AGPL-3.0-only). Use it, change it, share it. If you hand out a changed
version, or run one as a service for other people, you share your changes under the same license.
Slint is used under its GPLv3 option. `vendor/` holds Slint's `i-slint-core` 1.18.1 with one small
repaint fix; `vendor/README.md` says what changed and why. The maker list in `assets/oui/` is the
IEEE's public registry (`assets/oui/SOURCE.txt`).

Made in Norway by Ted K. Johansen.
