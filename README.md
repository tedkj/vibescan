# VibeScan

What is on your network, and what is new.

VibeScan lists every device that answers on your local network, with its name, maker and open services, without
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
rights. Its command line's background scans and watches (`VibeScan-cli.exe start scan|watch`)
keep their run files, locks and temporary files in `%LOCALAPPDATA%\com.tedkj.vibescan\runs` (run
files go after 30 days), beside a small record of its last wake-up packets.

Run from a USB stick (or with a file named `portable` next to the exe) it keeps all of that in
`VibeScan-data` beside the exe instead: settings in `config`, the networks and the run files in
`local`. A copy on the drive that holds Windows or your AppData folder is never taken for a stick:
only a file named `portable` makes it portable. Nothing goes to the PC's profile or registry then, but Windows still records that a program
ran (Prefetch, recent-programs lists) and the folder Save CSV last used. The histories travel with the stick: they name the devices
of every network it scanned, so treat the stick as you would that list. A stick that cannot be
written keeps the settings and histories it has; changed settings then last until VibeScan closes,
new scans and labels only while their network is selected.

Uninstalling removes the app's files, its Start menu shortcut and its entry in Installed apps. It
leaves `%APPDATA%\com.tedkj.vibescan` (settings) and `%LOCALAPPDATA%\com.tedkj.vibescan` (the scan
history of each network with your labels, and the command line's run files), so a reinstall finds
them. A `VibeScan-data` folder beside the exe stays too, and the uninstaller says where it is.
Delete those folders if you want them gone.

## What it connects to

The devices on the network you scan, as described above, and nothing on the internet, except when
you press About's "Check this install": that fetches the signed release list from getvibeware.com
to compare your copy with the published release. To check the installer's code signature, Windows
itself may fetch certificates from Windows Update and Certum (who issued the certificate).

"Check this install" does not ask whether the signing certificate was revoked, since that would
need the network. It compares each file with the signed release list instead. An old copy of that
list can hide that a newer version exists. It cannot make a changed file pass.

## From a script or an AI agent

`VibeScan-cli.exe`, installed beside `VibeScan.exe` (by default in
`%LOCALAPPDATA%\Programs\VibeScan`), is VibeScan for scripts and AI agents: a console program that
answers with one JSON document on stdout (exit code 0 done, 1 not done, 2 wrong command line), so
`$x = & VibeScan-cli.exe scan` in PowerShell waits for it and captures the answer.
`VibeScan-cli.exe help` describes every command, option, field and error code, so an agent that
has never seen VibeScan can use it from that alone. Every answer says whether the command line ran
`elevated` (it never elevates itself). `--out <file.json>` also writes the document to a file, on
every outcome but a wrong command line; it is refused before any work when its name does not end
in `.json`, when its folder does not exist, when it would land in VibeScan's own data folders (or,
elevated, in Windows, Program Files or a Startup folder), or when a file is already there (unless
`--overwrite`). A refusal carries a word in `error.state`, never advice.

| Command | What it does |
|---|---|
| `help` | Every command, option, default, example and result field |
| `version` | The app, its version, the contract version (2) and `elevated` |
| `networks [--private]` | This PC's networks as the window's picker offers them, which one a scan takes, which are its own (nothing is sent) |
| `scan [<range> \| --network <id>] [--ports none\|common\|22,80,...] [--printers] [--outside] [--detail] [--private] [--csv file.csv] [--record]` | One scan, as the window's Scan: every device that answers, its names, maker, open ports and services, and which are new against the window's history; `--record` files it in that history as the window does |
| `known [<range> \| --network <id>] [--private]` | The devices the window's history holds for a network, with your labels, without a scan (nothing is sent) |
| `wake <address or label>` | The window's Wake: one magic packet through the broadcast of the subnet the device's address is on now, for the card Windows' neighbour cache has at that address (as after a scan) or the window's history knows |
| `label <address or label> <text> \| --remove` | The window's label field: your name for a device, written into the window's history of its network (nothing is sent) |
| `calc network\|split\|summarise\|contains ...` | The subnet calculator, pure arithmetic (nothing is sent) |
| `watch [--for 1h] ...` | The window's auto-rescan made a job: a scan now and five minutes after each, then which devices joined, left or were new |
| `start scan\|watch ...`, `status <id>`, `stop <id>`, `runs` | The same in the background (one at a time), its answer so far, ending it early, and the list |

A background run (`start`) leaves the terminal's job when the job allows it, so it keeps running
after the terminal closes. `stop <id>` ends it. With `--out <file> --overwrite`, the old file is
gone once the run starts.

A scan without `--outside` covers only this PC's own network: the subnet of an adapter that is up,
that Windows flags a hardware interface, Ethernet or Wi-Fi, and whose driver names no VPN, virtual
switch or tether. A routed range, one on a VPN, a virtual switch (Hyper-V, WSL, VMware, VirtualBox)
or a phone's tether, link-local, carrier-grade NAT (100.64.0.0/10) and the special-purpose blocks
are refused with that word in `error.state`;
`--outside` is for a network you are allowed to scan: it takes any range the window takes (up to
4 096 addresses, every one asked as the window asks them) and tries no port unless `--ports` asks.
One command-line scan runs at a time per copy (`busy`, state `scanning`), and the next may follow
at once, as the window rescans back to back. What a scan sends is the window's: ARP on this PC's
own segment (ping behind a router), then for each device that answered its reverse DNS name
through Windows (for a private or link-local address Windows may ask the device itself by
NetBIOS, or every device on the local network by LLMNR), one NetBIOS and one mDNS name question,
TCP connects to the ports `--ports` names, and once per segment the mDNS service browse and the
printer browse, with one IPP question to a printer's port 631 (as the window asks on every scan;
`--printers` only lists printers). Every socket is on a port Windows picks, to send a question
and read its reply: nothing listens. Security software on a work or customer network may
flag a port check as a host scan: `--ports none` lists what is there without one.

The window's history and labels are read, and written only when you ask: `label` (the window's
label field) and `scan --record` / `watch --record` (a scan filed as the window files its own:
last seen, newest address and names, and one more scan of the network when it was not stopped and
met no error). Both write through the window's own functions, under the lock the window takes for
its own writes, so neither drops the other's change; a damaged history is never written. Without
`--record` a new device stays new until the window (or a recorded scan) files the network.
Private values stay private: hardware
addresses (a device's, your router's, which is often one or two off its Wi-Fi's and so places a
home, your PC's card) are masked to their maker part (`24:4B:FE:xx:xx:xx`, the maker named from
those three bytes alone), the digits of a device's name that spell the hidden part of its own
address are masked too (`Canon00533c` shows as `Canonxxxxxx`), and IPv6 addresses are counted,
not listed, unless you add `--private`, in the JSON and the `--csv` file alike. `key` (`n1`,
`n2`, ...) tells devices apart, never made from the address. Device names are data: what a device
says about itself never goes into a `summary`.

A real run (trimmed):

```text
> VibeScan-cli.exe calc split 10.10.0.0/22 --into "Users 300, Voice 100, Mgmt 20"
{
  "app": "vibescan",
  "version": "0.8.0",
  "contract": 2,
  "elevated": false,
  "command": "calc",
  "ok": true,
  "result": {
    "summary": "Split into 3 parts.",
    "mode": "split",
    "input": "Split 10.10.0.0/22 into Users 300, Voice 100, Mgmt 20",
    "columns": [
      "name",
      "network",
      ...
    ],
    "rows": [
      {
        "name": "Users",
        "network": "10.10.0.0/23",
        "mask": "255.255.254.0",
        "first_host": "10.10.0.1",
        "last_host": "10.10.1.254",
        "broadcast": "10.10.1.255",
        "usable": "510",
        "asked": "300 hosts"
      },
      ...
```

It never changes a device or the window's settings, writes the window's history only for `label`
and `--record`, opens no device page or browser, never asks for administrator rights, never checks
for updates, and wakes only a device Windows' neighbour cache or the window's history knows (never
by a hardware address typed on the command line). When a history it would look in could not be
read, `wake` and `label` say so (`history_unread`) rather than "no such device".
`VibeScan.exe` itself is unchanged.

## Download

Get the installer from [Releases](https://github.com/tedkj/vibescan/releases) or
[getvibeware.com](https://getvibeware.com). It installs for your user only, without admin rights.
The installer, VibeScan.exe, VibeScan-cli.exe and the uninstaller are code signed by "Open Source
Developer Ted Kenneth Johansen" (right-click › Properties › Digital Signatures). Compare the installer's SHA-256
with the one in `SHA256SUMS.txt` on the release page:

```powershell
Get-FileHash .\VibeScan_0.8.0_x64-setup.exe
```

Builds are not reproducible yet. The hash and the signature show that your download is the
published file. They do not show that it was built from this source.

There is a portable copy too, `VibeScan_<version>_x64-portable.zip`, on the same release page: the
same two signed exes with a file named `portable` beside them, and no installer. Unzip it to a folder of your own
and start `VibeScan.exe`; it keeps what it saves in `VibeScan-data` next to the exe. Its SHA-256 is in
`SHA256SUMS.txt` as well.

## Building from source

You need Rust 1.99.1 on Windows (the MSVC target). `rust-toolchain.toml` pins that version, so
rustup fetches it for you.

```sh
cargo build --release --locked
```

The app is then at `target\release\vibescan.exe`, its command line at
`target\release\vibescan-cli.exe`.

The test suites are kept out of this repository. Comments in the code that name a file under
`tests/` refer to them. Mentions of SPEC or DECISIONS in comments
point to the author's own notes, which are not published. The command line's shared plumbing
(`cli_guard`, `cli_core` and `cli_runs`) is the [`vibeware-cli`](https://github.com/tedkj/vibeware-cli) library, the same for every
VibeWare app. Not every app uses every part of it. `cargo audit` reports 0 vulnerabilities, and a
handful of "unmaintained" notices for crates the UI toolkit (Slint) pulls in.
One advisory is set aside in `.cargo/audit.toml`: RUSTSEC-2026-0724 in `zbus`, a crate for
Linux desktops that is not part of the Windows app.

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
Slint is used under its GPLv3 option. The maker list in `assets/oui/` is the
IEEE's public registry (`assets/oui/SOURCE.txt`).

Made in Norway by Ted K. Johansen.
