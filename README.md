<p align="center">
  <picture>
    <source media="(prefers-color-scheme: light)" srcset="docs/images/banner-paper.png">
    <img src="docs/images/banner.png" alt="Muster" width="800">
  </picture>
</p>

<p align="center">A network scanner for <b>the network you are actually on</b>: what is here, what it is, and what it is offering.</p>

![The Muster window: a table of eleven devices on 192.0.2.0/24, each with its address, name, hardware address, response time and vendor, and a status bar naming what the sweep could not do](docs/images/window.png)

## Download

**Muster 0.0.18** · [All files and checksums](https://github.com/Spillebulle/muster/releases/latest)

| System | x86-64 | ARM64 |
|---|---|---|
| Windows | [Installer](https://github.com/Spillebulle/muster/releases/download/v0.0.18/muster-setup-0.0.18-x64.exe) | [Installer](https://github.com/Spillebulle/muster/releases/download/v0.0.18/muster-setup-0.0.18-arm64.exe) |
| Debian, Ubuntu, Mint | [`.deb`](https://github.com/Spillebulle/muster/releases/download/v0.0.18/muster_0.0.18_amd64.deb) | [`.deb`](https://github.com/Spillebulle/muster/releases/download/v0.0.18/muster_0.0.18_arm64.deb) |
| Fedora, RHEL, openSUSE | [`.rpm`](https://github.com/Spillebulle/muster/releases/download/v0.0.18/muster-0.0.18-1.x86_64.rpm) | [`.rpm`](https://github.com/Spillebulle/muster/releases/download/v0.0.18/muster-0.0.18-1.aarch64.rpm) |
| Arch, CachyOS | [`.pkg.tar.zst`](https://github.com/Spillebulle/muster/releases/download/v0.0.18/muster-bin-0.0.18-1-x86_64.pkg.tar.zst) | |
| Any other Linux | [AppImage](https://github.com/Spillebulle/muster/releases/download/v0.0.18/Muster-0.0.18-x86_64.AppImage) | [AppImage](https://github.com/Spillebulle/muster/releases/download/v0.0.18/Muster-0.0.18-aarch64.AppImage) |

## Install

| System | Install |
|---|---|
| Windows, Linux, with [Brokey](https://github.com/Spillebulle/Brokey) | Search for Muster and choose Install |
| Ubuntu, Debian, Mint | `sudo apt install ./muster_0.0.18_amd64.deb` |
| Fedora, openSUSE | `sudo dnf install ./muster-0.0.18-1.x86_64.rpm` |
| Arch, CachyOS | `sudo pacman -U ./muster-bin-0.0.18-1-x86_64.pkg.tar.zst` |
| Any other Linux | `chmod +x Muster-0.0.18-x86_64.AppImage`, then open it |
| Windows | Open the installer |

The packages add the [Spillebulle archive](https://github.com/Spillebulle/packages) as they install, so your system's
updates keep Muster current, and it scans as an ordinary user on any GPU with Vulkan or Direct3D 12. Adding the archive
by hand, Linux permissions, the update check and building from source are in [`docs/installing.md`](docs/installing.md).

## The device list

<img src="docs/images/window.png" alt="The device table: a mark box, kind icon, address, name, hardware address, sweep time, ping, service badges, open ports and vendor" align="right" width="300">

Every device the sweep found, with the name it gave, how long it took to answer, what it serves, what it has open and
who made its hardware. Vendors come from the IEEE registry compiled in, and a randomised hardware address says so.

<br clear="right">

## What each device is

Every device that answered gets a kind and an icon, from router and printer to television and payment terminal,
guessed from the services, model, ports and hardware it shows. The tooltip says which clue it was; a device that said
nothing stays unknown, and a hostname is never evidence.

## What a device serves

| Badge | What earned it |
|---|---|
| `DHCP` | It offered an address in reply to a DISCOVER |
| `DNS` | It answered a DNS query, often naming its software |
| `SMB` | It answered an SMB negotiate on port 445 |
| `NFS` | It answered an NFS null call on port 2049 |
| `SSH` | It greeted a connection on port 22 |

## One device, in full

<img src="docs/images/device.png" alt="The device window: a router's kind and the reason for it, DHCP and DNS badges, its address, hardware and vendor, a ping button and its open ports" align="right" width="300">

Click a device for everything known about it, each field with a copy control, and a port scan that counts closed and
filtered separately. Ping it once or until you stop it.

<br clear="right">

## Ping history

<img src="docs/images/history.png" alt="The device window with its history column open: a chart of the last minute of round trips with one red bar where nothing came back" align="right" width="300">

History charts the last minute of pings and lists every reading. A probe that got no answer is red; one this machine
could not send at all is amber, never a device that failed to answer.

<br clear="right">

## This network

<img src="docs/images/network.png" alt="The This network view: a card for the Wi-Fi interface holding its address, gateway, DNS, DHCP server and hardware address, and the card that asks the link who hands out addresses" align="right" width="300">

One card per network: address, gateway, DNS, DHCP server and hardware address, read from the system with no packets
sent. It also asks the link who hands out addresses, which finds a second DHCP server.

<br clear="right">

## Settings

<img src="docs/images/settings.png" alt="The settings page: theme, interface scale and the update switch, with a rail listing General, Scanning and Themes" align="right" width="300">

Theme, interface scale, how hard a scan knocks and which ports it tries, saved as you change them. Themes are the
family's `.umbertheme` files. What a scan asks, and why, is in [`docs/scanning.md`](docs/scanning.md).

<br clear="right">

## The text mode

| Command | What it does |
|---|---|
| `muster` | Opens the window |
| `muster survey` | What this machine knows. No packets sent |
| `muster scan` | Sweeps the network this machine is on |
| `muster scan 10.0.0.0/24` | Sweeps a prefix you name |
| `muster ports 192.0.2.18` | The ports worth knowing about, on one host |
| `muster ports 192.0.2.18 1-1024` | A range you name |

## Credits

| What | By | Licence |
|---|---|---|
| [Archivo](https://github.com/Omnibus-Type/Archivo), the typeface | Omnibus-Type | SIL Open Font License 1.1 |
| [Lucide](https://lucide.dev), the icons | Lucide Icons and Contributors | ISC |
| [Simple Icons](https://simpleicons.org), the GitHub mark | Simple Icons contributors | CC0 1.0 |
| [MA-L, MA-M and MA-S registry](https://regauth.standards.ieee.org/), the vendor names | IEEE Registration Authority | Public listing |

## Licence

GNU General Public License v3.0 or later. See [LICENSE](LICENSE).
