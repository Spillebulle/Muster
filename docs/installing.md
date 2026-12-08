# Installing Muster

The download table and the one-line installs are in the [README](../README.md#download). This page holds the rest.

## Other downloads

The [release page](https://github.com/Spillebulle/muster/releases/latest) also carries a Flatpak bundle (x86-64), an
`.msi` for deploying on Windows, a `.zip` for Windows without an installer, and a `.tar.gz` for Linux without a
package, each for x86-64 and ARM64, with the checksums.

## The Spillebulle archive

The `.deb`, the `.rpm` and the Arch package add the
[Spillebulle archive](https://spillebulle.github.io/packages/) as they install, so `apt upgrade`, `pacman -Syu` or your
usual system update carries Muster along with everything else. On Arch, CachyOS, EndeavourOS and Manjaro the package
adds a `[spillebulle]` repository to `/etc/pacman.conf`, after your distribution's own. Nothing to configure.

To add the archive first and install from it, or on a machine that installed Muster before 0.0.9 (0.0.17 on Arch):

Debian, Ubuntu, Mint and Pop!_OS:

```sh
sudo mkdir -p /etc/apt/keyrings
curl -fsSL https://spillebulle.github.io/packages/spillebulle-archive.asc \
  | sudo gpg --dearmor -o /etc/apt/keyrings/spillebulle-archive.gpg
sudo tee /etc/apt/sources.list.d/spillebulle.sources >/dev/null <<'EOF'
Types: deb
URIs: https://spillebulle.github.io/packages/deb/
Suites: ./
Signed-By: /etc/apt/keyrings/spillebulle-archive.gpg
EOF
sudo apt update && sudo apt install muster
```

Arch, CachyOS, EndeavourOS and Manjaro:

```sh
curl -fsSL https://spillebulle.github.io/packages/spillebulle-archive.asc -o /tmp/spillebulle-archive.asc
sudo pacman-key --add /tmp/spillebulle-archive.asc
sudo pacman-key --lsign-key 7A9EA69E033F3C3EF4F53EB4A72BC0FD5E061ADA
printf '%s\n' 'SigLevel = Required DatabaseRequired' \
  'Server = https://spillebulle.github.io/packages/arch/$arch' \
  | sudo tee /etc/pacman.d/spillebulle >/dev/null
printf '\n[spillebulle]\nInclude = /etc/pacman.d/spillebulle\n' | sudo tee -a /etc/pacman.conf >/dev/null
sudo pacman -Syu muster-bin
```

Fedora, RHEL and openSUSE:

```sh
sudo rpm --import https://spillebulle.github.io/packages/spillebulle-archive.asc
sudo tee /etc/yum.repos.d/spillebulle.repo >/dev/null <<'EOF'
[spillebulle]
name=Spillebulle
baseurl=https://spillebulle.github.io/packages/rpm/
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=https://spillebulle.github.io/packages/spillebulle-archive.asc
EOF
```

## What the machine needs

There is nothing to configure and nothing to elevate. Muster scans as whatever user you started it as, and the window
needs a GPU with Vulkan or Direct3D 12, which is any machine from the last decade. The Linux packages pull in the
libraries the window opens at runtime; the text mode needs none of them and runs over SSH.

## Linux permissions

**The DHCP check** listens on port 68 for offers, and binding a port below 1024 needs `CAP_NET_BIND_SERVICE`. **The
ICMP echo** needs `net.ipv4.ping_group_range` to allow ping sockets; Debian, Ubuntu and Pop!_OS leave it shut, so Muster
falls back to a raw socket, which needs `CAP_NET_RAW`.

The `.deb`, the `.rpm` and the Arch package grant both on install. A tarball or a development build has neither, and
the fix is one command:

```sh
sudo setcap cap_net_bind_service,cap_net_raw=+ep /path/to/muster
```

Both are in the same command because `setcap` replaces a binary's capabilities rather than adding to them. An AppImage
cannot hold a capability at all, so there `sudo` is the difference between ping times and none. Where neither is open,
the scan and the Ping button say no echo was sent: a device is never reported as silent for a question that was not
asked.

The machine's own DHCP client is usually on port 68 already. Muster asks to share it, which the Linux clients allow; on
Windows the port belongs to the DHCP Client service and Muster will not take it. Where it cannot have the port, it says
so, and says why, rather than reporting that nobody answered.

## The update check

Muster can check for new versions when it starts. It asks you before the first check, and you can change the answer in
**About**. That request is the only one Muster ever makes on its own behalf, and it goes out at most once every six
hours, because GitHub allows sixty an hour from one address.

## Building from source

```sh
git clone https://github.com/Spillebulle/muster
cd muster
cargo run --release          # the window
cargo test                   # everything; no test touches a network
```
