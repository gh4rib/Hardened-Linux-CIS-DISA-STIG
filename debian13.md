# Debian 13

Read [README.md](README.md) first. This page is for the scripts, all their commands and settings are in [README-scripts.md](README-scripts.md).
For the playbooks see [ansible/README.md](ansible/README.md).

## 1. Prepare

```bash
sudo apt update && sudo apt full-upgrade && sudo reboot
chmod +x debian13-kernel.sh debian13-hardening.sh
```

- Your user needs `sudo`. If Debian was installed with a root password, do this once as root: `apt install sudo && adduser YOUR_USER sudo`, then log in again.
- Behind a local proxy, add `PROXY=http://127.0.0.1:PORT` to the kernel commands, and start the other script with `sudo PROXY=... ./debian13-hardening.sh`.
- On real hardware, install the CPU fixes: enable `non-free-firmware` in the apt sources, then `sudo apt install intel-microcode` or `amd64-microcode`.

## 2. Hardened kernel (optional)

Linux 6.12 LTS with the anthraxx patch, built with the configuration of the Debian kernel on your machine. It is the same series as Debian's own kernel.

```bash
./debian13-kernel.sh check
./debian13-kernel.sh deps
./debian13-kernel.sh build                   # every driver, can take hours. MODULES=local is much faster, for this machine only
sudo ./debian13-kernel.sh install            # your old kernel stays the default
sudo ./debian13-kernel.sh try && sudo reboot # starts it once
sudo ./debian13-kernel.sh confirm            # after a good test
```

Good to know:

- You get two packages, `linux-image-...-hardened1-host` and `linux-headers-...-hardened1-host`. Debian's kernel stays installed and is still updated by `apt`.
- `install` writes `/etc/default/grub.d/98-hardened-kernel.cfg`, so that GRUB starts the kernel you confirmed, not the highest number.
- **Root on ZFS:** `install` checks that `zfs.ko` exists for the new kernel before you restart. ZFS 2.4.5 compiled and loaded here.
  With ZFSBootMenu or systemd-boot there is no `try`, so choose the kernel in that menu by hand.
- kernel.org plans to support 6.12 until December 2028.

## 3. Hardening

> This script has not run to the end on Debian yet. See "What was tested" in [README-scripts.md](README-scripts.md), and try it in a virtual machine first.

```bash
sudo ./debian13-hardening.sh configure       # or: init server|desktop|vm
sudo ./debian13-hardening.sh plan            # changes nothing
sudo ./debian13-hardening.sh apply
sudo reboot
sudo ./debian13-hardening.sh verify
```

- **LKRG 1.0.1** is built with DKMS for each kernel.
- **hardened_malloc** is built from the pinned source with Debian's gcc 14.
- **passwdqc and the lockout** go into PAM through `pam-auth-update`.
- **Firewall:** `ufw`, with SSH allowed and rate-limited. **Updates:** `unattended-upgrades`, security only, no automatic reboot.
- **setuid programs** are restricted with `dpkg-statoverride`, so package updates do not bring the rights back.

**Kicksecure:** use this script or Kicksecure's `security-misc`, not both. They set many of the same things, and `security-misc` also restricts
things that desktops, Podman and virtual machines need. The script warns if it finds that package.

## 4. CIS

```bash
sudo ./debian13-hardening.sh lockdown plan cis1       # cis1 or cis2
sudo ./debian13-hardening.sh lockdown apply cis1 --yes
sudo ./debian13-hardening.sh scap-scan cis1
```

DISA publishes no STIG for Debian. `scap-scan` downloads the SCAP Security Guide 0.1.83 once, about 200 MB, because Debian's own package has no
CIS profile for 13.

## 5. Special topics

**GRUB password**, by hand, because otherwise the default entry would ask at every start:

```bash
grub-mkpasswd-pbkdf2                       # copy the grub.pbkdf2... line
sudo tee /etc/grub.d/01_password >/dev/null <<'EOF'
#!/bin/sh
cat <<'G'
set superusers="bootadmin"
password_pbkdf2 bootadmin grub.pbkdf2.PASTE_IT_HERE
G
EOF
sudo chmod 700 /etc/grub.d/01_password
sudo sed -i 's/^CLASS="--class gnu-linux/CLASS="--unrestricted --class gnu-linux/' /etc/grub.d/10_linux
sudo update-grub && sudo grep -c unrestricted /boot/grub/grub.cfg      # must not be 0
```

**Secure Boot with Debian's kernel:** `sudo mokutil --import /var/lib/dkms/mok.pub`, reboot, choose **Enroll MOK**. With the hardened kernel Secure Boot must be off.

**FIPS:** Debian has no certified modules. Use Rocky if you need FIPS.
