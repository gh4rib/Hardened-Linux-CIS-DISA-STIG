# Ubuntu 24.04

Read [README.md](README.md) first. This page is for the scripts, all their commands and settings are in [README-scripts.md](README-scripts.md).
For the playbooks see [ansible/README.md](ansible/README.md). Without scripts: [ubuntu2404-manual.md](ubuntu2404-manual.md).

## 1. Prepare

```bash
sudo apt update && sudo apt full-upgrade && sudo reboot
chmod +x ubuntu2404-kernel.sh ubuntu2404-hardening.sh
```

- Behind a local proxy, add `PROXY=http://127.0.0.1:PORT` to the kernel commands, and start the other script with `sudo PROXY=... ./ubuntu2404-hardening.sh`.
- Cloud image: give your user a password (`sudo passwd YOUR_USER`). Without one, the CIS and STIG rule "sudo asks for a password" is left out, because nobody could become root any more.

## 2. Hardened kernel (optional)

```bash
./ubuntu2404-kernel.sh check
./ubuntu2404-kernel.sh deps
./ubuntu2404-kernel.sh build                   # every driver, can take hours. MODULES=local is much faster, for this machine only
sudo ./ubuntu2404-kernel.sh install            # your old kernel stays the default
sudo ./ubuntu2404-kernel.sh try && sudo reboot # starts it once
sudo ./ubuntu2404-kernel.sh confirm            # after a good test
```

### Which kernel you get

| `SERIES` | Source | Security updates from | The hardening patch |
|---|---|---|---|
| **`6.8`**, the default | Ubuntu's own 6.8, with all changes by Ubuntu | Ubuntu, `apt` brings the new source | anthraxx's patch for 6.8.12 of June 2024. He does not update it any more |
| `6.6` | kernel.org, the closest long-term kernel | kernel.org and anthraxx, planned until December 2027 | updated by anthraxx |
| `6.12` | kernel.org, a newer long-term kernel | kernel.org and anthraxx, planned until December 2028 | updated by anthraxx |

`6.8` is the original Ubuntu kernel. 6.8 was never a long-term series for anthraxx, but his last patch fits Ubuntu's source with small changes:

- Of 96 files, 91 are patched. Left out are the switches for user namespaces and perf, because Ubuntu has the same ones already.
- In nine files the patch sits next to Ubuntu's own changes, so the script adjusts it there. You can read all of it in the script, look for `ubuntu_adaptation`.
- The script checks anthraxx's signature on the original patch, and apt checks Ubuntu's source.
- Ubuntu changes its source with every update. The patch must match exactly. If only a line next to a place is different, `build` goes on and shows the places.
  If more is different, it stops and tells you what to do: an older source with `UBUNTU=6.8.0-163.163`, or `SERIES=6.6`. It never builds a half patched kernel.
  Tried with older sources: 163 fits exactly, 155 with one changed line, 124 and older do not fit.

Good to know:

- **Updates:** run `sudo apt update` and `./ubuntu2404-kernel.sh check` every week. It warns when Ubuntu's source is newer than your kernel. Then `build` and `install` again.
- **HWE:** desktops often run a newer Ubuntu kernel (`uname -r` shows 6.11 or higher). 6.8 is older and may lack a driver for very new hardware. `try` is for one start only,
  and your HWE kernel stays installed.
- You get two packages, `linux-image-...-hardened1-host` and `linux-headers-...-hardened1-host`. Ubuntu's kernel stays and is still updated by `apt`.
- `install` writes `/etc/default/grub.d/98-hardened-kernel.cfg`, so that GRUB starts the kernel you confirmed, not the highest number.
- **ZFS:** Ubuntu's ready-made `zfs.ko` belongs to Ubuntu's own kernels. Install `zfs-dkms` first. `install` checks that `zfs.ko` exists before you restart.
- **Livepatch** from Ubuntu Pro does not work with this kernel.

## 3. Hardening

```bash
sudo ./ubuntu2404-hardening.sh configure       # or: init server|desktop|vm
sudo ./ubuntu2404-hardening.sh plan            # changes nothing
sudo ./ubuntu2404-hardening.sh apply
sudo reboot
sudo ./ubuntu2404-hardening.sh verify
```

- **Repositories:** `universe` is turned on if it is not, for GCC 14 and Podman.
- **LKRG 1.0.1** is built with DKMS for each kernel. **hardened_malloc** is built from the pinned source with gcc 14, because Ubuntu's default 13 is too old for it.
- **passwdqc and the lockout** go into PAM through `pam-auth-update`.
- **Firewall:** `ufw`, with SSH allowed and rate-limited. **Updates:** `unattended-upgrades`, security only, no automatic reboot.
- **setuid programs** are restricted with `dpkg-statoverride`, so package updates do not bring the rights back.
- **`kernel.perf_event_paranoid`** is 4, Ubuntu's own level, stricter than the 3 on the other systems.
- **User namespaces:** Ubuntu's AppArmor rule for them stays as it is. Podman, browsers, snaps and Flatpak have profiles for it.
- **Virtual machines:** Ubuntu puts every user of the group `sudo` into `libvirt`, which equals root. To get password prompts: `sudo gpasswd -d YOUR_USER libvirt`.

## 4. CIS and STIG

```bash
sudo ./ubuntu2404-hardening.sh lockdown plan cis1       # cis1, cis2 or stig
sudo ./ubuntu2404-hardening.sh lockdown apply cis1 --yes
sudo ./ubuntu2404-hardening.sh scap-scan cis1
```

Unlike Debian, Ubuntu 24.04 has a DISA STIG. Besides the general list in [README.md](README.md), these rules are switched off here:

- **STIG 600130**: with its default value the role would create a user `vagrant` with `sudo` rights.
- **CIS 1.1.1.7** (squashfs), because snaps need it.
- **Desktops, CIS 1.7.7**: it would switch Wayland off. **4.1.4**: it would block outgoing connections except web, DNS and time.
- **STIG rules for FIPS** while FIPS is off. The SSH ones would also remove the post-quantum key exchange.
- **US government** banners and time servers.

Both benchmarks can stop the machine when the disk for the audit log is full. To change that, put your own value into `/etc/host-hardening-lockdown.yml`:
`ubtu24cis_auditd_disk_full_action: suspend`, or `ubtu24stig_auditd_disk_full_action: SYSLOG`.

`scap-scan` downloads the SCAP Security Guide 0.1.83 once, about 200 MB, because Ubuntu's own package is too old for 24.04.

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

**Secure Boot with Ubuntu's kernel:** the script makes a key. `sudo mokutil --import /var/lib/shim-signed/mok/MOK.der`, reboot, choose **Enroll MOK**.
With the hardened kernel Secure Boot must be off.

**FIPS:** needs Ubuntu Pro, free for personal use on 5 machines: `sudo pro attach`, `sudo pro enable fips-updates`. It installs another kernel, so run `apply` again afterwards.
