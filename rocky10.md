# Rocky Linux 10

Read [README.md](README.md) first. This page is for the scripts, all their commands and settings are in [README-scripts.md](README-scripts.md).
For the playbooks see [ansible/README.md](ansible/README.md).
Rocky 10 needs a CPU with x86-64-v3 (AVX2), also inside virtual machines.

## 1. Prepare

```bash
sudo dnf upgrade && sudo reboot
chmod +x rocky10-kernel.sh rocky10-hardening.sh
```

Behind a local proxy, add `PROXY=http://127.0.0.1:PORT` to the kernel commands, and start the other script with `sudo PROXY=... ./rocky10-hardening.sh`.

## 2. Hardened kernel (optional)

Linux 6.12 LTS with the anthraxx patch, built with the configuration of the Rocky kernel on your machine. It is the same series as Rocky's own kernel.

```bash
./rocky10-kernel.sh check
./rocky10-kernel.sh deps
./rocky10-kernel.sh build                   # every driver, can take hours. MODULES=local is much faster, for this machine only
sudo ./rocky10-kernel.sh install            # your old kernel stays the default
sudo ./rocky10-kernel.sh try && sudo reboot # starts it once
sudo ./rocky10-kernel.sh confirm            # after a good test
```

Good to know:

- The package is called `kernel-hardened`, so `dnf` still updates Rocky's own kernel next to it.
- Rocky's kernel says 6.12.0, but contains many changes from newer versions. This one is the plain long-term kernel. A few very new devices
  may work only with Rocky's.
- In return, modules from outside build more easily: VirtualBox 7.0.16 compiled for this kernel, but not for Rocky's.
- kernel.org plans to support 6.12 until December 2028.

## 3. Hardening

```bash
sudo ./rocky10-hardening.sh configure       # or: init server|desktop|vm
sudo ./rocky10-hardening.sh plan            # changes nothing
sudo ./rocky10-hardening.sh apply
sudo reboot
sudo ./rocky10-hardening.sh verify
```

It turns on EPEL, CRB, ELRepo and Remi. SIG/Security has no complete set for Rocky 10, so some parts are done differently:

- **LKRG 1.0.1** is built with DKMS for each kernel.
- **hardened_malloc** is built from the pinned source with Rocky's gcc 14.
- **passwdqc** comes from EPEL and goes into PAM through `authselect`.
- **setuid programs** are restricted with systemd-tmpfiles instead of `control`.
- **Crypto policy:** `DEFAULT` already has post-quantum key exchange.

## 4. CIS and STIG

```bash
sudo ./rocky10-hardening.sh lockdown plan cis1       # cis1, cis2 or stig
sudo ./rocky10-hardening.sh lockdown apply cis1 --yes
sudo ./rocky10-hardening.sh scap-scan cis1           # cis1, cis2, stig, cui
```

Ansible goes into `/opt/ansible-lockdown/venv`, separate from the system's packages.

## 5. Special topics

- **GRUB password:** `sudo ./rocky10-hardening.sh grub-password`. Normal starts stay free, editing entries needs the password.
- **Secure Boot with Rocky's kernel:** `sudo mokutil --import /var/lib/dkms/mok.pub`, reboot, choose **Enroll MOK**. With the hardened kernel Secure Boot must be off.
- **FIPS:** only at installation, with `fips=1`.
