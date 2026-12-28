# Rocky Linux 9

Read [README.md](README.md) first. This page is for the scripts, all their commands and settings are in [README-scripts.md](README-scripts.md).
For the playbooks see [ansible/README.md](ansible/README.md).

## 1. Prepare

```bash
sudo dnf upgrade && sudo reboot
chmod +x rocky9-kernel.sh rocky9-hardening.sh
```

Behind a local proxy, add `PROXY=http://127.0.0.1:PORT` to the kernel commands, and start the other script with `sudo PROXY=... ./rocky9-hardening.sh`.

## 2. Hardened kernel (optional)

Linux 6.1 LTS with the anthraxx patch. You choose whose configuration it gets:

| `BASE` | Configuration of | Take it when |
|---|---|---|
| `elrepo` (default) | ELRepo's `kernel-lt` for EL9 | Desktops and laptops. It has more drivers |
| `sig` | Rocky SIG's `kernel-lts` | You want Rocky's own choice of options |

```bash
./rocky9-kernel.sh check
./rocky9-kernel.sh deps
./rocky9-kernel.sh build                   # every driver, can take hours. MODULES=local is much faster, for this machine only
sudo ./rocky9-kernel.sh install            # your old kernel stays the default
sudo ./rocky9-kernel.sh try && sudo reboot # starts it once
sudo ./rocky9-kernel.sh confirm            # after a good test
```

**With the SIG repository:**

```bash
./rocky9-kernel.sh deps BASE=sig
./rocky9-kernel.sh build BASE=sig
```

`deps BASE=sig` installs `rocky-release-security` and `rocky-release-kernel`, turns `Rocky-SIG-Kernel-lts.repo` on and
`Rocky-SIG-Kernel-mainline.repo` off.

> SIG's LTS repository for x86_64 has no kernel to install, only a documentation package. Its source package is 6.1.31 from 2023.
> The script takes only the configuration from it. The code is always the newest linux-hardened release of 6.1, now 6.1.196.
> Do not run 6.1.31 itself, it misses years of security fixes.

Good to know:

- The package is called `kernel-hardened`, so `dnf` still updates Rocky's own kernel next to it.
- Rocky 9 has gcc 11. It cannot fill stack variables with zeros (`INIT_STACK_ALL_ZERO`), the other two systems can.
- kernel.org plans to support 6.1 until December 2027.

## 3. Hardening

```bash
sudo ./rocky9-hardening.sh configure       # or: init server|desktop|vm
sudo ./rocky9-hardening.sh plan            # changes nothing
sudo ./rocky9-hardening.sh apply
sudo reboot
sudo ./rocky9-hardening.sh verify
```

It turns on SIG/Security, EPEL, CRB, ELRepo and Remi, and takes from SIG/Security: LKRG, hardened_malloc, passwdqc, `control`,
and glibc and OpenSSH where they fit your release.

- **LKRG:** SIG's package on Rocky's kernel. On the hardened kernel, or if the package does not fit, it is built with DKMS.
- **SIG glibc and OpenSSH:** `HARDENED_PKGS=follow` lets the newest version win, so on 9.8 and later you keep Rocky's own packages.
- **Crypto policy:** `CRYPTO_POLICY=auto` sets `DEFAULT:NO-SHA1:PQ`. `keep` leaves yours alone.
- **setuid programs:** `sudo control` lists them. `undo` puts Rocky's file modes back.

## 4. CIS and STIG

```bash
sudo ./rocky9-hardening.sh lockdown plan cis1        # cis1, cis2 or stig
sudo ./rocky9-hardening.sh lockdown apply cis1 --yes
sudo ./rocky9-hardening.sh scap-scan cis1            # cis1, cis2, stig, cui
```

The roles need Ansible 2.16 or newer, Rocky 9 has 2.14. So the script installs Python 3.12 from Rocky and Ansible in `/opt/ansible-lockdown/venv`.

## 5. Special topics

- **GRUB password:** `sudo ./rocky9-hardening.sh grub-password`. Normal starts stay free, editing entries needs the password.
- **Secure Boot with Rocky's kernel:** `sudo mokutil --import /var/lib/dkms/mok.pub`, reboot, choose **Enroll MOK**. With the hardened kernel Secure Boot must be off.
- **FIPS:** best at installation with `fips=1`. `sudo ./rocky9-hardening.sh fips --yes` switches later, which Red Hat calls deprecated.
  ed25519 keys and post-quantum SSH stop working then.
- **Remote log server for LKRG:** on another Rocky 9 host install `lkrg-logger`, run `lkrg-keygen`, open TCP port 514. Then set `LKRG_LOG_SERVER` and `LKRG_LOG_KEY` here.
