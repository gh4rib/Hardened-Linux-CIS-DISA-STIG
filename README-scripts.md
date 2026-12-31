# The shell scripts

Read [README.md](README.md) first. Step by step for your system: [rocky9.md](rocky9.md), [rocky10.md](rocky10.md), [debian13.md](debian13.md), [ubuntu2404.md](ubuntu2404.md).
For many machines there are playbooks: [ansible/README.md](ansible/README.md).

| System | Hardened kernel | Everything else |
|---|---|---|
| Rocky Linux 9 | `rocky9-kernel.sh` | `rocky9-hardening.sh` |
| Rocky Linux 10 | `rocky10-kernel.sh` | `rocky10-hardening.sh` |
| Debian 13 | `debian13-kernel.sh` | `debian13-hardening.sh` |
| Ubuntu 24.04 | `ubuntu2404-kernel.sh` | `ubuntu2404-hardening.sh` |

Each script is one file and needs no other. The two scripts of a system are independent. `./SCRIPT help` shows all commands.

## Order

1. Take a snapshot or a backup. On a remote server, put your SSH key on it first and keep one session open.
2. Update the system and restart. Then `chmod +x *.sh`.
3. Optional, the kernel: `check`, `deps`, `build`, `install`, `try`, restart, `confirm`.
4. The hardening: `configure`, `plan`, `apply`, restart, `verify`.
5. Optional, CIS or STIG: `lockdown plan`, `lockdown apply`, then `apply` once more.
6. Audit with `scap-scan`.

Run `apply` again after every change of the kernel version.
Behind a local proxy: `sudo PROXY=http://127.0.0.1:PORT ./SCRIPT apply`, and `PROXY=...` as a setting for the kernel script.

## Kernel script

| Command | |
|---|---|
| `./SCRIPT check` | Newest release, installed kernels, Secure Boot, free space |
| `./SCRIPT deps` | Installs the build tools |
| `./SCRIPT build [KEY=VALUE]` | Downloads, checks the signature, compiles, makes packages. No root needed |
| `sudo ./SCRIPT install` | Installs them. Your old kernel stays the default |
| `sudo ./SCRIPT try` | Starts the new kernel once, at the next restart |
| `sudo ./SCRIPT confirm` | After a good test: makes the running kernel the default |
| `sudo ./SCRIPT remove [VERSION]` | Without a version it lists what can be removed |
| `./SCRIPT clean` | Deletes the build files, keeps the packages |

| Setting for `build` | Values | |
|---|---|---|
| `MODULES` | `all`, `local` | `all`: every driver, can take hours, about 25 GB. `local`: fast, about 8 GB, for this machine only |
| `VARIANT` | `host`, `vm` | `vm` is for guests: no KVM, no physical drivers |
| `SERIES` | `6.8`, `6.6`, `6.12` | Ubuntu only: `6.8` = Ubuntu's own kernel with the hardening patch, the others are long-term kernels of kernel.org. See [ubuntu2404.md](ubuntu2404.md) |
| `UBUNTU` | `6.8.0-163.163` | Ubuntu only: a certain version of Ubuntu's source. Default: the newest |
| `BASE` | `elrepo`, `sig` | Rocky 9 only: whose configuration is used, see [rocky9.md](rocky9.md) |
| `USERNS` | `1`, `0` | Namespaces for normal users. `host`: 1, `vm`: 0 |
| `BTF` | `0`, `1` | For bpftrace. Needs much more memory and disk |
| `JOBS`, `BUILD`, `TAG`, `CONFIG`, `WORK`, `PROXY` | | See `./SCRIPT help` |

## Hardening script

| Command | |
|---|---|
| `configure` | Asks a few questions, writes `/etc/host-hardening.conf` |
| `init server\|desktop\|vm [KEY=VALUE]` | The same without questions |
| `set KEY=VALUE` | Changes settings. Then run `apply` |
| `plan` | Shows every setting, changes nothing |
| `apply` | Does it. Safe to run again at any time |
| `verify` | PASS or FAIL for every protection |
| `lkrg-log` | Shows LKRG alerts |
| `baseline` | Creates the AIDE baseline |
| `virt` | Installs QEMU/KVM on this host |
| `lockdown plan\|audit\|apply cis1\|cis2\|stig` | CIS and STIG with ansible-lockdown |
| `scap-scan cis1\|cis2\|stig\|cui` | Audit with OpenSCAP. Debian: only `cis1` and `cis2`. Ubuntu: also `stig` |
| `grub-password`, `fips` | See the guide of your system |
| `undo` | Puts the settings back. Packages, the firewall and ansible-lockdown changes stay |

### All settings

Three defaults mean server / desktop / vm. `1` is on, `0` is off.

| Setting | Values | Default | |
|---|---|---|---|
| `HYPERVISOR` | auto, none, kvm, mixed | auto / auto / none | VMs this machine runs. mixed = VirtualBox or VMware. auto = detect |
| `CONTAINERS` | 0, 1 | 1 / 1 / 0 | `1` keeps Podman and Docker working |
| `USER_NAMESPACES` | allow, off | allow / allow / off | `off` removes a large kernel attack surface, but breaks rootless containers and browsers |
| `KERNEL` | 0, 1 | `1` | KSPP sysctl settings, boot arguments and module blocklist |
| `NOSMT` | 0, 1 | `0` | `1` turns hyperthreading off on vulnerable CPUs. For hosts that run untrusted VMs |
| `PANIC_ON_OOPS` | 0, 1 | `0` | `1` restarts after a kernel fault instead of continuing |
| `EXTRA_BOOT_ARGS` | text | empty | More kernel arguments, separated by spaces |
| `BLOCK_USB_STORAGE` | 0, 1 | 1 / 0 / 1 | Block USB disks |
| `BLOCK_BLUETOOTH` | 0, 1 | 1 / 0 / 1 | Block Bluetooth |
| `LKRG` | off, log, enforce | `log` | Kernel runtime guard. Start with log, change to enforce after some days without alerts |
| `LKRG_LOG_SERVER` | address | empty | IPv4 address of a lkrg-logger server |
| `LKRG_LOG_KEY` | 64 hex digits | empty | Public key of that server |
| `ALERT_MAIL` | address | empty | Send LKRG alerts to this address (needs a working mail command) |
| `MALLOC` | off, root, all | `root` | Who gets hardened_malloc. root = programs started by root. all = every program |
| `MALLOC_VARIANT` | light, default | default / light / default | `default` is stronger and slower |
| `SSH` | 0, 1 | `1` | Harden the SSH server if one is installed |
| `SSH_PASSWORD_LOGIN` | auto, yes, no | `auto` | `auto` turns passwords off only when an admin already has an SSH key |
| `SSH_FORWARDING` | yes, no | no / yes / no | TCP forwarding (tunnels, jump hosts, IDE remote sessions) |
| `SSH_PQ` | 0, 1 | `1` | Prefer post-quantum hybrid key exchange |
| `PASSWDQC` | 0, 1 | `1` | Passphrase policy through passwdqc |
| `FAILLOCK` | 0, 1 | `1` | Lock an account for 15 minutes after 5 wrong passwords (never root) |
| `PASSWORD_COST` | default, 5 to 9 | 8 / 8 / default | Cost of yescrypt for new passwords. 8 needs about 128 MB per login |
| `RESTRICT_SUID` | 0, 1 | `1` | Take setuid rights from helper programs few people need |
| `FIREWALL` | 0, 1 | `1` | Enable the firewall and keep SSH open |
| `AUDIT` | 0, 1 | `1` | Audit rules for accounts, sudo, modules and this configuration |
| `AUTO_UPDATES` | security, off | `security` | Install security updates automatically (never reboots) |
| `COREDUMPS` | allow, off | off / allow / off | Crash dumps can contain secrets |
| `USBGUARD` | 0, 1 | `0` | Allow only the USB devices that are plugged in now |
| `AIDE` | 0, 1 | 1 / 0 / 1 | Install AIDE. Create the baseline with the baseline command |
| `BANNER` | text | empty | Text shown before login |
| `HARDENED_PKGS` | follow, pin, off | `follow` | Rocky 9 only. SIG glibc and OpenSSH. follow = newest version wins. pin = the SIG build, if it is made for your Rocky release. off = Rocky only |
| `LKRG_SOURCE` | auto, sig, dkms | `auto` | Rocky 9 only. sig = SIG package. dkms = build it here. auto = dkms when Secure Boot is on |
| `CRYPTO_POLICY` | auto, keep, or a policy name | `auto` | Rocky 9 and Rocky 10 only. auto = DEFAULT, on Rocky 9 plus NO-SHA1 and post-quantum where available |

If you use VirtualBox or VMware, set `HYPERVISOR=mixed` before you install them.

## LKRG

```bash
sudo ./SCRIPT lkrg-log            # after some normal days: must show no alerts
sudo ./SCRIPT set LKRG=enforce
sudo ./SCRIPT apply
```

In enforce mode LKRG can stop a process or panic the machine, so do not start with it. With `HYPERVISOR=mixed` the checks are weaker,
because VirtualBox changes the running kernel. If the machine does not start any more: in GRUB press `e`, add `nolkrg` to the `linux` line, Ctrl+X.

## hardened_malloc

| `MALLOC` | Who gets it |
|---|---|
| `root` | Programs started by root. The default |
| `all` | Every program. Slower, and some programs break. Refused together with VirtualBox or VMware |
| `off` | Only what you start with `hardened_malloc_light_preload.sh PROGRAM` |

One program without it: `glibc_malloc_run.sh PROGRAM`. About 13 TB of **virtual** memory per process is normal.

## CIS and STIG

What the roles contain, and what is left out, is in [README.md](README.md). Use a snapshot.

```bash
sudo ./SCRIPT lockdown plan  cis1          # downloads role and Ansible to /opt/ansible-lockdown, shows variables and tasks
sudo ./SCRIPT lockdown audit cis1          # the role's own audit, changes no settings
sudo ./SCRIPT lockdown apply cis1 --yes    # saves /etc, then changes the system
# test a NEW SSH login and sudo now
sudo ./SCRIPT apply && sudo reboot
sudo ./SCRIPT scap-scan cis1               # report, failed rules, what is new since the last scan
```

Your own variables go into `/etc/host-hardening-lockdown.yml`. They win over the generated ones.

## Hardened guests

```bash
sudo ./SCRIPT init vm && sudo ./SCRIPT apply && sudo reboot
```

Build the kernel for guests with `VARIANT=vm`: no KVM, no physical drivers, no namespaces for normal users.
On the host, `sudo ./SCRIPT virt` installs QEMU/KVM. For a template, run `sudo virt-sysprep -d NAME --operations defaults,-ssh-userdir`.
Rocky 10 needs a CPU model of x86-64-v3 or newer, so use `host-passthrough`.

## Files on the machine

| Path | |
|---|---|
| `/etc/host-hardening.conf` | Your settings, with an explanation of each |
| `/var/lib/host-hardening/` | Original files and records. `undo` needs them |
| `/var/lib/host-hardening/scap/` | Reports of OpenSCAP |
| `/opt/ansible-lockdown/` | Ansible and the roles for `lockdown` |
| `~/hardened-kernel/packages/` | The kernel packages you built |

If `apply` stops halfway, read the `[stop]` line, fix it, and run `apply` again. Other problems: "When something breaks" in [README.md](README.md).

## What was tested

Tested in emulators, not on real hardware. The package servers of Rocky, ELRepo and Debian were not reachable where this was made.

**Ubuntu 24.04** went through the whole way on a virtual machine with Ubuntu's real packages, real GRUB and real restarts:

- Kernel script: `check`, `build` (`SERIES=6.8 MODULES=local`), `install`, `try`, back to the old kernel, `try` again, `confirm`, `remove`. LKRG was built for it by DKMS.
- Hardening script, profile `desktop`, on the hardened kernel: `apply`, a second `apply` changed nothing, restart, `verify`: 17 PASS, 0 FAIL.
- With all of it active: rootless Podman, three KVM guests, the ZFS 2.4.5 modules, AppArmor on, no failed service, no LKRG alert.
- The other profiles and options were tested with an earlier version on Ubuntu's normal kernel. Since then only the CIS and STIG part has changed.
- The hardening patch on older versions of Ubuntu's source: 155 fits with one changed line next to it, 124 is refused, as it should be.
- `SERIES=6.6`, `SERIES=6.12`, `VARIANT=vm` and `MODULES=all`: the configurations are valid, but nothing was compiled.

The other three systems:

| | Rocky 9, 6.1 | Rocky 10, 6.12 | Debian 13, 6.12 |
|---|---|---|---|
| Signature of the source checked. Four manipulated sources were refused (Debian script, same code everywhere) | yes | yes | yes |
| Kernel compiled with `MODULES=local`, packages installed with the system's own `dnf` or `dpkg` | yes, both `BASE` values | yes | yes |
| Kernel started with the system's own programs | yes | yes | yes |
| LKRG 1.0.1 built and loaded, no alert | yes | yes | yes |
| hardened_malloc | loaded, library built here | loaded, library built here | built and loaded |
| sysctl settings and GRUB arguments active, `verify` without FAIL | yes | yes | **no, see below** |
| ZFS 2.4.5 modules | loaded (`elrepo`) | loaded | loaded |
| VirtualBox 7.0.16 modules | compiled | compiled | compiled |
| Three KVM guests, with and without LKRG | yes (`elrepo`) | yes | yes |
| Overlay mounts by a normal user, as rootless Podman needs them | yes | yes | yes |
| `install`, `try`, `confirm`, `remove` | yes, with stand-ins for the boot loader tools | the same | `install`, `try`, `confirm` with real GRUB and real restarts |

**Debian hardening script, not finished:** on a virtual machine whose packages came from Ubuntu, because Debian's servers were not reachable, it set sysctl, module blocklist, GRUB arguments, PAM and SSH.
Then `ufw` could not start, because the test kernel lacked a firewall module. The kernel script now includes it, but the run was not repeated.
So the rest of `apply` and `verify` on Debian are untested. Try it in a virtual machine first.

**Not tested at all:**

- ansible-lockdown, on all systems: no rule was applied, no audit was run. A dry run with Ansible gets through the start checks of the roles, no further.
- OpenSCAP on Rocky and Debian.
- Kernels with `MODULES=all` and `VARIANT=vm`: the configurations are valid, but they were not compiled to the end.
- `BASE=sig` with SIG's real source package. A stand-in with a Fedora 6.1 configuration was used.
- The real packages of SIG, EPEL, ELRepo and Remi, `grubby` and `kernel-install` on Rocky.
- Secure Boot, a graphical desktop, suspend, Intel KVM, a running VirtualBox or VMware guest, FIPS, real hardware.

Start with a throwaway virtual machine, then one real machine, then the rest.
