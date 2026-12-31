# Rocky Linux Hardened

Hardening for **Rocky Linux 9**, **Rocky Linux 10**, **Debian 13** and **Ubuntu 24.04**: servers, desktops and virtual machines, x86_64.
Podman, KVM and a normal desktop keep working. The model is the public documentation of CIQ's RLC Pro Hardened.
Independent work, not made or supported by CIQ. State: 31 December 2026.

## Two ways to use it

| | Shell scripts | Ansible playbooks |
|---|---|---|
| For | One machine, you sit in front of it | One or many machines, local or over SSH |
| Needs | Nothing, only `sudo` | Ansible 2.14 or newer, so the one of Rocky 9 is enough. CIS and STIG need 2.16.1 |
| Settings | Questions, or `/etc/host-hardening.conf` | Inventory and `group_vars` |
| If a change locks you out | You fix it on the console | SSH and firewall changes undo themselves |
| Tested | In part, in emulators | Dry runs only |
| Read | **[README-scripts.md](README-scripts.md)** | **[ansible/README.md](ansible/README.md)** |

Both set the same values, and so does the third way, **by hand**: [rocky9-manual.md](rocky9-manual.md), [rocky10-manual.md](rocky10-manual.md),
[debian13-manual.md](debian13-manual.md) and [ubuntu2404-manual.md](ubuntu2404-manual.md) have everything as plain commands to copy.

**Use only one way on a machine.** To change from the scripts to the playbooks, run the script's `undo` and restart first.

## Files

```
README.md                  this file
README-scripts.md          all commands and settings of the scripts
SYSTEM.md                  step by step for one system, with the scripts
SYSTEM-manual.md           the same by hand, without scripts
SYSTEM-kernel.sh           builds and installs the hardened kernel
SYSTEM-hardening.sh        everything else
ansible/README.md          how to use the playbooks
ansible/*.yml              site, verify, undo, kernel, lockdown, scap, tools
ansible/roles/             hardening, kernel, compliance
```

`SYSTEM` is `rocky9`, `rocky10`, `debian13` or `ubuntu2404`. The guides: [rocky9.md](rocky9.md), [rocky10.md](rocky10.md), [debian13.md](debian13.md), [ubuntu2404.md](ubuntu2404.md).

## Quick start

Take a snapshot first. On a remote machine, put your SSH key on it and keep one session open.

```bash
# Scripts, here Rocky 9
sudo ./rocky9-hardening.sh configure
sudo ./rocky9-hardening.sh plan          # changes nothing
sudo ./rocky9-hardening.sh apply && sudo reboot
sudo ./rocky9-hardening.sh verify
```

```bash
# Playbooks, this computer
cd ansible && ansible-galaxy install -r requirements.yml          # Rocky 9 with its own Ansible: requirements-2.14.yml
ansible-playbook site.yml -K --check --diff
ansible-playbook site.yml -K && sudo reboot
ansible-playbook verify.yml -K
```

The hardened kernel is optional. The rest also works with the normal kernel of your system.

## What is inside

| Part | Version | Notes |
|---|---|---|
| Kernel with the [linux-hardened](https://github.com/anthraxx/linux-hardened) patch | 6.1 LTS on Rocky 9, 6.12 LTS on Rocky 10 and Debian 13, **Ubuntu's own 6.8** on Ubuntu 24.04, there also 6.6 or 6.12 LTS | The signature of the source is checked before every build |
| [LKRG](https://lkrg.org), watches the running kernel | 1.0.1 | Starts in log mode, `enforce` comes later |
| [hardened_malloc](https://github.com/GrapheneOS/hardened_malloc) | 2026121600, on Rocky 9 the SIG/Security package | For programs started by root |
| sysctl settings, GRUB arguments, module blocklist | KSPP recommendations | Lists below |
| SSH, passphrases, lockout, firewall, audit rules, updates | | Post-quantum key exchange first |
| CIS and DISA STIG | [ansible-lockdown](https://github.com/ansible-lockdown) | Applies the rules |
| Audit | [OpenSCAP](https://www.open-scap.org) | Changes nothing, shows what is new since the last scan |

## Profiles

| | server | desktop | vm |
|---|---|---|---|
| Runs virtual machines | detect | detect | no |
| Podman and Docker | yes | yes | no |
| Namespaces for normal users | on | on | **off** |
| hardened_malloc variant | strong | light | strong |
| SSH tunnels | no | yes | no |
| USB disks, Bluetooth | blocked | allowed | blocked |
| Crash dumps | off | allowed | off |
| IOMMU arguments | yes | yes | not needed |
| AIDE | yes | no | yes |

Every single line can be changed.

## Virtual machines

| You use | Setting | What changes |
|---|---|---|
| KVM, virt-manager | found by itself | Nothing is weaker. Forwarding stays on for the networks of the guests |
| VirtualBox or VMware | hypervisor = `mixed`, **before** you install them | LKRG checks less, because VirtualBox changes the running kernel. hardened_malloc only for root |
| None | `none` | |

Inside a guest use the profile `vm`. Rocky 10 guests need a CPU model of x86-64-v3 or newer, for example `host-passthrough`.

## Kernel settings

### GRUB arguments

| Argument | When |
|---|---|
| `init_on_alloc=1 init_on_free=1` | always: memory is cleared before and after use |
| `slab_nomerge page_alloc.shuffle=1 randomize_kstack_offset=on` | always: harder to predict memory layout |
| `vsyscall=none debugfs=off` | always: old and debugging interfaces off |
| `iommu.passthrough=0 iommu.strict=1`, on Intel also `intel_iommu=on` | server, desktop: devices reach only their own memory |
| `kvm.enable_virt_at_load=0` | server, desktop, if the kernel has it: KVM and VirtualBox can take turns |
| `proc_mem.force_override=never`, desktop `ptrace` | kernel 6.12 and newer |
| `audit=1 audit_backlog_limit=8192` | while audit rules are on |
| `mitigations=auto,nosmt` | only if you turn hyperthreading off, for hosts with untrusted guests |

### sysctl

File: `/etc/sysctl.d/zz-host-hardening.conf`

| Setting | Value |
|---|---|
| `kernel.kptr_restrict`, `kernel.dmesg_restrict`, `kernel.randomize_va_space` | 2, 1, 2 |
| `kernel.perf_event_paranoid` | 3 on kernels that know it, Ubuntu 4 |
| `kernel.yama.ptrace_scope` | 2, desktop 1 |
| `kernel.unprivileged_bpf_disabled`, `net.core.bpf_jit_harden` | 1, 2 |
| `vm.unprivileged_userfaultfd` | 0 |
| `dev.tty.ldisc_autoload`, `dev.tty.legacy_tiocsti` | 0, 0 |
| `fs.protected_symlinks`, `_hardlinks`, `_fifos`, `_regular` | 1, 1, 2, 2 |
| `fs.suid_dumpable` | 0 |
| `net.ipv4.tcp_syncookies`, `icmp_echo_ignore_broadcasts` | 1, 1 |
| Redirects and source routing, IPv4 and IPv6 | 0 |
| `net.ipv4.conf.*.log_martians`, `net.ipv4.conf.all.rp_filter` | 1, 2 |
| `user.max_user_namespaces` | 0, only if namespaces for normal users are off |
| `kernel.core_pattern` | <code>&#124;/bin/false</code>, only if crash dumps are off |

Settings a kernel does not have are skipped.

## CIS and STIG

| System | Roles of ansible-lockdown | Levels |
|---|---|---|
| Rocky 9 | RHEL9-CIS 2.5.0, RHEL9-STIG 2.9.1 | `cis1`, `cis2`, `stig` |
| Rocky 10 | RHEL10-CIS 1.2.0, RHEL10-STIG 1.2.2 | `cis1`, `cis2`, `stig` |
| Debian 13 | DEBIAN13-CIS 1.1.2 | `cis1`, `cis2`. DISA has no STIG for Debian |
| Ubuntu 24.04 | UBUNTU24-CIS 2.0.0, UBUNTU24-STIG 1.6.0 | `cis1`, `cis2`, `stig` |

The values for the roles follow your settings, so that they do not break what you use:

- **Kept working:** Podman, virtual machines, SSH tunnels, USB and Wi-Fi on desktops, the graphical desktop.
- **Left out:** the roles' own password and lockout rules for CIS (this project has its own), smart cards, FIPS rules while FIPS is off,
  a deny-all fapolicyd, the remote log server, and lockouts that only an administrator can end.
- **Careful:** SSH then accepts only your admin users, and `su` works only for one group. There is no undo, only your snapshot.

Afterwards run the hardening again, so that its values win, restart, and check with OpenSCAP.

## When something breaks

| Problem | Fix |
|---|---|
| The hardened kernel does not start | Switch the machine off and on. After `try` the old kernel starts again |
| No start after the hardening | GRUB: press `e`, remove the added arguments once, Ctrl+X |
| Panic with LKRG | The same place, add `nolkrg` |
| Black screen with `intel_iommu=on` | Use `intel_iommu=on,igfx_off` |
| Locked out of SSH | On the console: `sudo rm /etc/ssh/sshd_config.d/00-host-hardening.conf`, then reload SSH |
| Programs crash with hardened_malloc for all | Set it to `root`. No login possible: live USB, delete `/etc/ld.so.preload` |
| Account locked | `sudo faillock --user NAME --reset` |

## What was tested

Nothing was tested on real hardware. The package servers of Rocky, ELRepo and Debian were not reachable where this was made, those of Ubuntu were.

| | Rocky 9 | Rocky 10 | Debian 13 | Ubuntu 24.04 |
|---|---|---|---|---|
| Hardened kernel, built for one machine (`MODULES=local`), installed and started in an emulator | yes | yes | yes | yes, the 6.8. The 6.6 and 6.12 only as a configuration |
| LKRG 1.0.1 and hardened_malloc loaded | yes | yes | yes | yes |
| Hardening script: `apply`, restart, `verify` without FAIL | yes | yes | **no**, stopped at the firewall, not repeated | yes, with the hardened kernel |
| KVM guests with LKRG, ZFS modules | yes | yes | yes | yes |
| Podman as a normal user | only its overlay mounts | only its overlay mounts | only its overlay mounts | yes |
| Playbooks: dry run of every part except the packages | yes | yes | yes | yes |
| Playbooks: applied for real, or over SSH | **no** | **no** | **no** | **no** |
| ansible-lockdown rules applied | **no** | **no** | **no** | **no** |
| OpenSCAP scan | **no** | **no** | **no** | only with an older version of the script |

Also not tested: kernels with all drivers (`MODULES=all`) or for guests (`VARIANT=vm`), Secure Boot, a graphical desktop, suspend, FIPS,
and a running VirtualBox or VMware guest. The details for the scripts are in [README-scripts.md](README-scripts.md).

Start with a throwaway virtual machine, then one real machine, then the rest.

## Limits

- **Secure Boot must be off for the hardened kernels.** Signing them comes later. The normal kernels work with Secure Boot.
- **Kernel updates are your job.** `dnf` and `apt` do not know the hardened kernel. Check for a new release every week.
- **Ubuntu's hardened 6.8** gets its security fixes from Ubuntu, but the hardening patch itself is from June 2024 and is not updated any more. If an Ubuntu update
  does not fit the patch, the build stops. The long-term kernels 6.6 and 6.12 are there for that case.
- After every change of the kernel version, run the hardening again: LKRG has to be built for it.
- No vendor support, no certified FIPS modules, no formal compliance claim.
