# The Ansible playbooks

Read [the main README](../README.md) first. It explains the profiles, the kernel settings and what CIS and STIG change.
The playbooks do the same as [the shell scripts](../README-scripts.md), on this computer or on remote machines:
Rocky Linux 9, Rocky Linux 10, Debian 13 and Ubuntu 24.04 on x86_64.

> **State: only dry runs.** Every part except the package installation went through `--check` on small Rocky 9, Rocky 10, Debian 13 and Ubuntu 24.04 systems.
> Nothing was applied for real, nothing went over SSH, and no kernel was compiled with the playbooks. For Ubuntu the kernel source, patch and configuration steps ran for real.
> Try them first in a virtual machine with a snapshot.

## 1. Prepare the computer you start Ansible from

| Ansible | Where it comes from | Use it for |
|---|---|---|
| 2.14 | Rocky 9 | Everything except `lockdown.yml`. Best for Rocky 9 machines |
| 2.16 | Rocky 10, Ubuntu 24.04 | Everything except `lockdown.yml` |
| 2.18 | pip, see below | Everything, also `lockdown.yml` |
| 2.19 | Debian 13 | Everything except `lockdown.yml` |

The dry runs gave the same results with 2.14.18, 2.16.14, 2.18.20 and 2.19.15, for Rocky and Debian. Ubuntu was checked with 2.14.18 and 2.18.20.
Red Hat supports 2.14 only for managing Enterprise Linux 7 to 9. For remote Rocky 10, Debian 13 and Ubuntu 24.04 machines, 2.16 or newer is the safer choice.

**Rocky 9 with its own Ansible 2.14:**

```bash
sudo dnf install ansible-core git
cd ansible
ansible-galaxy install -r requirements-2.14.yml       # the newest collections that support 2.14
```

**Rocky 10, Debian 13 and Ubuntu 24.04:**

```bash
sudo dnf install ansible-core git                     # Debian, Ubuntu: sudo apt install ansible-core git
cd ansible
ansible-galaxy install -r requirements.yml            # collections and the ansible-lockdown roles, fixed to one commit
```

**For `lockdown.yml`, on every system.** The roles of ansible-lockdown refuse everything below 2.16.1 and need three extra Python packages:

```bash
sudo dnf install python3.12 python3.12-pip git        # Debian, Ubuntu: sudo apt install python3-venv git, then python3 instead of python3.12
python3.12 -m venv ~/ansible-venv
. ~/ansible-venv/bin/activate
pip install ansible-core==2.18.7 jmespath passlib netaddr
cd ansible
ansible-galaxy install -r requirements.yml --force
```

After that the other playbooks still work with 2.14. It only warns that the collections do not support this version.
Leave the environment with `deactivate`.

## 2. This computer

```bash
nano inventory/local.yml                              # hardening_profile: desktop, server or vm
ansible-playbook site.yml -K --check --diff           # shows what would change
ansible-playbook site.yml -K                          # -K asks for your sudo password
sudo reboot
ansible-playbook verify.yml -K
```

`--check` cannot show everything. Steps that need a package which is not there yet are skipped, or fail and are then "ignored".
On a small Debian or Ubuntu it needs `python3` and `python3-apt`.

## 3. Remote machines

Log in as a **normal user with an SSH key and sudo**. Put the machines into `inventory/remote.yml`, then:

```bash
ansible -i inventory/remote.yml all -m ping
ansible-playbook -i inventory/remote.yml site.yml -K -e rolling=1 --limit vm1.example.com     # one machine first
ansible-playbook -i inventory/remote.yml site.yml -K -e rolling=1
ansible-playbook -i inventory/remote.yml verify.yml -K
```

**Protection against locking yourself out.** Before SSH or the firewall changes, a timer is started on the machine. Ansible then opens
a new connection. If that fails, the timer puts the old SSH file back, or stops the firewall, after `hardening_rollback_seconds` (180).
The SSH port in use is opened in the firewall first. Passwords for SSH are turned off only when an admin user already has a key.

Restarts: remote machines restart only with `-e hardening_reboot=true`. The local machine is never restarted.

## 4. Playbooks

| Playbook | What it does |
|---|---|
| `site.yml` | sysctl, GRUB arguments, LKRG 1.0.1, hardened_malloc, SSH, passwords, firewall, audit, updates |
| `verify.yml` | checks that all of it is active, changes nothing |
| `kernel.yml -e kernel_action=...` | hardened kernel: `check`, `build`, `install`, `try`, `confirm`, `remove`, `all` |
| `lockdown.yml -e benchmark=...` | CIS and STIG with [ansible-lockdown](https://github.com/ansible-lockdown). Audit only, until you add `-e lockdown_apply=yes`. **Not with 2.14** |
| `scap.yml -e benchmark=...` | independent OpenSCAP audit, report in `reports/HOST/` |
| `tools.yml -e tool=...` | `virt` (QEMU/KVM), `aide_baseline`, `lkrg_log`, `grub_password` |
| `undo.yml -e undo_confirm=yes` | puts the settings back. Packages, firewall and ansible-lockdown changes stay |

## 5. Settings

All settings with explanations: `roles/hardening/defaults/main.yml` and `roles/kernel/defaults/main.yml`.
Write your own values into `group_vars/all.yml`, `group_vars/GROUP.yml`, `host_vars/HOST.yml` or the inventory. The important ones:

| Setting | Values |
|---|---|
| `hardening_profile` | `server`, `desktop`, `vm`. Decides most defaults |
| `hardening_hypervisor` | `auto`, `none`, `kvm`, `mixed`. `mixed` = VirtualBox or VMware, LKRG is relaxed for them |
| `hardening_containers` | `true` keeps Podman and Docker working |
| `hardening_lkrg` | `off`, `log`, `enforce`. Start with `log`, look at `tools.yml -e tool=lkrg_log` after some days, then `enforce` |
| `hardening_malloc` | `off`, `root`, `all`. `all` can break single programs, and does not go with `mixed` |
| `proxy` | a proxy **the target machine** can reach. `127.0.0.1` means the target itself |

You know the scripts? Most names are the same: `BLOCK_USB_STORAGE` is `hardening_block_usb_storage`, `MODULES` of the kernel script is `kernel_modules`.

If a machine cannot reach GitHub directly, set `proxy`. For the `ansible-galaxy` step on your own computer use `https_proxy=... ansible-galaxy ...`.

## 6. Hardened kernel

Rocky 9 gets 6.1 LTS, Rocky 10 and Debian 13 get 6.12 LTS, always linux-hardened from anthraxx with a signature check.
Ubuntu 24.04 gets Ubuntu's own 6.8 source with the same hardening patch, see [ubuntu2404.md](../ubuntu2404.md).
Secure Boot must be off, the kernel is not signed yet.

```bash
ansible-playbook kernel.yml -K -e kernel_action=check
ansible-playbook kernel.yml -K -e kernel_action=build -e kernel_modules=local     # local: fast, this machine only. all: hours, 25 GB
ansible-playbook kernel.yml -K -e kernel_action=install
ansible-playbook kernel.yml -K -e kernel_action=try && sudo reboot                # starts it once, then the old one again
ansible-playbook kernel.yml -K -e kernel_action=confirm                           # makes it the default
ansible-playbook site.yml -K                                                      # LKRG for the new kernel
```

- Rocky 9: `-e kernel_base=elrepo` (default) or `sig`. `sig` turns the SIG LTS repository on and the mainline one off. That repository
  has only the source package of 6.1.31, so its configuration is used with the newest 6.1 code.
- Ubuntu: `-e kernel_series=6.6` or `6.12` takes a long-term kernel of kernel.org instead. `-e kernel_ubuntu_source=6.8.0-163.163` takes a certain version of Ubuntu's
  source. If Ubuntu's newest source does not fit the patch any more, the build stops and says so.
- One machine builds for all others with the same system: `-e kernel_builder=srv1.example.com`. Keep `kernel_modules=all` for this.
- `kernel_action=all` builds, installs and tries. Remote machines are then restarted and the kernel is confirmed if they come back.
  If one does not come back, switch it off and on: the old kernel starts.

## 7. CIS and DISA STIG

`lockdown.yml` needs the Ansible from pip, see part 1. `scap.yml` also works with 2.14.

```bash
ansible-playbook lockdown.yml -K -e benchmark=cis1                          # audit only
ansible-playbook lockdown.yml -K -e benchmark=cis1 -e lockdown_apply=yes    # changes the system. Snapshot first
ansible-playbook site.yml -K                                                # the settings of this project win again
ansible-playbook scap.yml -K -e benchmark=cis1                              # independent check
```

`benchmark`: `cis1`, `cis2`, on Rocky and Ubuntu also `stig`, on Rocky for `scap.yml` also `cui`. DISA has no STIG for Debian.
What is switched off, and why, is in `roles/compliance/vars/`. It follows your settings, so containers, virtual machines and the desktop
keep working. Your own values: `-e @my-lockdown.yml`. There is no undo, only a copy of `/etc` in `/root` and your snapshot.

## 8. Good to know

- **Do not mix script and playbook on one machine.** If the script was used, run its `undo` first. `site.yml` stops if it finds the script's files.
  The packages that the kernel script built can be used by `kernel.yml` and the other way round.
- The original files and notes are in `/var/lib/host-hardening-ansible` on each machine. `undo.yml` needs them.
- Not converted: the script's question dialog (`configure`, use the variables) and turning on FIPS mode.
- GRUB password: create a hash with `grub2-mkpasswd-pbkdf2` (Rocky) or `grub-mkpasswd-pbkdf2` (Debian, Ubuntu), store it with `ansible-vault`
  as `hardening_grub_password_hash`, then run `tools.yml -e tool=grub_password`.
