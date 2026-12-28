# Rocky Linux Hardened: Ansible

The same hardening as the shell scripts, as Ansible roles, for Rocky Linux 9, Rocky Linux 10 and Debian 13 on x86_64.
It works on this computer and on remote machines.

> **State: written, never run on a machine.** The YAML and Ansible syntax, all variables (3 systems, 3 profiles) and the syntax of
> the shell commands inside were checked. The shell scripts these roles come from were tested in part, see the main README.
> Try it first in a virtual machine with a snapshot.

## 1. Prepare the computer you start Ansible from

Ansible 2.16 or newer is needed. Rocky 9 has only 2.14, so use a virtual environment:

```bash
sudo dnf install python3.12 python3.12-pip git        # Rocky 9. Rocky 10: python3 python3-pip git
sudo apt install python3-venv git                     # Debian 13

cd ansible
python3.12 -m venv ~/ansible-venv                     # Rocky 10 and Debian 13: python3 -m venv ~/ansible-venv
. ~/ansible-venv/bin/activate
pip install ansible-core==2.18.7 jmespath passlib netaddr
ansible-galaxy install -r requirements.yml            # collections and ansible-lockdown roles, fixed to one commit
```

## 2. This computer

```bash
nano inventory/local.yml                              # hardening_profile: desktop, server or vm
ansible-playbook site.yml -K --check --diff           # shows what would change
ansible-playbook site.yml -K                          # -K asks for your sudo password
sudo reboot
ansible-playbook verify.yml -K
```

`--check` cannot show everything: steps that need a package which is not installed yet are skipped or reported as "ignored".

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
| `kernel.yml -e kernel_action=...` | hardened LTS kernel: `check`, `build`, `install`, `try`, `confirm`, `remove`, `all` |
| `lockdown.yml -e benchmark=...` | CIS and STIG with [ansible-lockdown](https://github.com/ansible-lockdown). Audit only, until you add `-e lockdown_apply=yes` |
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

If a machine cannot reach GitHub directly, set `proxy`. For the `ansible-galaxy` step on your own computer use `https_proxy=... ansible-galaxy ...`.

## 6. Hardened kernel

Rocky 9 gets 6.1 LTS, Rocky 10 and Debian 13 get 6.12 LTS, always linux-hardened from anthraxx with a signature check.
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
- One machine builds for all others with the same system: `-e kernel_builder=srv1.example.com`. Keep `kernel_modules=all` for this.
- `kernel_action=all` builds, installs and tries. Remote machines are then restarted and the kernel is confirmed if they come back.
  If one does not come back, switch it off and on: the old kernel starts.

## 7. CIS and DISA STIG

```bash
ansible-playbook lockdown.yml -K -e benchmark=cis1                          # audit only
ansible-playbook lockdown.yml -K -e benchmark=cis1 -e lockdown_apply=yes    # changes the system. Snapshot first
ansible-playbook site.yml -K                                                # the settings of this project win again
ansible-playbook scap.yml -K -e benchmark=cis1                              # independent check
```

`benchmark`: `cis1`, `cis2`, on Rocky also `stig`, for `scap.yml` also `cui`. DISA has no STIG for Debian.
What is switched off, and why, is in `roles/compliance/vars/`. It follows your settings, so containers, virtual machines and the desktop
keep working. Your own values: `-e @my-lockdown.yml`. There is no undo, only a copy of `/etc` in `/root` and your snapshot.

## 8. Good to know

- **Do not mix script and playbook on one machine.** If the script was used, run its `undo` first. `site.yml` stops if it finds the script's files.
  The packages that the kernel script built can be used by `kernel.yml` and the other way round.
- The original files and notes are in `/var/lib/host-hardening-ansible` on each machine. `undo.yml` needs them.
- Not converted: the script's question dialog (`configure`, use the variables) and turning on FIPS mode.
- GRUB password: create a hash with `grub2-mkpasswd-pbkdf2` (Rocky) or `grub-mkpasswd-pbkdf2` (Debian), store it with `ansible-vault`
  as `hardening_grub_password_hash`, then run `tools.yml -e tool=grub_password`.
