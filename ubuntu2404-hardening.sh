#!/usr/bin/env bash
# Ubuntu 24.04 host hardening
#
# Gives Ubuntu 24.04 the main protections of CIQ's RLC Pro Hardened, for servers,
# desktops and virtual machines. Independent work, not made or supported by CIQ.
#
# Start:
#   sudo ./ubuntu2404-hardening.sh configure        asks a few questions, writes /etc/host-hardening.conf
#   sudo ./ubuntu2404-hardening.sh plan             shows every setting, changes nothing
#   sudo ./ubuntu2404-hardening.sh apply            does it. Safe to run again at any time
#   sudo reboot
#   sudo ./ubuntu2404-hardening.sh verify           PASS / FAIL for every protection
#
# Without questions:
#   sudo ./ubuntu2404-hardening.sh init server|desktop|vm [KEY=VALUE ...]
#   sudo ./ubuntu2404-hardening.sh set KEY=VALUE [KEY=VALUE ...]        change settings, then apply
#
# Later:
#   lkrg-log                       any LKRG alerts? If not: set LKRG=enforce
#   baseline                       create the AIDE baseline
#   virt                           install QEMU/KVM on this host
#   lockdown plan|audit|apply cis1|cis2|stig
#                                  CIS and DISA STIG with ansible-lockdown (never run here, take a snapshot first)
#   scap-scan cis1|cis2|stig
#                                  audit with OpenSCAP, changes nothing, shows drift
#   grub-password   fips   undo
#
# Behind a proxy:  sudo PROXY=http://127.0.0.1:PORT ./ubuntu2404-hardening.sh apply
# END HELP

set -Eeuo pipefail
shopt -s lastpipe   # keeps counters correct when a file is piped into put_file
trap 'printf "\n[FAIL] line %s: %s\n" "$LINENO" "$BASH_COMMAND" >&2' ERR
umask 022
export LC_ALL=C

LKRG_VER="1.0.1"
LKRG_GIT="https://github.com/lkrg-org/lkrg"
LKRG_COMMIT="e18822fc6b91ad5711381e261017018c4fd60a49"      # tag v1.0.1
HM_GIT="https://github.com/GrapheneOS/hardened_malloc"
HM_TAG="2026121600"
HM_COMMIT="d84693b1e0cf48f1308d672da9824205a967d97b"        # tag 2026121600

CONF=/etc/host-hardening.conf
STATE=/var/lib/host-hardening
MANIFEST="$STATE/manifest"
SELF="$(basename "$0")"
CHANGED=0; WARNED=0; REBOOT=0; APPLYING=0

PROXY="${PROXY:-}"     # sudo PROXY=http://127.0.0.1:PORT ./SCRIPT apply
if [[ -n "$PROXY" ]]; then
  export http_proxy="$PROXY" https_proxy="$PROXY" HTTP_PROXY="$PROXY" HTTPS_PROXY="$PROXY"
  export no_proxy="localhost,127.0.0.1" NO_PROXY="localhost,127.0.0.1"
fi

# ================================================================ output
say()     { printf '\n==> %s\n' "$*"; }
ok()      { printf '  [ok]      %s\n' "$*"; }
changed() { CHANGED=$((CHANGED + 1)); printf '  [changed] %s\n' "$*"; }
warn()    { WARNED=$((WARNED + 1)); printf '  [warn]    %s\n' "$*" >&2; }
die()     { printf '  [stop]    %s\n' "$*" >&2; exit 1; }
need_root() {
  [[ $EUID -eq 0 ]] || die "run with sudo"; mkdir -p "$STATE"; chmod 0700 "$STATE"; touch "$MANIFEST"
  if [[ ! -e "$STATE/format-2" ]]; then migrate_manifest; touch "$STATE/format-2"; fi
}
have()    { command -v "$1" >/dev/null 2>&1; }

# ================================================================ configuration
# key ~ allowed values (regex) ~ server ~ desktop ~ vm ~ help
SPEC_COMMON='HYPERVISOR~auto|none|kvm|mixed~auto~auto~none~VMs this machine runs. mixed = VirtualBox or VMware. auto = detect
CONTAINERS~0|1~1~1~0~1 keeps Podman/Docker working
USER_NAMESPACES~allow|off~allow~allow~off~off removes a large kernel attack surface, but breaks rootless containers and browsers
KERNEL~0|1~1~1~1~KSPP sysctl settings, boot arguments and module blocklist
NOSMT~0|1~0~0~0~1 turns hyperthreading off on vulnerable CPUs. For hosts that run untrusted VMs
PANIC_ON_OOPS~0|1~0~0~0~1 reboots after a kernel fault instead of continuing
EXTRA_BOOT_ARGS~[A-Za-z0-9_.,:=@/ -]*~~~~more kernel arguments, separated by spaces
BLOCK_USB_STORAGE~0|1~1~0~1~block USB disks
BLOCK_BLUETOOTH~0|1~1~0~1~block Bluetooth
LKRG~off|log|enforce~log~log~log~kernel runtime guard. Start with log, change to enforce after some days without alerts
LKRG_LOG_SERVER~([0-9]{1,3}(\.[0-9]{1,3}){3})?~~~~IPv4 address of a lkrg-logger server
LKRG_LOG_KEY~([0-9a-fA-F]{64})?~~~~public key of that server
ALERT_MAIL~[A-Za-z0-9._%+@-]*~~~~send LKRG alerts to this address (needs a working mail command)
MALLOC~off|root|all~root~root~root~hardened_malloc scope. root = programs started by root. all = every program
MALLOC_VARIANT~light|default~default~light~default~default is stronger and slower
SSH~0|1~1~1~1~harden the SSH server if one is installed
SSH_PASSWORD_LOGIN~auto|yes|no~auto~auto~auto~auto turns passwords off only when an admin already has an SSH key
SSH_FORWARDING~yes|no~no~yes~no~TCP forwarding (tunnels, jump hosts, IDE remote sessions)
SSH_PQ~0|1~1~1~1~prefer post-quantum hybrid key exchange
PASSWDQC~0|1~1~1~1~passphrase policy through passwdqc
FAILLOCK~0|1~1~1~1~lock an account for 15 minutes after 5 wrong passwords (never root)
PASSWORD_COST~default|[5-9]~8~8~default~yescrypt cost for new passwords. 8 needs about 128 MB per login
RESTRICT_SUID~0|1~1~1~1~take setuid rights from helper programs few people need
FIREWALL~0|1~1~1~1~enable the firewall and keep SSH open
AUDIT~0|1~1~1~1~audit rules for accounts, sudo, modules and this configuration
AUTO_UPDATES~security|off~security~security~security~install security updates automatically (never reboots)
COREDUMPS~allow|off~off~allow~off~crash dumps can contain secrets
USBGUARD~0|1~0~0~0~allow only the USB devices that are plugged in now
AIDE~0|1~1~0~1~install AIDE. Create the baseline with the baseline command
BANNER~[^"$`\\]*~~~~text shown before login'

declare -A CFG=() RX=() HELP=() DEF_server=() DEF_desktop=() DEF_vm=()
KEYS=()
load_spec() {
  local k r s d v h
  while IFS='~' read -r k r s d v h; do
    [[ -n "$k" ]] || continue
    KEYS+=("$k"); RX[$k]="$r"; HELP[$k]="$h"; DEF_server[$k]="$s"; DEF_desktop[$k]="$d"; DEF_vm[$k]="$v"
  done <<<"$SPEC_COMMON
$SPEC_DISTRO"
}
default_of() { local -n _d="DEF_$1"; printf '%s' "${_d[$2]}"; }
valid()      { [[ "$2" =~ ^(${RX[$1]})$ ]]; }

parse_pair() {  # KEY=VALUE  -> stores it in CFG after checking it
  local k="${1%%=*}" v="${1#*=}"
  [[ "$1" == *=* ]] || die "expected KEY=VALUE, got: $1"
  v="${v#\"}"; v="${v%\"}"
  [[ "$1" != *$'\n'* ]] || die "$k cannot contain a line break"
  if [[ "$k" == PROFILE ]]; then [[ "$v" =~ ^(server|desktop|vm)$ ]] || die "PROFILE must be server, desktop or vm"; CFG[PROFILE]="$v"; return; fi
  [[ -n "${RX[$k]+x}" ]] || die "unknown setting: $k"
  valid "$k" "$v" || die "$k cannot be '$v'. Allowed: ${RX[$k]}"
  CFG[$k]="$v"
}
load_conf() {  # reads the file as data, never executes it
  local line k
  [[ -e "$CONF" ]] || die "no $CONF yet. Run: sudo ./$SELF configure   (or: init server|desktop|vm)"
  if [[ $EUID -eq 0 && -n "$(find "$CONF" \( ! -user root -o -perm /022 \) -print)" ]]; then
    die "$CONF must belong to root and not be writable by others"
  fi
  while IFS= read -r line || [[ -n "$line" ]]; do
    [[ "$line" =~ ^[[:space:]]*(#|$) ]] && continue
    parse_pair "$line"
  done < "$CONF"
  [[ -n "${CFG[PROFILE]:-}" ]] || die "PROFILE is missing in $CONF"
  for k in "${KEYS[@]}"; do [[ -n "${CFG[$k]+x}" ]] || CFG[$k]="$(default_of "${CFG[PROFILE]}" "$k")"; done
  if [[ -n "${CFG[LKRG_LOG_SERVER]}" && -z "${CFG[LKRG_LOG_KEY]}" ]]; then die "LKRG_LOG_SERVER also needs LKRG_LOG_KEY"; fi
  for k in ${CFG[LKRG_LOG_SERVER]//./ }; do (( 10#$k <= 255 )) || die "LKRG_LOG_SERVER is not a valid IPv4 address"; done
}
write_conf() {
  local k
  if [[ -e "$CONF" ]]; then cp -a "$CONF" "$CONF.old"; fi
  {
    echo "# Settings for $SELF. Edit, then run: sudo ./$SELF apply"
    echo "# This file is read as data, not executed. Unknown keys and values are refused."
    echo; echo "PROFILE=${CFG[PROFILE]}"
    for k in "${KEYS[@]}"; do
      printf '\n# %s\n# allowed: %s   default for %s: %s\n%s="%s"\n' "${HELP[$k]}" "${RX[$k]}" "${CFG[PROFILE]}" \
        "$(default_of "${CFG[PROFILE]}" "$k")" "$k" "${CFG[$k]}"
    done
  } > "$CONF.new"
  chmod 0600 "$CONF.new"; mv -f "$CONF.new" "$CONF"
  ok "wrote $CONF"
}
cmd_init() {  # profile [KEY=VALUE...]
  need_root
  local k p="${1:-}"; [[ "$p" =~ ^(server|desktop|vm)$ ]] || die "usage: init server|desktop|vm [KEY=VALUE ...]"
  shift; CFG=([PROFILE]="$p")
  for k in "${KEYS[@]}"; do CFG[$k]="$(default_of "$p" "$k")"; done
  for k in "$@"; do parse_pair "$k"; done
  # Podman without root needs user namespaces. Only an explicit "off" wins over CONTAINERS=1.
  if [[ " $*" == *" CONTAINERS=1"* && " $*" != *" USER_NAMESPACES="* ]]; then CFG[USER_NAMESPACES]=allow; fi
  write_conf
  echo "  Next: sudo ./$SELF plan, then sudo ./$SELF apply"
}
cmd_set() {
  need_root; load_conf
  [[ $# -gt 0 ]] || die "usage: set KEY=VALUE [KEY=VALUE ...]"
  local k; for k in "$@"; do
    parse_pair "$k"; if [[ "$k" == PROFILE=* ]]; then warn "only the profile name changes, every other setting stays. For that profile's defaults: sudo ./$SELF init ${CFG[PROFILE]}"; fi
  done
  write_conf; echo "  Not active yet. Run: sudo ./$SELF apply"
}
ask() {  # KEY question
  local k="$1" q="$2" a
  while :; do
    read -r -p "$q (${RX[$k]//|/, }) [${CFG[$k]}]: " a || die "no answer"
    a="${a:-${CFG[$k]}}"
    if valid "$k" "$a"; then CFG[$k]="$a"; return; fi
    echo "  Not possible: $a"
  done
}
cmd_configure() {
  need_root
  local p="" k
  [[ -t 0 || "${ALLOW_PIPE:-0}" == 1 ]] || die "configure needs a terminal. Use: init server|desktop|vm [KEY=VALUE ...]"
  echo "What is this machine?"
  echo "  server   physical or virtual server you manage over SSH"
  echo "  desktop  daily-use workstation or laptop"
  echo "  vm       locked-down guest or image template"
  until [[ "$p" =~ ^(server|desktop|vm)$ ]]; do read -r -p "Profile (server, desktop, vm): " p || die "no answer"; done
  CFG=([PROFILE]="$p"); for k in "${KEYS[@]}"; do CFG[$k]="$(default_of "$p" "$k")"; done
  echo; echo "Press Enter to accept the value in brackets."
  if [[ "$p" != vm ]]; then ask HYPERVISOR "Which VMs will run on it"; fi
  ask CONTAINERS "Keep containers working"
  if [[ "${CFG[CONTAINERS]}" == 1 ]]; then CFG[USER_NAMESPACES]=allow; fi
  ask LKRG "LKRG mode (start with log)"
  ask MALLOC "hardened_malloc scope"
  ask SSH_FORWARDING "SSH tunnels"
  ask BLOCK_USB_STORAGE "Block USB disks"
  ask AUTO_UPDATES "Automatic security updates"
  write_conf
  echo "  Every other setting is explained in $CONF."
  echo "  Next: sudo ./$SELF plan, then sudo ./$SELF apply"
}
cmd_plan() {
  [[ $EUID -eq 0 ]] || die "run with sudo"; load_conf
  local k d mark
  say "Plan for $PRETTY, profile ${CFG[PROFILE]}  (nothing is changed)"
  for k in "${KEYS[@]}"; do
    d="$(default_of "${CFG[PROFILE]}" "$k")"; mark=" "; if [[ "${CFG[$k]}" != "$d" ]]; then mark="*"; fi
    printf ' %s %-20s %-12s %s\n' "$mark" "$k" "${CFG[$k]:--}" "${HELP[$k]}"
  done
  echo "  (* = differs from the profile default)"
  say "Derived"
  echo "  hypervisor in use:  $(hypervisor)"
  echo "  LKRG checks:        $(if [[ "$(hypervisor)" == mixed ]]; then echo 'reduced, for VirtualBox/VMware'; else echo full; fi)"
  if [[ "${CFG[KERNEL]}" == 1 ]]; then echo "  boot arguments:     $(boot_args)"; fi
}

# ================================================================ helpers
same_file() { [[ "$(sha256sum < "$1")" == "$(sha256sum < "$2")" ]]; }   # cmp is missing on minimal installs
put_file() {  # path mode  (content on stdin). Writes only when different, keeps the original
  local f="$1" m="$2" t b; t="$(mktemp)"; cat > "$t"; b="$STATE/backup$f"
  if [[ -e "$f" ]] && same_file "$t" "$f" && [[ "$(stat -c %a "$f")" == "${m#0}" ]]; then rm -f "$t"; return 1; fi
  if ! grep -qxF "F $f" "$MANIFEST"; then
    if [[ -e "$f" ]]; then mkdir -p "$(dirname "$b")"; cp -a "$f" "$b"; fi
    echo "F $f" >> "$MANIFEST"
  fi
  mkdir -p "$(dirname "$f")"; install -m "$m" "$t" "$f"; rm -f "$t"
  if have restorecon; then restorecon "$f" 2>/dev/null || true; fi
  changed "$f"
}
drop_file() {  # removes a file this script made, or puts the original back
  local f="$1" b="$STATE/backup$1"
  grep -qxF "F $f" "$MANIFEST" || return 1
  if [[ -e "$b" ]]; then cp -a "$b" "$f"; rm -f "$b"; else rm -f "$f"; fi
  sed -i "\|^F $f\$|d" "$MANIFEST"; changed "restored or removed $f"
}
note()      { grep -qxF -- "$1" "$MANIFEST" || echo "$1" >> "$MANIFEST"; }
undo_line() {  # undoes one line of the manifest
  local t a b c; read -r t a b c <<<"$1"
  case "$t" in
    F) drop_file "$a" || true;;
    U) systemctl disable --now "$a" >/dev/null 2>&1 || true;;
    *) undo_entry "$t" "$a" "$b" "$c" </dev/null;;
  esac
}
undo_kind() {  # type name   puts one thing back while the rest stays. Returns 1 if there was nothing to do
  local line found=1
  while IFS= read -r -u 3 line; do
    if [[ "$line" != "$1 $2" && "$line" != "$1 $2 "* ]]; then continue; fi
    undo_line "$line"; found=0; changed "put back: $2"
    grep -vxF -- "$line" "$MANIFEST" > "$MANIFEST.new" || true; cat "$MANIFEST.new" > "$MANIFEST"; rm -f "$MANIFEST.new"
  done 3<<<"$(tac "$MANIFEST")"
  return $found
}
names_of()  { awk -v t="$1" '$1 == t {print $2}' "$MANIFEST" | sort -u; }   # what the manifest holds of one type
is_vm()    { systemd-detect-virt -q --vm 2>/dev/null; }
is_intel() { grep -qm1 GenuineIntel /proc/cpuinfo; }
fips_on()  { [[ "$(cat /proc/sys/crypto/fips_enabled 2>/dev/null || echo 0)" == 1 ]]; }
secure_boot_on() { have mokutil && mokutil --sb-state 2>/dev/null | grep -i 'SecureBoot enabled' >/dev/null; }
third_party_hypervisor() { [[ -e /usr/lib/virtualbox/VirtualBoxVM || -e /usr/lib/vmware/bin/vmware-vmx ]]; }
hypervisor() {
  if [[ "${CFG[HYPERVISOR]}" != auto ]]; then echo "${CFG[HYPERVISOR]}"
  elif third_party_hypervisor; then echo mixed
  elif [[ -e /dev/kvm ]]; then echo kvm
  else echo none; fi
}
admin_users() {  # members of wheel/sudo and users named in sudoers, as on cloud images
  { getent group wheel sudo | cut -d: -f4 | tr ',' '\n'
    cat /etc/sudoers /etc/sudoers.d/* 2>/dev/null | grep -oE '^[a-z_][a-z0-9_.-]*[[:space:]]+ALL[[:space:]]*=' | sed 's/[[:space:]].*//'; } |
    grep -vx root | grep . | sort -u | while read -r u; do if getent passwd "$u" >/dev/null; then echo "$u"; fi; done || true
}
admin_has_key() {
  local u h
  for u in $(admin_users); do
    h="$(getent passwd "$u" | cut -d: -f6)"
    if [[ -n "$h" && -s "$h/.ssh/authorized_keys" ]]; then return 0; fi
  done
  return 1
}
admin_has_password() {
  local u; for u in $(admin_users); do if [[ "$(getent shadow "$u" | cut -d: -f2)" == \$* ]]; then return 0; fi; done
  return 1
}
fetch_pinned() {  # url tag commit destdir
  local got; git init -q "$4"
  git -C "$4" fetch -q --depth 1 "$1" "refs/tags/$2"
  got="$(git -C "$4" rev-parse 'FETCH_HEAD^{commit}')"
  [[ "$got" == "$3" ]] || die "$1 $2 is $got, expected $3"
  git -C "$4" checkout -q "$3"; ok "verified $(basename "$1") $2 ($3)"
}

# ================================================================ kernel
SYSCTL_FILE=/etc/sysctl.d/zz-host-hardening.conf   # zz: must sort after 99-protect-links.conf
sysctl_list() { sysctl_all | grep -vE "^(${SYSCTL_SKIP:-none}) ="; }
sysctl_all() {
  local ptrace=2 paranoid="$PERF_PARANOID"; if [[ "${CFG[PROFILE]}" == desktop ]]; then ptrace=1; fi
  cat <<EOF
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.perf_event_paranoid = $paranoid
kernel.randomize_va_space = 2
kernel.yama.ptrace_scope = $ptrace
kernel.unprivileged_bpf_disabled = 1
net.core.bpf_jit_harden = 2
vm.unprivileged_userfaultfd = 0
dev.tty.ldisc_autoload = 0
dev.tty.legacy_tiocsti = 0
fs.protected_symlinks = 1
fs.protected_hardlinks = 1
fs.protected_fifos = 2
fs.protected_regular = 2
fs.suid_dumpable = 0
net.ipv4.tcp_syncookies = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.default.secure_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.conf.default.accept_source_route = 0
net.ipv4.conf.all.log_martians = 1
net.ipv4.conf.default.log_martians = 1
net.ipv4.conf.all.rp_filter = 2
net.ipv4.icmp_echo_ignore_broadcasts = 1
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv6.conf.default.accept_source_route = 0
EOF
  if [[ "${CFG[USER_NAMESPACES]}" == off ]]; then echo "user.max_user_namespaces = 0"; fi
  if [[ "${CFG[COREDUMPS]}" == off ]]; then echo "kernel.core_pattern = |/bin/false"; fi
  if [[ "${CFG[PANIC_ON_OOPS]}" == 1 ]]; then echo "kernel.panic_on_oops = 1"; fi
  if [[ "${CFG[PANIC_ON_OOPS]}" == 1 || "${CFG[LKRG]}" == enforce ]]; then echo "kernel.panic = 60"; fi
}
key_path() { printf '/proc/sys/%s' "${1//.//}"; }
boot_args() {
  local a="init_on_alloc=1 init_on_free=1 slab_nomerge page_alloc.shuffle=1 randomize_kstack_offset=on vsyscall=none debugfs=off"
  if [[ "${CFG[PROFILE]}" != vm ]] && ! is_vm; then
    a+=" iommu.passthrough=0 iommu.strict=1"; if is_intel; then a+=" intel_iommu=on"; fi
  fi
  if [[ "${CFG[PROFILE]}" != vm ]] && modinfo -p kvm 2>/dev/null | grep '^enable_virt_at_load' >/dev/null; then
    a+=" kvm.enable_virt_at_load=0"       # lets VirtualBox and VMware use VT-x too
  fi
  if [[ "$(printf '%s\n' 6.12 "$(uname -r)" | sort -V | head -1)" == 6.12 ]]; then
    if [[ "${CFG[PROFILE]}" == desktop ]]; then a+=" proc_mem.force_override=ptrace"; else a+=" proc_mem.force_override=never"; fi
  fi
  if [[ "${CFG[AUDIT]}" == 1 ]]; then a+=" audit=1 audit_backlog_limit=8192"; fi
  if [[ "${CFG[NOSMT]}" == 1 ]]; then a+=" mitigations=auto,nosmt"; fi
  if [[ -n "${CFG[EXTRA_BOOT_ARGS]}" ]]; then a+=" ${CFG[EXTRA_BOOT_ARGS]}"; fi
  printf '%s' "$a"
}
st_kernel() {
  if [[ "${CFG[KERNEL]}" != 1 ]]; then
    if drop_file "$SYSCTL_FILE"; then REBOOT=1; fi; if drop_file /etc/modprobe.d/host-hardening.conf; then REBOOT=1; fi
    unset_boot_args; return 0
  fi
  say "Kernel: sysctl, module blocklist, boot arguments"
  local line key m before=0; if [[ -e "$SYSCTL_FILE" ]]; then before=1; fi
  if {
    echo "# Written by $SELF. Do not edit, change $CONF instead."
    while IFS= read -r line; do
      key="${line%% =*}"
      if [[ -e "$(key_path "$key")" ]]; then echo "$line"; else echo "-$line"; fi   # "-" = skip quietly if the kernel lacks it
    done < <(sysctl_list)
  } | put_file "$SYSCTL_FILE" 0644 && [[ $before == 1 ]]; then REBOOT=1; fi   # a removed line keeps its old value until then
  /usr/lib/systemd/systemd-sysctl "$SYSCTL_FILE" || warn "some sysctl keys were refused"
  {
    echo "# Written by $SELF. Do not edit, change $CONF instead."
    for m in dccp sctp rds tipc can atm ax25 netrom rose cramfs freevxfs jffs2 hfs hfsplus firewire-core \
      $(if [[ "${CFG[BLOCK_USB_STORAGE]}" == 1 ]]; then echo usb-storage uas; fi) $(if [[ "${CFG[BLOCK_BLUETOOTH]}" == 1 ]]; then echo bluetooth btusb; fi); do
      echo "install $m /bin/false"; echo "blacklist $m"
    done
  } | put_file /etc/modprobe.d/host-hardening.conf 0644 || true
  set_boot_args "$(boot_args)"
}
st_coredumps() {
  if [[ "${CFG[COREDUMPS]}" == allow ]]; then
    drop_file /etc/systemd/coredump.conf.d/host-hardening.conf || true
    drop_file /etc/security/limits.d/99-host-hardening.conf || true; return 0
  fi
  say "Core dumps off"
  printf '[Coredump]\nStorage=none\nProcessSizeMax=0\n' | put_file /etc/systemd/coredump.conf.d/host-hardening.conf 0644 || true
  printf '* hard core 0\nroot hard core 0\n' | put_file /etc/security/limits.d/99-host-hardening.conf 0644 || true
}

# ================================================================ SSH
SSH_FILE=/etc/ssh/sshd_config.d/00-host-hardening.conf
ssh_reload() { if systemctl is-active --quiet "$SSH_UNIT"; then systemctl reload "$SSH_UNIT"; fi; }
kex_list() {
  local k out="" all; all="$(ssh -Q kex)"
  for k in mlkem768x25519-sha256 mlkem1024nistp384-sha384 mlkem768nistp256-sha256 sntrup761x25519-sha512 sntrup761x25519-sha512@openssh.com curve25519-sha256 curve25519-sha256@libssh.org \
           ecdh-sha2-nistp521 ecdh-sha2-nistp384 ecdh-sha2-nistp256 diffie-hellman-group16-sha512 diffie-hellman-group18-sha512; do
    if grep -qxF "$k" <<<"$all"; then out+="${out:+,}$k"; fi
  done
  printf '%s' "$out"
}
st_ssh() {
  if [[ "${CFG[SSH]}" != 1 || ! -x /usr/sbin/sshd ]]; then if drop_file "$SSH_FILE"; then ssh_reload || true; fi; return 0; fi
  say "SSH server"
  local pw="" root=no old=""     # an empty pw leaves the setting as it is, cloud images often have passwords off already
  case "${CFG[SSH_PASSWORD_LOGIN]}" in
    yes) pw=yes;;
    no) admin_has_key || die "SSH_PASSWORD_LOGIN=no, but no admin user has an SSH key. You would lock yourself out."; pw=no;;
    auto) if admin_has_key; then pw=no; else warn "SSH password setting left alone: no admin user has ~/.ssh/authorized_keys yet. Add a key and run apply again."; fi;;
  esac
  if ! admin_has_key && ! admin_has_password; then root=prohibit-password; warn "no admin user (wheel or sudo) with a password or SSH key, so root may still log in with a key"; fi
  if [[ -e "$SSH_FILE" ]]; then old="$(cat "$SSH_FILE")"; fi
  mkdir -p /run/sshd
  if ! ls /etc/ssh/ssh_host_*_key >/dev/null 2>&1; then ssh-keygen -A >/dev/null; fi
  sshd -t || die "the existing SSH configuration has errors (see above). Fix them first, SSH was not changed."
  if {
    echo "# Written by $SELF. Do not edit, change $CONF instead."
    echo "PermitRootLogin $root"
    if [[ -n "$pw" ]]; then echo "PasswordAuthentication $pw"; echo "KbdInteractiveAuthentication $pw"; fi
    echo "PermitEmptyPasswords no"
    echo "MaxAuthTries 4"
    echo "LoginGraceTime 60"
    echo "ClientAliveInterval 300"
    echo "ClientAliveCountMax 3"
    echo "X11Forwarding no"
    echo "AllowTcpForwarding ${CFG[SSH_FORWARDING]}"
    echo "AllowAgentForwarding ${CFG[SSH_FORWARDING]}"
    echo "PermitUserEnvironment no"
    echo "LogLevel VERBOSE"
    if [[ -n "${CFG[BANNER]}" ]]; then echo "Banner /etc/issue.net"; fi
    if [[ "${CFG[SSH_PQ]}" == 1 ]] && ! fips_on; then echo "KexAlgorithms $(kex_list)"; fi
  } | put_file "$SSH_FILE" 0600; then
    if ! sshd -t; then
      if [[ -n "$old" ]]; then printf '%s\n' "$old" > "$SSH_FILE"; else rm -f "$SSH_FILE"; fi
      die "sshd refused the new settings. The previous state was restored and SSH was not reloaded."
    fi
    grep -Eqi '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/' /etc/ssh/sshd_config || warn "sshd_config has no Include for sshd_config.d, so the settings are not used"
    ssh_reload
    echo "  Keep this session open and test a NEW login before you close it."
  else ok "already as configured"; fi
}

# ================================================================ audit, updates, USB, banner
st_audit() {
  if [[ "${CFG[AUDIT]}" != 1 ]]; then drop_file /etc/audit/rules.d/60-host-hardening.rules || true; return 0; fi
  say "Audit rules"
  local p
  if {
    echo "## Written by $SELF"
    for p in passwd group shadow gshadow security/opasswd; do echo "-a always,exit -F arch=b64 -F path=/etc/$p -F perm=wa -F key=identity"; done
    echo "-a always,exit -F arch=b64 -F path=/etc/sudoers -F perm=wa -F key=sudoers"
    # the kernel refuses a rule for a directory that does not exist, and the rules after it are lost
    for p in sudoers.d:sudoers pam.d:pam ssh:sshd; do if [[ -d "/etc/${p%:*}" ]]; then echo "-a always,exit -F arch=b64 -F dir=/etc/${p%:*} -F perm=wa -F key=${p#*:}"; fi; done
    echo "-a always,exit -F arch=b64 -F path=$CONF -F perm=wa -F key=hardening"
    echo "-a always,exit -F arch=b64 -F path=/etc/ld.so.preload -F perm=wa -F key=preload"
    echo "-a always,exit -F arch=b64 -F dir=/etc/modprobe.d -F perm=wa -F key=modules"
    echo "-a always,exit -F arch=b64 -S init_module,finit_module,delete_module -F key=modules"
    echo "-a always,exit -F arch=b64 -S adjtimex,settimeofday,clock_settime -F key=time"
    echo "-a always,exit -F arch=b64 -S execve -C uid!=euid -F euid=0 -F key=user_emulation"
  } | put_file /etc/audit/rules.d/60-host-hardening.rules 0640; then
    augenrules --load >/dev/null 2>&1 || warn "rules are saved but not loaded yet (reboot, or the kernel has audit off)"
  else ok "already as configured"; fi
  systemctl enable auditd >/dev/null 2>&1 || warn "auditd could not be enabled"
}
st_usbguard() {
  local f=/etc/usbguard/rules.conf policy
  if [[ "${CFG[USBGUARD]}" != 1 ]]; then
    undo_kind U usbguard-dbus || true; undo_kind U usbguard || true; drop_file "$f" || true; return 0
  fi
  say "USBGuard"
  if systemctl is-enabled --quiet usbguard && [[ -e "$f" ]]; then ok "already on, its rules are left alone"; return 0; fi
  # A fresh list every time it is switched on, otherwise a keyboard bought since then would be blocked.
  if ! policy="$(usbguard generate-policy 2>/dev/null)"; then
    systemctl disable --now usbguard usbguard-dbus >/dev/null 2>&1 || true
    warn "usbguard cannot list USB devices here (no USB controller?), so it stays off"; return 0
  fi
  { echo "# Written by $SELF: the USB devices that were plugged in"; printf '%s\n' "$policy"; } | put_file "$f" 0600 || true
  note "U usbguard"; if systemctl is-enabled --quiet usbguard-dbus 2>/dev/null; then note "U usbguard-dbus"; fi
  systemctl enable usbguard >/dev/null 2>&1; systemctl restart usbguard || warn "usbguard did not start. See: journalctl -u usbguard"
  changed "usbguard enabled, $(grep -c '^allow' <<<"$policy" || true) USB devices allowed"
}
st_banner() {
  if [[ -z "${CFG[BANNER]}" ]]; then drop_file /etc/issue.net || true; drop_file /etc/issue || true; return 0; fi
  say "Login banner"
  printf '%s\n' "${CFG[BANNER]}" | put_file /etc/issue.net 0644 || true
  printf '%s\n' "${CFG[BANNER]}" | put_file /etc/issue 0644 || true
}

# ================================================================ hardened_malloc
HM_CONF=/etc/sysctl.d/80-hardened_malloc.conf
hm_lib() { if [[ "${1:-light}" == default ]]; then echo "$LIBDIR/libhardened_malloc.so"; else echo "$LIBDIR/libhardened_malloc-light.so"; fi; }
hm_wrapper() { printf '#!/bin/sh\n# usage: %s program [args]\nLD_PRELOAD="%s${LD_PRELOAD:+:$LD_PRELOAD}" exec "$@"\n' "$1" "$2" | put_file "/usr/local/bin/$1" 0755 || true; }
build_hardened_malloc() {
  if [[ "$(cat "$STATE/hardened_malloc.commit" 2>/dev/null)" == "$HM_COMMIT" && -e "$(hm_lib light)" && -e "$(hm_lib default)" ]]; then ok "hardened_malloc $HM_TAG is already built"; return; fi
  local w v major; major="$($HM_CC -dumpversion | cut -d. -f1)"
  (( major >= 14 )) || die "hardened_malloc $HM_TAG needs GCC 14 or newer, $HM_CC is $major"
  w="$(mktemp -d)"; fetch_pinned "$HM_GIT" "$HM_TAG" "$HM_COMMIT" "$w/src"
  for v in default light; do
    make -s -C "$w/src" CC="$HM_CC" CXX="$HM_CXX" VARIANT="$v" CONFIG_NATIVE=false CONFIG_WERROR=false >/dev/null
  done
  # New file, then rename: programs that use the old library keep running.
  for v in out/libhardened_malloc.so out-light/libhardened_malloc-light.so; do
    install -m 0755 "$w/src/$v" "$LIBDIR/.hm.new"; mv -f "$LIBDIR/.hm.new" "$LIBDIR/$(basename "$v")"
    if have restorecon; then restorecon "$LIBDIR/$(basename "$v")" || true; fi
  done
  rm -rf "$w"; echo "$HM_COMMIT" > "$STATE/hardened_malloc.commit"; changed "built hardened_malloc $HM_TAG"
  hm_wrapper hardened_malloc_preload.sh "$(hm_lib default)"; hm_wrapper hardened_malloc_light_preload.sh "$(hm_lib light)"
}
st_malloc() {
  local scope="${CFG[MALLOC]}" lib mode=0600 u; lib="$(hm_lib "${CFG[MALLOC_VARIANT]}")"
  if [[ "$scope" == off ]]; then
    drop_file /etc/ld.so.preload || true; drop_file "$HM_CONF" || true
    for u in $MALLOC_OPTOUT; do if drop_file "/etc/systemd/system/$u.d/host-hardening-malloc.conf"; then systemctl daemon-reload; fi; done; return 0
  fi
  say "hardened_malloc: scope $scope, variant ${CFG[MALLOC_VARIANT]}"
  if [[ "$scope" == all && "$(hypervisor)" == mixed ]]; then
    die "MALLOC=all does not go with VirtualBox or VMware: their setuid VM processes cannot opt out. Use root."
  fi
  malloc_install
  [[ -e "$lib" ]] || { warn "$lib is missing, hardened_malloc skipped"; return 0; }
  hm_wrapper glibc_malloc_run.sh "$LIBC"
  if ! grep -qs 'vm.max_map_count' "$HM_CONF"; then echo 'vm.max_map_count = 1048576' | put_file "$HM_CONF" 0644 || true; fi
  /usr/lib/systemd/systemd-sysctl "$HM_CONF" || true
  # Prove that it loads before every program depends on it.
  # shellcheck disable=SC2016
  LD_PRELOAD="$lib" /bin/sh -c 'grep -q libhardened_malloc /proc/$$/maps' || die "$lib does not load, nothing was enabled"
  for u in $MALLOC_OPTOUT; do   # these mix allocators and are known to break
    if systemctl cat "$u" >/dev/null 2>&1; then
      printf '[Service]\nEnvironment=LD_PRELOAD=%s\n' "$LIBC" | put_file "/etc/systemd/system/$u.d/host-hardening-malloc.conf" 0644 && systemctl daemon-reload || true
    fi
  done
  if [[ "$scope" == all ]]; then mode=0644; fi
  if echo "$lib" | put_file /etc/ld.so.preload "$mode"; then REBOOT=1; else ok "already as configured"; fi
}

# ================================================================ LKRG
LKRG_SYSCTL=/etc/sysctl.d/01-lkrg.conf
LKRG_MODPROBE=/etc/modprobe.d/lkrg.conf
lkrg_dkms_install() {
  local k w; k="$(uname -r)"
  if dkms status -m lkrg -v "$LKRG_VER" -k "$k" 2>/dev/null | grep installed >/dev/null && modinfo lkrg >/dev/null 2>&1; then
    ok "LKRG $LKRG_VER is already built for $k"
  else
    [[ -e "/lib/modules/$k/build/Makefile" ]] || die "no kernel headers for $k. Update, reboot into the newest kernel, run apply again."
    if [[ ! -d "/usr/src/lkrg-$LKRG_VER" ]]; then
      w="$(mktemp -d)"; fetch_pinned "$LKRG_GIT" "v$LKRG_VER" "$LKRG_COMMIT" "$w/src"
      rm -rf "$w/src/.git"; cp -r "$w/src" "/usr/src/lkrg-$LKRG_VER"; rm -rf "$w"
    fi
    dkms status -m lkrg -v "$LKRG_VER" 2>/dev/null | grep . >/dev/null || dkms add -m lkrg -v "$LKRG_VER"
    dkms build -m lkrg -v "$LKRG_VER" -k "$k" --force || die "LKRG does not build on $k, see /var/lib/dkms/lkrg/$LKRG_VER/build/make.log. Everything before this step is active. Set LKRG=off to continue without it."
    dkms install -m lkrg -v "$LKRG_VER" -k "$k" --force
    changed "built LKRG $LKRG_VER for $k"
  fi
  put_file /etc/systemd/system/lkrg.service 0644 < "/usr/src/lkrg-$LKRG_VER/scripts/bootup/systemd/lkrg.service" && systemctl daemon-reload || true
}
lkrg_values() {  # validate enforce pcfi
  if [[ "$(hypervisor)" == mixed ]]; then
    if [[ "${CFG[LKRG]}" == enforce ]]; then echo "2 1 1"; else echo "2 0 1"; fi
  elif [[ "${CFG[LKRG]}" == enforce ]]; then echo "3 2 2"; else echo "3 0 2"; fi
}
st_lkrg() {
  if [[ "${CFG[LKRG]}" == off ]]; then
    systemctl disable lkrg >/dev/null 2>&1 || true
    if [[ -d /proc/sys/lkrg ]]; then systemctl stop lkrg 2>/dev/null || true; [[ ! -d /proc/sys/lkrg ]] || modprobe -r lkrg; changed "LKRG unloaded"; fi
    systemctl disable --now host-hardening-alert.timer >/dev/null 2>&1 || true
    drop_file "$LKRG_SYSCTL" || true; drop_file "$LKRG_MODPROBE" || true; return 0
  fi
  say "LKRG: ${CFG[LKRG]} mode, $(if [[ "$(hypervisor)" == mixed ]]; then echo 'reduced checks for VirtualBox/VMware'; else echo 'full checks'; fi)"
  lkrg_install
  local v e p opts="" new=0; read -r v e p < <(lkrg_values)
  if [[ "$v" == 2 ]]; then opts+=" kint_validate=2 pcfi_validate=1"; fi
  if [[ "$e" == 0 ]]; then opts+=" kint_enforce=0 pint_enforce=0 pcfi_enforce=0 umh_enforce=0 smep_enforce=0 smap_enforce=0"; elif [[ "$e" == 1 ]]; then opts+=" kint_enforce=1"; fi
  if [[ -n "${CFG[LKRG_LOG_SERVER]}" ]]; then opts+=" net_server_addr=${CFG[LKRG_LOG_SERVER]} net_server_pk=${CFG[LKRG_LOG_KEY]}"; fi
  if {
    echo "# Written by $SELF. Do not edit, change $CONF instead. The two profiles must come first."
    echo "lkrg.profile_validate = $v"
    echo "lkrg.profile_enforce = $e"
    echo "lkrg.pcfi_validate = $p"
    echo "# Must stay 0 on machines that run VMs"
    echo "lkrg.msr_validate = 0"
    echo "lkrg.block_modules = 0"
  } | put_file "$LKRG_SYSCTL" 0644; then new=1; fi
  # The same values at load time, so there is no strict moment before sysctl runs.
  if { echo "# Written by $SELF"; if [[ -n "$opts" ]]; then echo "options lkrg$opts"; fi; } | put_file "$LKRG_MODPROBE" 0600; then
    new=1; if [[ -d /proc/sys/lkrg && -n "${CFG[LKRG_LOG_SERVER]}" ]]; then REBOOT=1; fi
  fi
  if ! systemctl is-enabled --quiet lkrg; then systemctl enable lkrg >/dev/null 2>&1; changed "LKRG starts at boot"; fi
  if [[ -d /proc/sys/lkrg ]]; then
    if [[ $new == 1 ]]; then sysctl -q -p "$LKRG_SYSCTL"; fi
  elif grep -qw nolkrg /proc/cmdline; then warn "this boot used 'nolkrg', LKRG starts at the next normal boot"
  else
    lkrg_secureboot_note
    systemctl reset-failed lkrg 2>/dev/null || true
    systemctl restart lkrg || true    # restart: the unit can still count as active after a manual unload
    if [[ -d /proc/sys/lkrg ]]; then changed "LKRG loaded"; else warn "LKRG did not load. See: journalctl -k -b | grep -i lkrg"; fi
  fi
  st_alert
}
lkrg_secureboot_note() {
  secure_boot_on || return 0
  if [[ -z "$(modinfo -F signer lkrg 2>/dev/null || true)" ]]; then warn "Secure Boot is on and lkrg is unsigned, so it cannot load"; return 0; fi
  if mokutil --test-key "$MOK_CERT" 2>/dev/null | grep -i 'already enrolled' >/dev/null; then ok "Secure Boot: signing key is enrolled"; return 0; fi
  warn "Secure Boot is on. LKRG loads after you enroll the DKMS key once:"
  echo "      sudo mokutil --import $MOK_CERT    then reboot and choose 'Enroll MOK' on the console"
}
st_alert() {  # like the LKRG mail job in RLC Pro Hardened, but as a systemd timer
  {
    echo '#!/bin/bash'
    echo "# Written by $SELF. Reports new LKRG alerts every 5 minutes."
    echo "MAIL_TO='${CFG[ALERT_MAIL]}'"
    cat <<'EOF'
cur=/var/lib/host-hardening/alert.cursor
new="$(journalctl -k --no-pager -o short-iso --cursor-file="$cur" 2>/dev/null | grep -E 'LKRG: (ALERT|FAULT|FATAL)' || true)"
[ -n "$new" ] || exit 0
printf '%s\n' "$new" | logger -p authpriv.alert -t lkrg-alert
if [ -n "$MAIL_TO" ] && command -v mail >/dev/null; then printf '%s\n' "$new" | mail -s "LKRG alert on $(uname -n)" "$MAIL_TO"; fi
EOF
  } | put_file /usr/local/sbin/host-hardening-alert 0700 || true
  local r=0
  printf '[Unit]\nDescription=Report LKRG alerts\n[Service]\nType=oneshot\nExecStart=/usr/local/sbin/host-hardening-alert\n' | put_file /etc/systemd/system/host-hardening-alert.service 0644 && r=1 || true
  printf '[Unit]\nDescription=Report LKRG alerts every 5 minutes\n[Timer]\nOnBootSec=2min\nOnUnitActiveSec=5min\n[Install]\nWantedBy=timers.target\n' | put_file /etc/systemd/system/host-hardening-alert.timer 0644 && r=1 || true
  if [[ $r == 1 ]]; then systemctl daemon-reload; fi
  if ! systemctl is-enabled --quiet host-hardening-alert.timer; then
    if systemctl enable --now host-hardening-alert.timer >/dev/null 2>&1; then changed "alert timer started"; else warn "alert timer could not be started"; fi
  fi
  if [[ -n "${CFG[ALERT_MAIL]}" ]] && ! have mail; then warn "ALERT_MAIL is set, but there is no 'mail' command. Alerts go to the journal only."; fi
}
cmd_lkrg_log() {
  need_root
  local out; out="$(journalctl -k --no-pager --since "14 days ago" 2>/dev/null | grep 'LKRG: ' | grep -Ev 'LKRG: (ALIVE|STATE|DYING)|ovl_dentry_is_whiteout' || true)"
  if [[ -z "$out" ]]; then ok "no LKRG alerts in the last 14 days"
    if ! grep -q '^LKRG="enforce"' "$CONF" 2>/dev/null; then echo "  To enforce: sudo ./$SELF set LKRG=enforce && sudo ./$SELF apply"; fi
  else printf '%s\n' "$out" | tail -60; warn "understand these before you set LKRG=enforce"; fi
}

# ================================================================ apply
summary() {
  local rc=$?; [[ $APPLYING == 1 ]] || return 0
  if [[ $rc != 0 ]]; then say "STOPPED before the end (code $rc): changed=$CHANGED warnings=$WARNED"; echo "  Fix the problem above and run apply again. It continues where it is needed."; return 0; fi
  say "Finished: changed=$CHANGED warnings=$WARNED"
  if [[ $REBOOT == 1 ]]; then echo "  Reboot, then run: sudo ./$SELF verify"; elif [[ $CHANGED -gt 0 ]]; then echo "  Check with: sudo ./$SELF verify"; fi
}
migrate_v1() {  # removes the files of the first, desktop-only version of this script
  local old=/var/lib/desktop-hardening f
  if [[ ! -d "$old" || -e "$STATE/migrated" ]]; then return 0; fi
  for f in /etc/sysctl.d/99-kspp-desktop.conf /etc/modprobe.d/desktop-hardening.conf /etc/modprobe.d/lkrg-desktop.conf \
           /etc/default/grub.d/60-kspp-desktop.cfg /etc/ld.so.preload; do
    if [[ -e "$f" ]]; then rm -f "$f"; changed "removed $f from the earlier version"; fi
  done
  for f in boot-args cmdline.before; do if [[ -e "$old/$f" && ! -e "$STATE/$f" ]]; then cp "$old/$f" "$STATE/$f"; fi; done
  touch "$STATE/migrated"
}
cmd_apply() {
  need_root; load_conf; APPLYING=1; trap summary EXIT; migrate_v1
  say "Applying profile ${CFG[PROFILE]} on $PRETTY"
  st_repos; st_packages; st_mac; st_crypto; st_kernel; st_coredumps; st_suid; st_pam; st_banner; st_ssh
  st_firewall; st_audit; st_updates; st_usbguard; st_malloc; st_lkrg
  if [[ "${CFG[AIDE]}" != 1 ]]; then undo_kind U host-hardening-aide.timer || true; fi
  if [[ "${CFG[AIDE]}" == 1 && ! -e "$AIDE_DB" ]]; then echo; echo "  AIDE has no baseline yet. When the system is finished: sudo ./$SELF baseline"; fi
}

# ================================================================ verify
PASS=0; FAILN=0; WARNN=0
p_ok()   { PASS=$((PASS + 1));   if [[ "${QUIET:-0}" != 1 ]]; then printf '  [PASS] %s\n' "$*"; fi; }
p_fail() { FAILN=$((FAILN + 1)); printf '  [FAIL] %s\n' "$*"; }
p_warn() { WARNN=$((WARNN + 1)); printf '  [WARN] %s\n' "$*"; }
ck()     { local d="$1"; shift; if "$@" >/dev/null 2>&1; then p_ok "$d"; else p_fail "$d"; fi; }
ssh_ports() {   # every SSH port, 22 if sshd cannot tell, nothing without an SSH server
  local p; command -v sshd >/dev/null || return 0
  p="$(sshd -T 2>/dev/null | awk '$1=="port"{print $2}' || true)"; printf '%s\n' "${p:-22}"
}
sshd_is() { sshd -T 2>/dev/null | grep -ix -- "$1" >/dev/null; }
cmd_verify() {
  need_root; load_conf
  local a line k v miss="" bad="" lv le lp x
  say "Verify ${CFG[PROFILE]} on $PRETTY, kernel $(uname -r)"
  verify_mac
  if [[ "${CFG[KERNEL]}" == 1 ]]; then
    for a in $(boot_args); do grep -qwF -- "$a" /proc/cmdline || miss+=" $a"; done
    if [[ -z "$miss" ]]; then p_ok "all boot arguments active"; else p_fail "boot arguments not active (reboot?):$miss"; fi
    while IFS= read -r line; do
      k="${line%% =*}"; v="${line#*= }"; [[ -e "$(key_path "$k")" ]] || continue
      x="$(cat "$(key_path "$k")" 2>/dev/null || true)"; if [[ "$x" != "$v" ]]; then bad+=" $k=$x(want $v)"; fi
    done < <(sysctl_list)
    if [[ -z "$bad" ]]; then p_ok "all sysctl settings active"; else p_fail "sysctl differs:$bad"; fi
    if ! is_vm && [[ "${CFG[PROFILE]}" != vm ]]; then
      if [[ -n "$(ls -A /sys/class/iommu 2>/dev/null)" ]]; then p_ok "IOMMU active"; else p_warn "no active IOMMU, enable VT-d or AMD-Vi in the firmware"; fi
    fi
  fi
  if [[ "${CFG[LKRG]}" != off ]]; then
    read -r lv le lp < <(lkrg_values)
    if [[ -d /proc/sys/lkrg ]]; then
      if [[ "$(cat /proc/sys/lkrg/profile_validate /proc/sys/lkrg/profile_enforce /proc/sys/lkrg/pcfi_validate | tr '\n' ' ')" == "$lv $le $lp " ]]; then p_ok "LKRG loaded, ${CFG[LKRG]} mode"; else p_fail "LKRG is loaded with other values than configured"; fi
      if [[ "${CFG[LKRG]}" == log ]]; then p_warn "LKRG only logs. After some days without alerts: set LKRG=enforce"; fi
    else p_fail "LKRG is not loaded"; fi
  fi
  if [[ "${CFG[MALLOC]}" != off ]]; then
    ck "ld.so.preload points to hardened_malloc" grep -qxF "$(hm_lib "${CFG[MALLOC_VARIANT]}")" /etc/ld.so.preload
    ck "hardened_malloc active in this root shell" grep -q libhardened_malloc /proc/$$/maps
    x="$(stat -c %a /etc/ld.so.preload 2>/dev/null || true)"; if [[ "${CFG[MALLOC]}" == all ]]; then v=644; else v=600; fi
    if [[ "$x" == "$v" ]]; then p_ok "hardened_malloc scope: ${CFG[MALLOC]}"; else p_fail "ld.so.preload mode is $x, want $v"; fi
  fi
  if [[ "${CFG[SSH]}" == 1 && -x /usr/sbin/sshd ]]; then
    mkdir -p /run/sshd
    if ! sshd -T >/dev/null 2>&1; then p_fail "sshd cannot read its configuration, run: sshd -t"
    else
    if sshd_is 'permitrootlogin no'; then p_ok "SSH: no root login"; else p_warn "SSH: root may log in with a key"; fi
    if sshd_is 'passwordauthentication no'; then p_ok "SSH: keys only"; else p_warn "SSH: password login is on"; fi
    if [[ "${CFG[SSH_PQ]}" == 1 ]] && ! fips_on; then
      if sshd -T 2>/dev/null | grep -Ei '^kexalgorithms (mlkem|sntrup)' >/dev/null; then p_ok "SSH: post-quantum key exchange first"; else p_fail "SSH: no post-quantum key exchange"; fi
    fi
    fi
  fi
  verify_distro
  if [[ "${CFG[AUDIT]}" == 1 ]]; then ck "auditd running" systemctl is-active --quiet auditd; fi
  if [[ "${CFG[AIDE]}" == 1 ]]; then if [[ -e "$AIDE_DB" ]]; then p_ok "AIDE baseline exists"; else p_warn "AIDE has no baseline yet"; fi; fi
  if ! getent passwd root >/dev/null; then p_fail "no root account"; fi
  if [[ -n "$(awk -F: '($2 == "") {print $1}' /etc/shadow)" ]]; then p_fail "accounts without a password: $(awk -F: '($2 == "") {print $1}' /etc/shadow | tr '\n' ' ')"; else p_ok "no empty passwords"; fi
  say "pass=$PASS fail=$FAILN warn=$WARNN"
  if [[ $FAILN -gt 0 ]]; then exit 1; fi
}

# ================================================================ CIS and STIG: ansible-lockdown applies, OpenSCAP only audits
LD_HOME=/opt/ansible-lockdown
LD_OUT="$STATE/lockdown"
LD_USER_VARS=/etc/host-hardening-lockdown.yml   # optional, your own variables. They win over the generated ones
LD_PIP="ansible-core==2.18.7 jmespath passlib netaddr"
LD_COLLECTIONS="community.general:10.7.0:207ea056a76703f07d3e6f2dffad2feeb4d5d25a
community.crypto:2.26.0:e58fe63dde2a684ca5803d092c8a34c7a94b6ead
ansible.posix:2.0.0:4c6898ee6ef4e945f72ef3752203ed767a6e0e7f"
ld_put()  { local r; for r in $2; do echo "$r: $1"; done; }   # true|false "names"
ld_kinds() { local k="cis1|cis2"; if [[ -n "${LOCKDOWN[stig]:-}" ]]; then k+="|stig"; fi; echo "$k"; }
lockdown_settings() {  # cis1|cis2|stig   variables for the role, so that it does not undo what this machine needs
  local k=cis p; if [[ "$1" == stig ]]; then k=stig; fi; p="${LD_PREFIX[$k]}"
  echo "# Written by $SELF from $CONF at every run. Put your own changes into $LD_USER_VARS"
  echo "skip_reboot: true"; echo "${p}_disruption_high: false"
  if [[ "$1" == cis1 ]]; then echo "${p}_level_2: false"; fi
  ld_put false "${LD_RULES[$k-always]:-}"
  ld_put true "${LD_RULES[$k-always-on]:-}"
  if [[ "$(hypervisor)" != none || "${CFG[CONTAINERS]}" == 1 ]]; then ld_put true "${LD_RULES[$k-router]}"; fi
  if [[ "${CFG[CONTAINERS]}" == 1 ]]; then ld_put false "${LD_RULES[$k-containers]:-}"; fi
  if [[ "${CFG[USER_NAMESPACES]}" == allow ]]; then ld_put false "${LD_RULES[$k-userns]:-}"; fi
  if [[ "${CFG[PROFILE]}" == desktop ]]; then ld_put false "${LD_RULES[$k-desktop]:-}"; ld_put true "${LD_RULES[$k-desktop-on]:-}"; fi
  if [[ "${CFG[BLOCK_USB_STORAGE]}" != 1 ]]; then ld_put false "${LD_RULES[$k-usb]:-}"; fi
  if [[ "${CFG[BLOCK_BLUETOOTH]}" != 1 ]]; then ld_put false "${LD_RULES[$k-bluetooth]:-}"; fi
  if [[ "${CFG[USBGUARD]}" != 1 ]]; then ld_put false "${LD_RULES[$k-usbguard]:-}"; fi
  if [[ "${CFG[SSH_FORWARDING]}" == yes ]]; then ld_put false "${LD_RULES[$k-tunnel]:-}"; fi
  if [[ "${CFG[CRYPTO_POLICY]:-keep}" != keep ]]; then ld_put false "${LD_RULES[$k-crypto]:-}"; fi
  if [[ "${CFG[AIDE]}" != 1 ]]; then ld_put false "${LD_RULES[$k-aide]:-}"; fi
  if ! admin_has_password; then ld_put false "${LD_RULES[$k-nopasswd]:-}"; fi   # cloud image: removing NOPASSWD would take root away
  if ! fips_on; then ld_put false "${LD_RULES[$k-fips]:-}"; ld_put true "${LD_RULES[$k-fips-skip]:-}"; fi   # one of them locks every account without a FIPS hash
  # This script has its own password check and lockout in PAM. The role would put a second set next to it.
  if [[ $k == cis && ( "${CFG[PASSWDQC]}" == 1 || "${CFG[FAILLOCK]}" == 1 ) ]]; then ld_put false "$(grep -hoE "^${p}_rule_5_3_[0-9_]+" "$LD_ROLE"/defaults/main/main.yml | tr '\n' ' ') ${LD_RULES[$k-authselect]:-}"; fi
  if [[ -n "${LD_RULES[$k-authselect]:-}" ]]; then echo "${p}_authselect_custom_profile_name: cis_rocky"; fi   # the role stops when it finds its own example name
  if ! passwd -S root 2>/dev/null | grep '^root P' >/dev/null; then ld_put false "${LD_RULES[$k-rootpw]:-}"; fi   # a locked root account is fine too, but the role would stop
  if [[ -n "${LD_RULES[$k-allowusers]:-}" && -n "$(admin_users)" ]]; then echo "${LD_RULES[$k-allowusers]}: \"$(admin_users | paste -sd' ')\""; fi
}
lockdown_prepare() {  # cis|stig   everything goes to $LD_HOME, nothing into the system's Python
  local name tag commit py c n t h
  read -r name tag commit <<<"${LOCKDOWN[$1]}"; LD_ROLE="$LD_HOME/$name"
  mkdir -p "$LD_HOME" "$LD_OUT"; ld_python; py="$LD_PY"
  if [[ ! -x "$LD_HOME/venv/bin/ansible-playbook" ]]; then
    say "Ansible, in $LD_HOME/venv"; "$py" -m venv "$LD_HOME/venv"
    # shellcheck disable=SC2086
    "$LD_HOME/venv/bin/pip" -q install $LD_PIP || { rm -rf "$LD_HOME/venv"; die "pip could not install Ansible"; }
    changed "installed Ansible in $LD_HOME/venv"
  fi
  if [[ "$(git -C "$LD_ROLE" rev-parse HEAD 2>/dev/null)" != "$commit" ]]; then rm -rf "$LD_ROLE"; fetch_pinned "https://github.com/ansible-lockdown/$name" "$tag" "$commit" "$LD_ROLE"; fi
  for c in $LD_COLLECTIONS; do
    IFS=: read -r n t h <<<"$c"
    if [[ ! -d "$LD_HOME/collections/ansible_collections/${n/.//}" ]]; then
      rm -rf "$LD_HOME/src-$n"; fetch_pinned "https://github.com/ansible-collections/$n" "$t" "$h" "$LD_HOME/src-$n"
      LC_ALL=C.UTF-8 "$LD_HOME/venv/bin/ansible-galaxy" collection install --no-deps -p "$LD_HOME/collections" "$LD_HOME/src-$n" > "$LD_OUT/galaxy.log" 2>&1 || { tail -3 "$LD_OUT/galaxy.log"; die "could not install the Ansible collection $n"; }
      rm -rf "$LD_HOME/src-$n"
    fi
  done
}
lockdown_run() {  # cis1|cis2|stig ansible-playbook-options...
  local want="$1" a=(); shift
  printf -- '- hosts: localhost\n  connection: local\n  gather_facts: true\n  roles:\n    - role: %s\n' "$LD_ROLE" > "$LD_OUT/site-$want.yml"
  a=(-i "localhost," -e ansible_python_interpreter=/usr/bin/python3 -e "@$LD_OUT/$want.yml"); if [[ -e "$LD_USER_VARS" ]]; then a+=(-e "@$LD_USER_VARS"); fi
  LC_ALL=C.UTF-8 ANSIBLE_COLLECTIONS_PATH="$LD_HOME/collections" ANSIBLE_LOG_PATH="$LD_OUT/$want.log" ANSIBLE_NOCOWS=1 ANSIBLE_LOCALHOST_WARNING=False \
    "$LD_HOME/venv/bin/ansible-playbook" "${a[@]}" "$@" "$LD_OUT/site-$want.yml"
}
cmd_lockdown() {  # plan|audit|apply cis1|cis2|stig [--yes]
  need_root; load_conf
  local what="${1:-}" want="${2:-}" k=cis b rc=0
  [[ "$what" =~ ^(plan|audit|apply)$ && "$want" =~ ^($(ld_kinds))$ ]] || die "usage: lockdown plan|audit|apply $(ld_kinds)"
  if [[ "$want" == stig ]]; then k=stig; fi
  if [[ "$what" == apply ]]; then
    [[ "${3:-}" == --yes ]] || die "this changes the whole system and cannot be undone automatically. Take a snapshot, read the output of 'lockdown plan $want', then add --yes"
    [[ -n "$(admin_users)" ]] || die "create a user in the wheel or sudo group first, benchmarks turn off root login"
  fi
  lockdown_prepare "$k"; lockdown_settings "$want" > "$LD_OUT/$want.yml"
  case "$what" in
    plan)
      say "ansible-lockdown ${LOCKDOWN[$k]%% *}, $want. Nothing is changed."
      grep -v '^#' "$LD_OUT/$want.yml" | sed 's/^/  /'
      lockdown_run "$want" --list-tasks > "$LD_OUT/$want.tasks" 2>&1 || { tail -5 "$LD_OUT/$want.tasks"; die "the role could not be read"; }
      ok "variables:  $LD_OUT/$want.yml"; ok "your own:   $LD_USER_VARS (optional, wins)"; ok "all tasks:  $LD_OUT/$want.tasks";;
    audit)
      say "Audit only. It downloads the role's audit program and rules to /opt and changes no settings."
      lockdown_run "$want" -e audit_only=true -e setup_audit=true -e run_audit=true || rc=$?
      ok "finished with code $rc, log: $LD_OUT/$want.log, results in /opt";;
    apply)
      b="$STATE/etc-before-$want-$(date +%Y%m%d-%H%M%S).tar.gz"; tar -C / -czf "$b" etc; ok "saved /etc to $b"
      lockdown_run "$want" || rc=$?
      ok "finished with code $rc, log: $LD_OUT/$want.log"
      if [[ -x /usr/sbin/sshd ]]; then mkdir -p /run/sshd; sshd -t || warn "sshd configuration is broken now, fix it BEFORE you log out"; fi
      warn "Test a NEW SSH login and sudo now. Then run apply (this script's settings win), reboot, and audit: sudo ./$SELF scap-scan $want";;
  esac
}

# OpenSCAP: an independent look at the result. It reads only.
SCAP_DOD=(
  sysctl_crypto_fips_enabled is_fips_mode_enabled aide_use_fips_hashes configure_crypto_policy crypto_policy_not_overridden
  configure_bind_crypto_policy harden_sshd_ciphers_openssh_conf_crypto_policy harden_sshd_ciphers_opensshserver_conf_crypto_policy
  harden_sshd_macs_openssh_conf_crypto_policy harden_sshd_macs_opensshserver_conf_crypto_policy
)
SCAP_ALWAYS=(
  install_smartcard_packages sssd_enable_smartcards sssd_enable_certmap sssd_enable_user_cert sssd_has_trust_anchor
  sssd_certification_path_trust_anchor sssd_certificate_verification smartcard_pam_enabled smartcard_configure_ca
  smartcard_configure_cert_checking smartcard_configure_crl dconf_gnome_lock_screen_on_smartcard_removal
  rsyslog_remote_loghost systemd_journal_upload_url systemd_journal_upload_server_tls auditd_offload_logs aide_build_database auditd_data_disk_full_action auditd_data_disk_error_action
  auditd_data_disk_full_action_stig auditd_data_disk_error_action_stig auditd_data_retention_admin_space_left_action
  banner_etc_issue banner_etc_issue_net banner_etc_profiled_ssh_confirm dconf_gnome_banner_enabled dconf_gnome_login_banner_text
  sshd_enable_warning_banner sshd_enable_warning_banner_net ensure_redhat_gpgkey_installed installed_OS_is_vendor_supported
  package_fapolicyd_installed service_fapolicyd_enabled fapolicy_default_deny sysctl_net_ipv4_conf_all_rp_filter
  package_ufw_removed package_nftables_installed service_nftables_enabled set_nftables_table set_nftables_base_chain
  set_nftables_loopback_traffic nftables_ensure_default_deny_policy nftables_rules_permanent
)
SCAP_USBGUARD=(package_usbguard_installed service_usbguard_enabled usbguard_generate_policy configure_usbguard_auditbackend)
SCAP_DESKTOP=(
  kernel_module_squashfs_disabled kernel_module_udf_disabled wireless_disable_interfaces xwayland_disabled service_avahi-daemon_disabled
  service_cups_disabled package_cups_removed package_avahi_removed package_rsync_removed package_tuned_removed
  dconf_gnome_disable_automount dconf_gnome_disable_restart_shutdown
)
SCAP_FORWARD=(
  sysctl_net_ipv4_ip_forward sysctl_net_ipv4_conf_all_forwarding sysctl_net_ipv4_conf_default_forwarding
  sysctl_net_ipv6_conf_all_forwarding sysctl_net_ipv6_conf_default_forwarding set_ufw_default_rule
)
SCAP_CONTAINERS=(kernel_module_overlayfs_disabled mount_option_home_noexec)
SCAP_USERNS=(sysctl_user_max_user_namespaces sysctl_user_max_user_namespaces_no_remediation)
SCAP_PWQUALITY=(
  accounts_password_pam_pwquality_enabled accounts_password_pam_pwquality_password_auth accounts_password_pam_pwquality_system_auth
  accounts_password_pam_pwquality_retry package_pam_pwquality_installed accounts_password_pam_minlen accounts_password_pam_minclass
  accounts_password_pam_dcredit accounts_password_pam_dictcheck accounts_password_pam_difok accounts_password_pam_enforce_local
  accounts_password_pam_enforce_root accounts_password_pam_enforcing accounts_password_pam_lcredit accounts_password_pam_ucredit
  accounts_password_pam_ocredit accounts_password_pam_maxclassrepeat accounts_password_pam_maxrepeat accounts_password_pam_maxsequence
  accounts_password_pam_retry
)
scap_skip() {  # follows the configuration, so a locked-down VM skips far less than a desktop
  printf '%s\n' "${SCAP_ALWAYS[@]}"
  fips_on || printf '%s\n' "${SCAP_DOD[@]}"
  if [[ "${CFG[USBGUARD]}" != 1 ]]; then printf '%s\n' "${SCAP_USBGUARD[@]}"; fi
  if [[ "${CFG[PROFILE]}" == desktop ]]; then printf '%s\n' "${SCAP_DESKTOP[@]}"; fi
  if [[ "$(hypervisor)" != none || "${CFG[CONTAINERS]}" == 1 ]]; then printf '%s\n' "${SCAP_FORWARD[@]}"; fi
  if [[ "${CFG[CONTAINERS]}" == 1 ]]; then printf '%s\n' "${SCAP_CONTAINERS[@]}"; fi
  if [[ "${CFG[USER_NAMESPACES]}" == allow ]]; then printf '%s\n' "${SCAP_USERNS[@]}"; fi
  if [[ "${CFG[BLOCK_USB_STORAGE]}" != 1 ]]; then echo kernel_module_usb-storage_disabled; fi
  if [[ "${CFG[BLOCK_BLUETOOTH]}" != 1 ]]; then echo kernel_module_bluetooth_disabled; echo service_bluetooth_disabled; fi
  if [[ "${CFG[SSH_FORWARDING]}" == yes ]]; then echo sshd_disable_forwarding; fi
  if [[ "${CFG[CRYPTO_POLICY]:-keep}" != keep ]]; then echo configure_custom_crypto_policy_cis; fi
  if [[ "${CFG[PASSWDQC]}" == 1 ]]; then printf '%s\n' "${SCAP_PWQUALITY[@]}"; fi
  # Our own lockout is in place. The benchmark's fix would add a second one next to it.
  if [[ "${CFG[FAILLOCK]}" == 1 ]]; then grep -oE 'content_rule_accounts_passwords_pam_faillock_[a-z_]+' "$1" | sed 's/content_rule_//' | sort -u; fi
}
scap_profile() {  # cis1|cis2|stig|cui -> profile id of this distro
  local side=server; if [[ "${CFG[PROFILE]}" == desktop ]]; then side=desktop; fi
  printf '%s' "${SCAP_PROFILE[$side-$1]:-}"
}
cmd_scap_scan() {
  need_root; load_conf
  local want="${1:-cis1}" ds prof id tail out r rc=0 n=0 args=()
  prof="$(scap_profile "$want")"; [[ -n "$prof" ]] || die "usage: scap-scan cis1|cis2${SCAP_PROFILE[server-stig]:+|stig}${SCAP_PROFILE[server-cui]:+|cui}"
  ds="$(scap_datastream)"; id="xccdf_org.ssgproject.content_profile_${prof}_tailored"
  out="$STATE/scap/$want"; mkdir -p "$out"; tail="$out/tailoring.xml"
  oscap info --profiles "$ds" | grep "content_profile_${prof}:" >/dev/null || die "$ds has no profile $prof"
  while IFS= read -r r; do if grep -q "content_rule_${r}\"" "$ds"; then args+=(-u "$r"); n=$((n + 1)); fi; done < <(scap_skip "$ds")
  autotailor "${args[@]}" -p "$id" --title "$prof tailored for ${CFG[PROFILE]}" -o "$tail" "$ds" "$prof"
  say "Scanning with $prof. This changes nothing. $n rules are skipped because of your configuration."
  oscap xccdf eval --tailoring-file "$tail" --profile "$id" --results "$out/results.xml" --report "$out/report.html" "$ds" > "$out/scan.log" 2>&1 || rc=$?
  [[ $rc -eq 0 || $rc -eq 2 ]] || { tail -5 "$out/scan.log"; die "oscap failed with code $rc"; }
  if [[ -e "$out/failed.txt" ]]; then cp "$out/failed.txt" "$out/failed.previous"; fi
  tr -d '\r' < "$out/scan.log" | awk '$1=="Rule"{r=$2} $1=="Result"&&$2=="fail"{sub(/.*content_rule_/,"",r); print r}' | sort > "$out/failed.txt"
  printf '  pass: %s   fail: %s\n' "$(tr -d '\r' < "$out/scan.log" | grep -c '^Result.*[[:space:]]pass$' || true)" "$(wc -l < "$out/failed.txt")"
  if [[ -e "$out/failed.previous" ]]; then
    comm -13 "$out/failed.previous" "$out/failed.txt" | sed 's/^/  drift, now failing: /'
    comm -23 "$out/failed.previous" "$out/failed.txt" | sed 's/^/  fixed since last scan: /'
  fi
  ok "report: $out/report.html"
  ok "failed rules: $out/failed.txt"
  if [[ "$want" != cui && "$want" != stig || -n "${LOCKDOWN[stig]:-}" && "$want" == stig ]]; then echo "  To fix them: sudo ./$SELF lockdown plan $want"; fi
}
# ================================================================ undo
cmd_undo() {
  need_root
  if [[ -e "$CONF" ]]; then load_conf; else CFG=([PROFILE]=server); local k; for k in "${KEYS[@]}"; do CFG[$k]="$(default_of server "$k")"; done; fi
  CFG[LKRG]=off; st_lkrg; unset_boot_args
  local line
  while IFS= read -r -u 3 line; do if [[ -n "$line" ]]; then undo_line "$line"; fi; done 3<<<"$(tac "$MANIFEST")"
  undo_finish; systemctl daemon-reload || true
  if [[ -x /usr/sbin/sshd ]]; then ssh_reload || true; fi
  : > "$MANIFEST"
  ok "settings restored. Packages, repositories, the firewall and ansible-lockdown changes stay. Reboot to finish."
}

# ================================================================ main
usage() { sed -n '2,/^# END HELP/p' "$0" | sed -e '/^# END HELP/d' -e 's/^# \{0,1\}//'; }
main() {
  local c="${1:-help}"; shift || true
  case "$c" in help|-h|--help) usage; return;; esac
  check_os; load_spec
  case "$c" in
    configure) cmd_configure;;        init) cmd_init "$@";;
    set)       cmd_set "$@";;         plan) cmd_plan;;
    apply)     cmd_apply;;            verify) cmd_verify;;
    lkrg-log)  cmd_lkrg_log;;         virt) cmd_virt;;
    baseline)  cmd_baseline;;         fips) cmd_fips "$@";;
    lockdown)  cmd_lockdown "$@";;    scap-scan) cmd_scap_scan "$@";;
    grub-password) cmd_grub_password;; undo) cmd_undo;;
    *) usage; exit 1;;
  esac
}
# ================================================================ Ubuntu 24.04
export DEBIAN_FRONTEND="${DEBIAN_FRONTEND:-noninteractive}"
LIBDIR=/usr/lib/x86_64-linux-gnu
LIBC=/lib/x86_64-linux-gnu/libc.so.6
MOK_CERT=/var/lib/shim-signed/mok/MOK.der
PERF_PARANOID=4      # Ubuntu's own, stricter level. KSPP's 3 would weaken it.
SSH_UNIT=ssh
AIDE_DB=/var/lib/aide/aide.db
HM_CC=gcc-14         # the default GCC 13 is too old for current hardened_malloc
HM_CXX=g++-14
MALLOC_OPTOUT="sssd.service php8.3-fpm.service pcsd.service"
GRUB_FILE=/etc/default/grub.d/99-host-hardening.cfg
SPEC_DISTRO=''
SYSCTL_SKIP='net.ipv4.conf.(all|default).log_martians'   # ufw sets this one itself at every start
SSG_VER=0.1.83
SSG_SHA512=3e21457ece7c922204e30c4f03306b7c6d9db1dd1f616335927f3b366e217f80c7ef96ca143c6683883c7837fa9f9ce96983840c7fc229ad943614468739c5b1
SSG_ZIP="${SSG_ZIP:-}"   # path of an already downloaded release zip
declare -A SCAP_PROFILE=([server-cis1]=cis_level1_server [server-cis2]=cis_level2_server [server-stig]=stig
  [desktop-cis1]=cis_level1_workstation [desktop-cis2]=cis_level2_workstation [desktop-stig]=stig)
# ansible-lockdown: role, release, commit. Below: what to switch off when this machine needs it
declare -A LOCKDOWN=([cis]="UBUNTU24-CIS 2.0.0 976beb8b2d15faee0dcb61c80aa0dfed2634e24e" [stig]="UBUNTU24-STIG 1.6.0 c3176df55eaf3885e9fcdf283a9cf2ae47066e36")
declare -A LD_PREFIX=([cis]=ubtu24cis [stig]=ubtu24stig)
declare -A LD_RULES=(
  [cis-always]="ubtu24cis_rule_1_4_1 ubtu24cis_rule_1_1_1_7"   # GRUB password: see ubuntu2404.md. squashfs: snaps need it
  [cis-router]=ubtu24cis_is_router [cis-aide]=ubtu24cis_config_aide [cis-allowusers]=ubtu24cis_sshd_allow_users
  [cis-containers]="ubtu24cis_rule_1_1_1_6 ubtu24cis_rule_4_1_5"
  # automounting, Xwayland (the rule switches Wayland off), avahi, printing, the graphical login, Wi-Fi, "deny all outgoing" in ufw
  [cis-desktop]="ubtu24cis_rule_1_7_4 ubtu24cis_rule_1_7_7 ubtu24cis_rule_2_1_3 ubtu24cis_rule_2_1_14 ubtu24cis_rule_2_1_23 ubtu24cis_rule_3_1_2 ubtu24cis_rule_4_1_4"
  [cis-desktop-on]=ubtu24cis_desktop_required
  [cis-usb]=ubtu24cis_rule_1_1_1_10 [cis-bluetooth]=ubtu24cis_rule_3_1_3 [cis-tunnel]=ubtu24cis_rule_5_1_8 [cis-nopasswd]=ubtu24cis_rule_5_2_4
  [cis-rootpw]=ubtu24cis_rule_5_4_2_4
  # smart cards, a remote log server, the lockout that only an administrator can end, banners and time servers of the US government,
  # and 600130: with its default value the role creates a user "vagrant" with sudo rights
  [stig-always]="ubtu24stig_100450 ubtu24stig_100900 ubtu24stig_100910 ubtu24stig_102000 ubtu24stig_200610 ubtu24stig_200640 ubtu24stig_200650 ubtu24stig_200660 ubtu24stig_200680 ubtu24stig_600130 ubtu24stig_600160"
  [stig-router]=ubtu24stig_system_is_router [stig-aide]="ubtu24stig_100100 ubtu24stig_100110 ubtu24stig_100120 ubtu24stig_100130 ubtu24stig_909890"
  [stig-desktop]="ubtu24stig_600230 ubtu24stig_200040 ubtu24stig_100800 ubtu24stig_100810"   # Wi-Fi, automounting, installing an SSH server
  [stig-usb]=ubtu24stig_300039 [stig-nopasswd]=ubtu24stig_300020
  # FIPS: also the SSH rules, they would remove the post-quantum key exchange
  [stig-fips]="ubtu24stig_600030 ubtu24stig_400400 ubtu24stig_100820 ubtu24stig_100830 ubtu24stig_100840 ubtu24stig_100850 ubtu24stig_100860"
)
ld_python() {
  apt_need git python3 python3-venv python3-apt; LD_PY=python3
  if [[ "${CFG[PASSWDQC]}" == 1 ]]; then   # passwdqc does this job
    LD_RULES[stig-always]+=" ubtu24stig_300014 ubtu24stig_300016 ubtu24stig_400260 ubtu24stig_400270 ubtu24stig_400280 ubtu24stig_400290 ubtu24stig_400320 ubtu24stig_400330"; fi
}
check_os() {
  # shellcheck disable=SC1091
  . /etc/os-release; PRETTY="$PRETTY_NAME"
  [[ "$ID" == ubuntu && "$VERSION_ID" == 24.04 && "$(uname -m)" == x86_64 ]] || die "this script is for Ubuntu 24.04 on x86_64, this is $PRETTY"
}
migrate_manifest() {  # records of the version from before 26 Dec 2026
  if grep -qxF "F /usr/share/pam-configs/passwdqc" "$MANIFEST"; then sed -i '1i Q passwdqc' "$MANIFEST"; fi
}
APT_FRESH=0
apt_need() {  # installs only what is missing, so a second run changes nothing
  local p miss=(); for p in "$@"; do dpkg-query -W -f='${Status}' "$p" 2>/dev/null | grep 'ok installed' >/dev/null || miss+=("$p"); done
  (( ${#miss[@]} )) || return 0
  if [[ $APT_FRESH == 0 ]]; then apt-get -q update; APT_FRESH=1; fi
  apt-get -q install -y ${APT_EXTRA:-} "${miss[@]}"; changed "installed: ${miss[*]}"
}
st_repos() {
  say "Repositories"
  if apt-cache show gcc-14 >/dev/null 2>&1; then ok "main and universe available"; return 0; fi
  apt-get -q update; APT_FRESH=1
  if ! apt-cache show gcc-14 >/dev/null 2>&1; then apt_need software-properties-common; add-apt-repository -y universe; changed "universe enabled"; fi
}
st_packages() {
  say "Packages"
  apt_need git mokutil apparmor apparmor-utils
  if [[ "${CFG[PROFILE]}" != desktop && "${CFG[SSH]}" == 1 ]]; then apt_need openssh-server; fi
  if [[ "${CFG[FIREWALL]}" == 1 ]]; then apt_need ufw; fi
  if [[ "${CFG[AUDIT]}" == 1 ]]; then apt_need auditd; fi
  if [[ "${CFG[AIDE]}" == 1 ]]; then APT_EXTRA=--no-install-recommends apt_need aide aide-common; fi   # otherwise it pulls in a mail server
  if [[ "${CFG[AUTO_UPDATES]}" == security ]]; then apt_need unattended-upgrades; fi
  if [[ "${CFG[CONTAINERS]}" == 1 ]]; then apt_need podman; fi
  if [[ "${CFG[PASSWDQC]}" == 1 ]]; then
    if ! grep -q pam_passwdqc /etc/pam.d/common-password; then note "Q passwdqc"; fi   # the package switches itself on
    apt_need passwdqc libpam-passwdqc
  fi
  if [[ "${CFG[USBGUARD]}" == 1 ]] && ! have usbguard; then
    # Policy first: the package starts blocking devices as soon as it is installed.
    # rules.conf is missing afterwards, so st_usbguard writes it before the first start.
    ln -sf /dev/null /etc/systemd/system/usbguard.service
    apt_need usbguard; rm -f /etc/systemd/system/usbguard.service; systemctl daemon-reload
    rm -f /etc/usbguard/rules.conf
  fi
}
st_mac() {
  say "AppArmor"
  if [[ "$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null)" == Y ]]; then ok "enabled"; else warn "AppArmor is off. Remove apparmor=0 from the boot arguments."; fi
}
verify_mac() { if [[ "$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null)" == Y ]]; then p_ok "AppArmor enabled"; else p_fail "AppArmor is off"; fi; }
st_crypto() { :; }

set_boot_args() {
  # shellcheck disable=SC2016
  if printf '# Written by %s. Do not edit, change %s instead.\nGRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX %s"\n' "$SELF" "$CONF" "$1" | put_file "$GRUB_FILE" 0644; then
    update-grub; REBOOT=1
  else ok "boot arguments already set"; fi
}
unset_boot_args() { if drop_file "$GRUB_FILE"; then update-grub || true; REBOOT=1; fi; }

suid_list() {
  local f; for f in chage gpasswd newgrp chfn chsh expiry write; do echo "/usr/bin/$f"; done
  if [[ "${CFG[PROFILE]}" != desktop ]]; then echo /usr/bin/mount; echo /usr/bin/umount; echo /usr/sbin/unix_chkpwd; fi
  if [[ "${CFG[USER_NAMESPACES]}" == off ]]; then echo /usr/bin/newuidmap; echo /usr/bin/newgidmap; fi
}
st_suid() {
  local p n=0 now; now="$(if [[ "${CFG[RESTRICT_SUID]}" == 1 ]]; then suid_list; fi)"
  for p in $(names_of S); do grep -qxF -- "$p" <<<"$now" || undo_kind S "$p" || true; done   # restricted earlier, not wanted any more
  [[ "${CFG[RESTRICT_SUID]}" == 1 ]] || return 0
  say "Privileged helper programs"
  for p in $(suid_list); do
    [[ -f "$p" ]] || continue
    if [[ -u "$p" || -g "$p" ]] && ! dpkg-statoverride --list "$p" >/dev/null; then
      echo "S $p $(stat -c '%a %U:%G' "$p")" >> "$MANIFEST"
      dpkg-statoverride --update --add root root 0755 "$p"; changed "$p is not setuid any more"; n=1   # survives package updates
    fi
  done
  if [[ $n == 0 ]]; then ok "already as configured"; fi
}

lockout_off() {
  if ! grep -qxF "F /usr/share/pam-configs/faillock" "$MANIFEST"; then return 0; fi
  pam-auth-update --package --remove faillock faillock_notify || true
  drop_file /usr/share/pam-configs/faillock || true; drop_file /usr/share/pam-configs/faillock_notify || true; drop_file /etc/security/faillock.conf || true
}
st_pam() {
  say "Passwords"
  local new=0
  if [[ "${CFG[PASSWDQC]}" != 1 ]]; then undo_kind Q passwdqc || true; drop_file /usr/share/pam-configs/passwdqc || true; fi
  if [[ "${CFG[FAILLOCK]}" != 1 && -e /usr/share/pam-configs/faillock ]]; then lockout_off; fi
  if [[ "${CFG[PASSWDQC]}" == 1 ]]; then
    if ! grep -q 'config=/etc/passwdqc.conf' /usr/share/pam-configs/passwdqc; then
      sed -E 's|(pam_passwdqc\.so)[[:space:]]*$|\1 config=/etc/passwdqc.conf|' /usr/share/pam-configs/passwdqc | put_file /usr/share/pam-configs/passwdqc 0644 && new=1 || true
    fi
    if ! grep -q pam_passwdqc /etc/pam.d/common-password; then new=1; fi
  fi
  if [[ "${CFG[FAILLOCK]}" == 1 ]]; then
    printf '# Written by %s\ndeny = 5\nunlock_time = 900\nfail_interval = 900\naudit\nsilent\n' "$SELF" | put_file /etc/security/faillock.conf 0644 || true
    printf 'Name: Account lockout, record failures\nDefault: yes\nPriority: 0\nAuth-Type: Primary\nAuth:\n\t[default=die]\tpam_faillock.so authfail\n' | put_file /usr/share/pam-configs/faillock 0644 && new=1 || true
    printf 'Name: Account lockout, check and reset\nDefault: yes\nPriority: 1024\nAuth-Type: Primary\nAuth:\n\trequisite\tpam_faillock.so preauth\nAccount-Type: Primary\nAccount:\n\trequired\tpam_faillock.so\n' | put_file /usr/share/pam-configs/faillock_notify 0644 && new=1 || true
  fi
  if [[ $new == 1 ]]; then
    local on=(); if [[ "${CFG[PASSWDQC]}" == 1 ]]; then on+=(passwdqc); fi; if [[ "${CFG[FAILLOCK]}" == 1 ]]; then on+=(faillock faillock_notify); fi
    pam-auth-update --package --enable "${on[@]}"; changed "PAM: ${on[*]}"
    if [[ "${CFG[FAILLOCK]}" == 1 ]] && ! grep -q 'pam_faillock.so preauth' /etc/pam.d/common-auth; then warn "PAM was changed by hand before. Run: sudo pam-auth-update"; fi
  fi
  # pam_unix ignores login.defs here, it needs the option itself. pam-auth-update keeps such local options.
  local f=/etc/pam.d/common-password want=""
  if [[ "${CFG[PASSWORD_COST]}" != default ]]; then want=" rounds=${CFG[PASSWORD_COST]}"; fi
  if [[ "$(grep -oE ' rounds=[0-9]+' "$f" || true)" != "$want" ]]; then
    sed -E -i "/pam_unix\.so/{s/ rounds=[0-9]+//;s/[[:space:]]*\$/$want/}" "$f"
    grep -qxF 'R rounds' "$MANIFEST" || echo 'R rounds' >> "$MANIFEST"; changed "password hash cost: ${CFG[PASSWORD_COST]}"
  fi
}

st_firewall() {
  [[ "${CFG[FIREWALL]}" == 1 ]] || return 0
  say "Firewall"
  local p
  if ! ufw status | grep '^Status: active' >/dev/null; then
    for p in $(ssh_ports); do ufw limit "$p/tcp" >/dev/null; done   # SSH first
    ufw default deny incoming >/dev/null; ufw default allow outgoing >/dev/null
    ufw --force enable || die "ufw could not start. A self-built kernel may lack a netfilter module: build it again with the current ubuntu2404-kernel.sh, or with MODULES=all"
    changed "ufw enabled, SSH allowed with rate limit"
  else ok "ufw is active"; fi
}
st_updates() {
  local f=/etc/apt/apt.conf.d/52-host-hardening
  if [[ "${CFG[AUTO_UPDATES]}" != security ]]; then drop_file "$f" || true; return 0; fi
  say "Automatic security updates"
  printf '// Written by %s\nAPT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\nUnattended-Upgrade::Automatic-Reboot "false";\n' "$SELF" | put_file "$f" 0644 || ok "already as configured"
}

headers() {
  local meta=linux-headers-generic k; k="$(uname -r)"
  if dpkg -s linux-image-generic-hwe-24.04 >/dev/null 2>&1; then meta=linux-headers-generic-hwe-24.04; fi
  case "$k" in
    *-aws|*-azure|*-gcp|*-oracle|*-kvm) meta="linux-headers-${k##*-}";;
    *-hardened[0-9]*) [[ -e "/lib/modules/$k/build/Makefile" ]] || die "the headers of $k are missing. Run: sudo ./ubuntu2404-kernel.sh install";;
  esac
  if [[ "$k" != *-hardened[0-9]* ]]; then apt_need "linux-headers-$k"; fi
  apt_need "$meta" dkms gcc make gawk libelf-dev openssl shim-signed
}
malloc_install() { apt_need gcc-14 g++-14 make; build_hardened_malloc; }
lkrg_install() {
  headers
  if secure_boot_on && [[ ! -e "$MOK_CERT" ]]; then SHIM_NOTRIGGER=y update-secureboot-policy --new-key || warn "could not create a signing key"; fi
  lkrg_dkms_install
}

cmd_virt() {
  need_root; say "QEMU/KVM"
  apt_need qemu-system-x86 qemu-utils libvirt-daemon-system libvirt-clients virtinst ovmf swtpm swtpm-tools
  if [[ -e "$CONF" ]]; then load_conf; if [[ "${CFG[PROFILE]}" == desktop ]]; then apt_need virt-manager; fi; fi
  virsh -c qemu:///system net-autostart default || warn "no 'default' network"
  virsh -c qemu:///system net-start default 2>/dev/null || true
  virt-host-validate qemu || warn "read the FAIL and WARN lines above"
  warn "Ubuntu adds sudo users to the 'libvirt' group, which equals root. To use password prompts instead:"
  echo "      sudo gpasswd -d ${SUDO_USER:-YOUR_USER} libvirt"
}
cmd_baseline() {
  need_root; APT_EXTRA=--no-install-recommends apt_need aide aide-common; say "AIDE baseline (this takes some minutes)"
  aideinit -y -f; [[ -e "$AIDE_DB" ]] || cp /var/lib/aide/aide.db.new "$AIDE_DB"
  systemctl enable --now dailyaidecheck.timer 2>/dev/null || true
  ok "baseline: $AIDE_DB. Keep a copy on another machine."
}
cmd_grub_password() { die "On Ubuntu this needs manual steps, because the default menu would ask for the password at every boot. See ubuntu2404.md."; }

scap_datastream() {
  local ds="$STATE/ssg-ubuntu2404-ds.xml" zip="$SSG_ZIP" tmp=""
  apt_need openscap-scanner openscap-utils unzip curl >&2
  if [[ ! -s "$ds" ]]; then
    # Ubuntu's own ssg package is too old for 24.04, so use the upstream release.
    if [[ -z "$zip" ]]; then
      tmp="$(mktemp -d)"; zip="$tmp/ssg.zip"
      echo "==> Downloading SCAP Security Guide $SSG_VER (about 200 MB, once)" >&2
      curl -fL --retry 3 -o "$zip" "https://github.com/ComplianceAsCode/content/releases/download/v$SSG_VER/scap-security-guide-$SSG_VER.zip" >&2
    fi
    echo "$SSG_SHA512  $zip" | sha512sum -c - >&2 || die "checksum mismatch for $zip"
    unzip -p "$zip" "scap-security-guide-$SSG_VER/ssg-ubuntu2404-ds.xml" > "$ds"
    [[ -z "$tmp" ]] || rm -rf "$tmp"
  fi
  echo "$ds"
}
verify_distro() {
  local p bad="" v
  if ! is_vm; then
    v=amd64-microcode; if is_intel; then v=intel-microcode; fi
    if dpkg-query -W -f='${Status}' "$v" 2>/dev/null | grep 'ok installed' >/dev/null; then p_ok "CPU microcode: $v"; else p_warn "no $v. Install it, CPU fixes need it: sudo apt install $v"; fi
  fi
  if [[ "${CFG[FIREWALL]}" == 1 ]]; then if ufw status | grep '^Status: active' >/dev/null; then p_ok "ufw active"; else p_fail "ufw is not active"; fi; fi
  if [[ "${CFG[FAILLOCK]}" == 1 ]]; then ck "account lockout in PAM" grep -q 'pam_faillock.so preauth' /etc/pam.d/common-auth; fi
  if [[ "${CFG[PASSWDQC]}" == 1 ]]; then ck "passwdqc in PAM" grep -q pam_passwdqc /etc/pam.d/common-password; fi
  if [[ "${CFG[AUTO_UPDATES]}" == security ]]; then if apt-config dump APT::Periodic::Unattended-Upgrade | grep '"1"' >/dev/null; then p_ok "automatic security updates"; else p_fail "automatic security updates are off"; fi; fi
  if [[ "${CFG[RESTRICT_SUID]}" == 1 ]]; then
    for p in $(suid_list); do if [[ -u "$p" || -g "$p" ]]; then bad+=" $p"; fi; done
    if [[ -z "$bad" ]]; then p_ok "helper programs have no setuid rights"; else p_fail "still setuid:$bad"; fi
  fi
  if [[ "${CFG[LKRG]}" != off ]]; then
    for v in /boot/vmlinuz-*; do [[ -e "$v" ]] || continue; v="${v#/boot/vmlinuz-}"; modinfo -k "$v" lkrg >/dev/null 2>&1 || p_warn "no LKRG module for kernel $v"; done
  fi
}
undo_entry() {  # type a b c
  case "$1" in
    R) sed -E -i 's/ rounds=[0-9]+//' /etc/pam.d/common-password;;
    Q) pam-auth-update --disable "$2" || true;;   # --remove would come back with the next PAM update
    S) dpkg-statoverride --remove "$2" >/dev/null 2>&1 || true; chown "$4" "$2" && chmod "$3" "$2" || true;;
  esac
}
undo_finish() { if [[ -e /etc/pam.d/common-auth ]]; then pam-auth-update --package --remove faillock faillock_notify || true; fi; }
cmd_fips() {
  if fips_on; then ok "FIPS mode is on"; return; fi
  die "FIPS on Ubuntu needs Ubuntu Pro (free for personal use on 5 machines): sudo pro attach, then sudo pro enable fips-updates. It installs a different kernel, so run apply again afterwards."
}

main "$@"
