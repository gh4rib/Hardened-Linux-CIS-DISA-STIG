#!/usr/bin/env bash
# debian13-kernel.sh - a hardened kernel for Debian 13
#
# Source: anthraxx linux-hardened (upstream long-term kernel + hardening patch), built with Debian's own configuration.
# It is installed next to your normal kernel, and the normal kernel stays the default until you say otherwise.
#
#   ./debian13-kernel.sh check                 what is new, what is installed, problems on this machine
#   ./debian13-kernel.sh deps                  install the build tools (uses sudo)
#   ./debian13-kernel.sh build [KEY=VALUE...]  download, check the signature, compile, make packages (no root needed)
#   sudo ./debian13-kernel.sh install          install the packages you built
#   sudo ./debian13-kernel.sh try              start it ONCE at the next reboot, after that the old default is back
#   sudo ./debian13-kernel.sh confirm          run this after a good "try": makes the running kernel the default
#   sudo ./debian13-kernel.sh remove [VERSION] without VERSION it lists what can be removed
#   ./debian13-kernel.sh clean                 delete the build files, keep the packages
#
# Settings for "build":
#   SERIES=6.12   default: 6.12
#   VARIANT=host|vm     host = desktops and servers, with KVM, rootless Podman, sound, WLAN ...
#                       vm = for guests: no KVM, no physical drivers, no namespaces for normal users
#   MODULES=all|local   all = every driver of the distribution (slow, works everywhere)
#                       local = only modules loaded right now plus a common set (fast, for this machine only)
#   USERNS=1|0          user namespaces for normal users: rootless Podman, browsers, Flatpak. host: 1, vm: 0
#   BTF=0|1             type information for bpftrace and similar tools. Needs much more memory and disk
#   JOBS=N              default: all processors
#   BUILD=N             raise it to build the same version again next to the first one
#   TAG=v6.12.123-hardened1   a certain release instead of the newest
#   CONFIG=/path        another base configuration
#   WORK=/path          default: ~/hardened-kernel
#   PROXY=http://127.0.0.1:PORT   also socks5h://...
#
# Secure Boot: this kernel is not signed for it yet. With Secure Boot on, the machine will refuse to start it.

set -Eeuo pipefail
shopt -s inherit_errexit

SELF="$(basename "$0")"
HARDENED=https://github.com/anthraxx/linux-hardened
UPSTREAM=https://github.com/gregkh/linux
KEY_FPR=E240B57E2C4630BA768E2F26FC1B547C8D8172C8   # Levente Polyak (anthraxx)

say()  { printf '\n==> %s\n' "$*"; }
ok()   { printf '  [ok] %s\n' "$*"; }
warn() { printf '  [warn] %s\n' "$*" >&2; }
die()  { printf '  [stop] %s\n' "$*" >&2; exit 3; }
rc=0
trap 'rc=$?; [[ $rc == 3 ]] || printf "  [FAIL] line %s: %s\n" "$LINENO" "$BASH_COMMAND" >&2' ERR   # 3 = die already said why
have() { command -v "$1" >/dev/null 2>&1; }
as_root()   { if [[ $EUID -eq 0 ]]; then "$@"; else sudo "$@"; fi; }
need_root() { [[ $EUID -eq 0 ]] || die "run this one with sudo"; }

declare -A CFG=([SERIES]=6.12 [VARIANT]=host [MODULES]=all [USERNS]="" [BTF]=0 [JOBS]="$(nproc)" [BUILD]=1 [TAG]="" [CONFIG]="" [WORK]="" [PROXY]="${PROXY:-}")
declare -A RE=([SERIES]='6\.12' [VARIANT]='host|vm' [MODULES]='all|local' [USERNS]='0|1' [BTF]='0|1' [JOBS]='[1-9][0-9]*' [BUILD]='[1-9][0-9]*'
  [TAG]='v[0-9]+\.[0-9]+\.[0-9]+-hardened[0-9]+' [CONFIG]='/.+' [WORK]='/[A-Za-z0-9._/+-]+' [PROXY]='(http|https|socks5|socks5h)://.+')
settings() {
  local a k
  for a in "$@"; do
    k="${a%%=*}"
    [[ "$a" == *=* && -v "RE[$k]" ]] || die "unknown setting: $a"
    [[ "${a#*=}" =~ ^(${RE[$k]})$ ]] || die "$k cannot be '${a#*=}'. Allowed: ${RE[$k]//\\/}"
    CFG[$k]="${a#*=}"
  done
  if [[ -z "${CFG[USERNS]}" ]]; then if [[ "${CFG[VARIANT]}" == vm ]]; then CFG[USERNS]=0; else CFG[USERNS]=1; fi; fi
  if [[ -n "${CFG[PROXY]}" ]]; then export http_proxy="${CFG[PROXY]}" https_proxy="${CFG[PROXY]}"; fi
  # with sudo, the packages are still in the home directory of the user who built them
  local home="$HOME"; if [[ $EUID -eq 0 && -n "${SUDO_USER:-}" ]]; then home="$(getent passwd "$SUDO_USER" | cut -d: -f6)"; fi
  WORK="${CFG[WORK]:-$home/hardened-kernel}"; PKG="$WORK/packages"
}

# ================================================================ versions
tags_of() {  # url series pattern
  local out; out="$(git ls-remote --tags --refs "$1" "v$2.*" 2>/dev/null)" || die "cannot reach github.com${CFG[PROXY]:+ through ${CFG[PROXY]}}. Behind a filter? Use PROXY=http://127.0.0.1:PORT"
  sed 's#.*refs/tags/##' <<<"$out" | grep -E "^v${2//./\\.}\.[0-9]+$3$" | sort -V | tail -1 || true
}
newest_hardened() { tags_of "$HARDENED" "$1" '-hardened[0-9]+'; }
newest_upstream() { tags_of "$UPSTREAM" "$1" ''; }

secure_boot() {  # true if it is switched on
  local f; f="$(find /sys/firmware/efi/efivars -name 'SecureBoot-*' 2>/dev/null | head -1)"
  [[ -n "$f" && "$(od -An -t u1 -j4 -N1 "$f" 2>/dev/null | tr -d ' ')" == 1 ]]
}

cmd_check() {
  say "Hardened kernels for $PRETTY"
  local s n h u behind
  for s in $SERIES_ALL; do
    n="$(series_number "$s")"; h="$(newest_hardened "$n")"; u="$(newest_upstream "$n")"
    if [[ -z "$h" ]]; then warn "$s ($n): anthraxx has no release for it"; continue; fi
    behind=$(( ${u##*.} - $(sed -E 's/.*\.([0-9]+)-.*/\1/' <<<"$h") )); if (( behind < 0 )); then behind=0; fi
    if (( behind == 0 )); then ok "SERIES=$s: $h (up to date with kernel.org)"; else ok "SERIES=$s: $h, kernel.org is $behind release(s) ahead ($u). anthraxx usually follows within days"; fi
  done
  say "This machine"
  echo "  running: $(uname -r)"
  echo "  hardened kernels installed: $(installed_hardened | paste -sd' ' | grep . || echo none)"
  if secure_boot; then warn "Secure Boot is ON. This kernel will not start until you turn it off in the firmware or we sign it."; else ok "Secure Boot is off"; fi
  local free dir="$WORK"; while [[ ! -d "$dir" ]]; do dir="$(dirname "$dir")"; done
  free="$(df -Pk "$dir" | awk 'NR==2{print int($4/1048576)}')"
  if (( free < 25 )); then warn "$free GB free in $dir. MODULES=all needs about 25 GB, MODULES=local about 8 GB"; else ok "$free GB free in $dir"; fi
  if [[ "$(findmnt -no FSTYPE / 2>/dev/null)" == zfs ]]; then warn "root is on ZFS. 'install' checks that zfs.ko exists for the new kernel before you reboot."; fi
}

# ================================================================ source
signing_key() { cat <<'KEY'
-----BEGIN PGP PUBLIC KEY BLOCK-----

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
=/HFW
-----END PGP PUBLIC KEY BLOCK-----
KEY
}

verify_tag() {  # the tag must be signed by anthraxx, and must really be the tag we asked for
  local raw home; home="$(mktemp -d)"; chmod 700 "$home"
  signing_key | GNUPGHOME="$home" gpg --batch -q --import 2>/dev/null || die "cannot read the built-in signing key"
  raw="$(GNUPGHOME="$home" git -C "$SRC" -c gpg.program=gpg verify-tag --raw "$TAG" 2>&1 || true)"; rm -rf "$home"
  if ! grep -qE "^\[GNUPG:\] VALIDSIG .* $KEY_FPR\$" <<<"$raw" || grep -qE '^\[GNUPG:\] (BADSIG|ERRSIG|REVKEYSIG)' <<<"$raw"; then
    die "the signature of $TAG is NOT valid. Do not use this source. Delete $SRC and try another network."; fi
  [[ "$(git -C "$SRC" cat-file tag "$TAG" | sed -n '1,/^$/s/^tag //p')" == "$TAG" ]] || die "the signed name inside the tag is not $TAG"
  ok "$TAG is signed by anthraxx ($KEY_FPR)"
}

get_source() {
  local n try; n="$(series_number "${CFG[SERIES]}")"
  TAG="${CFG[TAG]}"
  if [[ -z "$TAG" ]]; then TAG="$(newest_hardened "$n")"; fi
  [[ -n "$TAG" ]] || die "anthraxx has no release for $n"
  [[ "$TAG" == "v$n."* ]] || die "$TAG does not belong to SERIES=${CFG[SERIES]} ($n)"
  SRC="$WORK/src-$TAG"
  say "Source $TAG"
  if [[ ! -d "$SRC/.git" ]]; then mkdir -p "$SRC"; git init -q "$SRC"; fi
  if ! git -C "$SRC" rev-parse -q --verify "refs/tags/$TAG" >/dev/null; then
    for try in 1 2 3 4 5; do
      echo "  downloading about 280 MB (attempt $try)"
      if git -C "$SRC" fetch --depth 1 "$HARDENED" "refs/tags/$TAG:refs/tags/$TAG"; then break; fi
      if [[ $try == 5 ]]; then die "download failed five times. Behind a filter? Add PROXY=http://127.0.0.1:PORT"; fi; sleep 5
    done
  fi
  verify_tag
  git -C "$SRC" -c advice.detachedHead=false checkout -q -f "$TAG"; git -C "$SRC" clean -q -f -d -x
  KV="${TAG#v}-${CFG[VARIANT]}"; if [[ "${CFG[BASE]:-}" == sig ]]; then KV+=".sig"; fi; if [[ "${CFG[BUILD]}" != 1 ]]; then KV+=".${CFG[BUILD]}"; fi
  OUT="$WORK/build-$KV"; mkdir -p "$OUT" "$PKG"
}

# ================================================================ configuration
mk() { make -C "$SRC" O="$OUT" LOCALVERSION= CC="$KCC" "$@"; }   # an empty LOCALVERSION avoids a "+" in the version

# Always on. A/B: the option was renamed. What a series or compiler does not have is reported, not hidden.
HARDEN_ON="SLAB_FREELIST_RANDOM SLAB_FREELIST_HARDENED SLAB_CANARY SLAB_SANITIZE_VERIFY PAGE_SANITIZE_VERIFY RANDOM_KMALLOC_CACHES SLAB_BUCKETS SHUFFLE_PAGE_ALLOCATOR
 INIT_ON_ALLOC_DEFAULT_ON INIT_ON_FREE_DEFAULT_ON HARDENED_USERCOPY FORTIFY_SOURCE BUG_ON_DATA_CORRUPTION LIST_HARDENED SCHED_STACK_END_CHECK VMAP_STACK
 RANDOMIZE_BASE RANDOMIZE_MEMORY RANDOMIZE_KSTACK_OFFSET RANDOMIZE_KSTACK_OFFSET_DEFAULT STACKPROTECTOR STACKPROTECTOR_STRONG ZERO_CALL_USED_REGS KFENCE
 STRICT_DEVMEM IO_STRICT_DEVMEM SECURITY_DMESG_RESTRICT SECURITY_PERF_EVENTS_RESTRICT SECURITY_TIOCSTI_RESTRICT BPF_UNPRIV_DEFAULT_OFF BPF_JIT_ALWAYS_ON
 SECURITY_YAMA SECURITY_LANDLOCK SECURITY_LOCKDOWN_LSM SECURITY_LOCKDOWN_LSM_EARLY SECCOMP SECCOMP_FILTER
 UBSAN UBSAN_BOUNDS INIT_STACK_ALL_ZERO INTEL_IOMMU INTEL_IOMMU_DEFAULT_ON AMD_IOMMU PROC_MEM_FORCE_PTRACE X86_USER_SHADOW_STACK
 CPU_MITIGATIONS MITIGATION_RETPOLINE/RETPOLINE MITIGATION_PAGE_TABLE_ISOLATION/PAGE_TABLE_ISOLATION MITIGATION_SLS/SLS
 MODULE_SIG MODULE_SIG_ALL MODULE_SIG_SHA512 MODULE_SIG_KEY_TYPE_RSA X86_KERNEL_IBT LEGACY_VSYSCALL_NONE RESET_ATTACK_MITIGATION"
# LKRG needs the first four, containers and virtual machines the rest.
NEED_ON="KPROBES KALLSYMS KALLSYMS_ALL JUMP_LABEL MODULES MODULE_UNLOAD USER_NS PID_NS NET_NS CGROUPS CGROUP_BPF MEMCG IKCONFIG"
HARDEN_OFF="SLUB_TINY SLAB_MERGE_DEFAULT LEGACY_TIOCSTI LDISC_AUTOLOAD COMPAT_BRK COMPAT_VDSO X86_X32_ABI DEVKMEM ACPI_CUSTOM_METHOD SECURITY_SELINUX_DISABLE LEGACY_VSYSCALL_XONLY LEGACY_VSYSCALL_EMULATE TCP_SIMULT_CONNECT_DEFAULT_ON
 INIT_STACK_NONE PROC_MEM_ALWAYS_FORCE UBSAN_TRAP UBSAN_SHIFT UBSAN_BOOL UBSAN_ENUM UBSAN_ALIGNMENT UBSAN_DIV_ZERO MODULE_FORCE_LOAD USELIB ACPI_CONFIGFS HWPOISON_INJECT NOTIFIER_ERROR_INJECTION
 MTD_SLRAM MTD_PHRAM PUNIT_ATOM_DEBUG VIDEO_VIVID INPUT_EVBUG MMIOTRACE EFI_TEST PROVIDE_OHCI1394_DMA_INIT TIPC N_GSM IP_DCCP
 MODULE_SIG_FORCE TRIM_UNUSED_KSYMS WERROR DRM_WERROR DRM_I915_WERROR KVM_WERROR OBJTOOL_WERROR GCC_PLUGINS RUST LOCALVERSION_AUTO SYSTEM_REVOCATION_LIST GDB_SCRIPTS KASAN DEBUG_PAGEALLOC"
# VARIANT=vm: hardware that a guest does not have.
VM_OFF="KVM SOUND WIRELESS WLAN CFG80211 BT NFC INFINIBAND MEDIA_SUPPORT FIREWIRE PCMCIA PCCARD PARPORT STAGING IIO USB4 USB_SERIAL USB_PRINTER CAN HAMRADIO ATM MTD TARGET_CORE COMEDI GREYBUS W1
 DRM_I915 DRM_XE DRM_AMDGPU DRM_RADEON DRM_NOUVEAU DRM_GMA500 DRM_MGAG200 DRM_AST INPUT_JOYSTICK INPUT_TABLET INPUT_TOUCHSCREEN SURFACE_PLATFORMS CHROME_PLATFORMS MELLANOX_PLATFORM X86_PLATFORM_DEVICES
 HIBERNATION ACCESSIBILITY MEMSTICK MMC UWB HWMON WATCHDOG_PRETIMEOUT_GOV IP_SCTP RDS TIPC AF_RXRPC"
VM_ON="VIRTIO_PCI VIRTIO_BLK VIRTIO_NET SCSI_VIRTIO VIRTIO_BALLOON VIRTIO_CONSOLE VIRTIO_FS DRM_VIRTIO_GPU HW_RANDOM_VIRTIO VIRTIO_VSOCKETS HYPERVISOR_GUEST PARAVIRT KVM_GUEST IA32_EMULATION_DEFAULT_DISABLED"
# MODULES=local keeps these even when they are not loaded: other disks, USB, containers, virtual machines, firewalls.
KEEP_MODULES="virtio virtio_ring virtio_pci virtio_blk virtio_net virtio_scsi virtio_balloon virtio_console virtio_rng virtio_gpu virtiofs virtio_input vmw_vsock_virtio_transport vsock vsock_loopback
 ext4 jbd2 mbcache xfs btrfs vfat fat exfat isofs udf nls_utf8 nls_iso8859_1 nls_cp437 nls_ascii squashfs overlay fuse cuse loop nfs nfsd nfsv4 cifs autofs4 binfmt_misc configfs efivarfs efi_pstore
 dm_mod dm_crypt dm_thin_pool dm_snapshot dm_mirror dm_integrity dm_verity dm_bufio raid0 raid1 raid10 raid456 md_mod zram
 ahci libahci libata ata_piix ata_generic nvme nvme_core sd_mod sr_mod sg cdrom usb_storage uas xhci_pci xhci_hcd ehci_pci ehci_hcd uhci_hcd usbhid hid hid_generic i2c_hid hid_multitouch
 kvm kvm_intel kvm_amd irqbypass ccp vhost vhost_net vhost_vsock vhost_iotlb tun tap macvlan macvtap ipvlan bridge br_netfilter veth vxlan dummy bonding 8021q wireguard stp llc vfio vfio_pci vfio_iommu_type1
 nf_tables nft_ct nft_nat nft_masq nft_chain_nat nft_compat nft_fib nft_fib_inet nft_fib_ipv4 nft_fib_ipv6 nft_reject nft_reject_inet nft_reject_ipv4 nft_reject_ipv6 nft_limit nft_log nft_redir nft_tproxy nft_socket nft_flow_offload nft_objref nft_quota nft_connlimit nft_hash nft_numgen
 nf_conntrack nf_conntrack_netlink nf_nat nf_nat_tftp nf_conntrack_tftp nf_nat_ftp nf_conntrack_ftp nf_reject_ipv4 nf_reject_ipv6 nf_log_syslog nfnetlink nfnetlink_log nfnetlink_queue ip_set ip_set_hash_ip ip_set_hash_net ip_set_hash_ipport
 x_tables ip_tables ip6_tables iptable_filter iptable_nat iptable_mangle iptable_raw ip6table_filter ip6table_nat ip6table_mangle ip6table_raw ipt_REJECT ip6t_REJECT xt_MASQUERADE xt_conntrack xt_comment xt_addrtype xt_mark xt_multiport xt_LOG xt_limit xt_hl xt_recent xt_state xt_tcpudp xt_nat xt_CHECKSUM xt_set xt_socket xt_owner xt_cgroup xt_CT
 ip6t_rt ip6t_frag ip6t_hbh ip6t_ah ip6t_eui64 ip6t_mh ip6t_ipv6header ip6t_rpfilter ipt_rpfilter ipt_ah xt_physdev xt_pkttype xt_helper xt_connmark xt_length xt_string
 e1000 e1000e vmxnet3 vmw_pvscsi vmwgfx vmw_balloon hv_vmbus hv_netvsc hv_storvsc hv_utils hyperv_drm qxl bochs simpledrm cirrus drm drm_kms_helper snd_hda_intel snd_hda_codec_generic snd_hda_codec_hdmi snd_intel8x0
 tls tcp_bbr sch_fq_codel sch_fq sch_cake sch_ingress cls_u32 cls_bpf act_mirred aesni_intel ghash_clmulni_intel crc32c_intel crc32_pclmul crct10dif_pclmul sha256_ssse3 sha512_ssse3 af_alg algif_hash algif_skcipher rfkill psmouse serio_raw evdev input_leds joydev mousedev uinput pcspkr i2c_piix4 i2c_i801 lpc_ich intel_rapl_msr coretemp"

set_opts() { local o a=(); for o in ${2//\// }; do a+=("$1" "$o"); done; "$SRC/scripts/config" --file "$OUT/.config" "${a[@]}"; }
is_on()    { grep -qE "^CONFIG_(${1//\//|})=[ym]$" "$OUT/.config"; }

configure_kernel() {
  local base o miss=""
  say "Configuration (VARIANT=${CFG[VARIANT]} MODULES=${CFG[MODULES]} USERNS=${CFG[USERNS]})"
  base="${CFG[CONFIG]}"; if [[ -z "$base" ]]; then base="$(base_config)"; fi
  [[ -s "$base" ]] || die "no base configuration: ${base:-none found}"
  if ! grep -qE '^CONFIG_(X86_64|64BIT)=y' "$base"; then die "$base is not an x86_64 kernel configuration"; fi
  # An interrupted build can leave one of these two files behind, and then the kernel refuses to continue.
  [[ -e "$OUT/include/generated/autoconf.h" ]] || rm -f "$OUT/include/config/auto.conf"
  ok "base: $base"; cp "$base" "$OUT/.config"; chmod u+w "$OUT/.config"
  # keys and certificates of the distribution are not in this source
  "$SRC/scripts/config" --file "$OUT/.config" --set-str SYSTEM_TRUSTED_KEYS "" --set-str SYSTEM_REVOCATION_KEYS "" --set-str MODULE_SIG_KEY certs/signing_key.pem \
    --set-str MODULE_SIG_HASH sha512 --set-str LOCALVERSION "-${KV#*-hardened*-}" --set-str BUILD_SALT "$KV"
  # An option that was a module in the base and cannot be one here (HYPERV in newer series) would be dropped, with everything below it. Build it in instead.
  cp "$OUT/.config" "$OUT/base.config"
  mk -s olddefconfig >/dev/null 2>"$OUT/config.log" || { cat "$OUT/config.log" >&2; die "the base configuration cannot be used"; }
  while read -r o; do if [[ "$o" != ANDROID_* ]]; then sed -i "s/^CONFIG_$o=m$/CONFIG_$o=y/" "$OUT/base.config"; fi; done < <(sed -n "s/.*symbol value 'm' invalid for \([A-Z0-9_]*\)$/\1/p" "$OUT/config.log")
  cp "$OUT/base.config" "$OUT/.config"; mk -s olddefconfig >/dev/null 2>&1
  if [[ "${CFG[MODULES]}" == local ]]; then
    [[ -r "${LSMOD_FILE:-/proc/modules}" ]] || die "MODULES=local reads the loaded modules, and this machine shows none. Use MODULES=all"
    { cat "${LSMOD_FILE:-/proc/modules}" | awk 'BEGIN{print "Module Size Used by"} NF{print $1, 1, 0}'; for o in $KEEP_MODULES; do echo "$o 1 0"; done; } > "$OUT/lsmod"
    (set +o pipefail; yes "" | mk -s LSMOD="$OUT/lsmod" localmodconfig >"$OUT/localmod.log" 2>&1) || die "localmodconfig failed, see $OUT/localmod.log"
  fi
  if [[ "${CFG[VARIANT]}" == vm ]]; then set_opts -d "$VM_OFF"; set_opts -e "$VM_ON"; set_opts -d "$(grep -oE '^CONFIG_NET_VENDOR_[A-Z0-9_]+' "$OUT/.config" | sed 's/CONFIG_//' | grep -vE '_(INTEL|AMAZON|GOOGLE|MICROSOFT|AMD|REALTEK)$' | tr '\n' ' ')"; fi
  set_opts -e "$NEED_ON $HARDEN_ON $LSM_ON"; set_opts -d "$HARDEN_OFF"
  if [[ "${CFG[USERNS]}" == 1 ]]; then set_opts -e "USER_NS_UNPRIVILEGED OVERLAY_FS_UNPRIVILEGED"; else set_opts -d "USER_NS_UNPRIVILEGED OVERLAY_FS_UNPRIVILEGED"; fi
  if [[ "${CFG[BTF]}" == 1 ]]; then have pahole || die "BTF=1 needs pahole. Run: ./$SELF deps BTF=1"; set_opts -e "DEBUG_INFO_DWARF_TOOLCHAIN_DEFAULT DEBUG_INFO_BTF DEBUG_INFO_BTF_MODULES"; set_opts -d "DEBUG_INFO_NONE DEBUG_INFO_REDUCED DEBUG_INFO_SPLIT"
  else set_opts -d "DEBUG_INFO DEBUG_INFO_BTF DEBUG_INFO_BTF_MODULES DEBUG_INFO_DWARF_TOOLCHAIN_DEFAULT DEBUG_INFO_DWARF4 DEBUG_INFO_DWARF5"; set_opts -e DEBUG_INFO_NONE; fi
  mk -s olddefconfig >/dev/null

  # Nothing below may be missing silently.
  local must="$NEED_ON $LSM_ON SLAB_CANARY SLAB_FREELIST_HARDENED INIT_ON_ALLOC_DEFAULT_ON HARDENED_USERCOPY STACKPROTECTOR_STRONG MODULE_SIG OVERLAY_FS NF_TABLES HYPERV CPU_MITIGATIONS MITIGATION_RETPOLINE/RETPOLINE MITIGATION_PAGE_TABLE_ISOLATION/PAGE_TABLE_ISOLATION"
  if [[ "${CFG[USERNS]}" == 1 ]]; then must+=" USER_NS_UNPRIVILEGED OVERLAY_FS_UNPRIVILEGED"; fi
  if [[ "${CFG[VARIANT]}" == host ]]; then must+=" KVM KVM_INTEL KVM_AMD"; else must+=" VIRTIO_PCI VIRTIO_BLK VIRTIO_NET"; fi
  if [[ "${CFG[BTF]}" == 1 ]]; then must+=" DEBUG_INFO_BTF"; fi
  for o in $must; do is_on "$o" || miss+=" $o"; done
  [[ -z "$miss" ]] || die "these important options could not be switched on:$miss"
  for o in $HARDEN_ON; do is_on "$o" || miss+=" $o"; done
  [[ -z "$miss" ]] || echo "  not in this series or not with this compiler:$miss"
  [[ "$(mk -s kernelrelease)" == "$KV" ]] || die "the version would be $(mk -s kernelrelease), expected $KV"
  ok "$KV: $(grep -c '=y$' "$OUT/.config") built in, $(grep -c '=m$' "$OUT/.config") modules"
}

# ================================================================ build
long_run() {  # log command...   shows progress, and the errors if it fails
  local log="$1" pid t0=$SECONDS; shift
  "$@" > "$log" 2>&1 & pid=$!
  # shellcheck disable=SC2064
  trap "kill $pid 2>/dev/null; exit 130" INT TERM
  while kill -0 $pid 2>/dev/null; do
    sleep 5
    if (( (SECONDS - t0) % 60 < 5 )); then printf '  %3d min, %s files compiled\n' $(( (SECONDS - t0) / 60 )) "$(grep -cE '^ +CC ' "$log" || true)"; fi
  done
  trap - INT TERM
  if ! wait $pid; then
    grep -nE 'error:|Error [0-9]|No space left|Killed|undefined!' "$log" | head -12 >&2 || true
    if grep -qE 'No space left' "$log" || (( $(df -Pk "$OUT" | awk 'NR==2{print $4}') < 1048576 )); then die "the disk is full. Use another WORK=/path"; fi
    if grep -qE 'Killed' "$log"; then die "out of memory. Try JOBS=2"; fi
    die "the build failed, the whole log is in $log"
  fi
}

cmd_build() {
  have git && have gpg && have gcc && have make && have flex && have bison || die "build tools are missing. Run: ./$SELF deps"
  KCC=gcc; if have ccache; then KCC="ccache gcc"; ok "using ccache, the next build will be faster"; fi
  get_source; configure_kernel
  say "Compiling with $(gcc -dumpfullversion) and ${CFG[JOBS]} jobs. With MODULES=all this can take hours."
  make_packages
  say "Finished"
  package_files | sed 's/^/  /'
  echo "  Next: sudo ./$SELF install"
}

# ================================================================ install, try, confirm, remove
choose_built() {  # newest build in $PKG, or the version given
  local want="${1:-}"
  if [[ -z "$want" ]]; then want="$(find "$PKG" -name '*.kv' -printf '%T@ %f\n' 2>/dev/null | sort -n | tail -1 | sed 's/^[^ ]* //; s/\.kv$//' || true)"; fi
  [[ -n "$want" && -e "$PKG/$want.kv" ]] || die "nothing built yet in $PKG. Run first, without sudo: ./$SELF build"
  KV="$want"
}

inspect_installed() {  # finds problems before the reboot, not after it
  local m miss="" fs
  [[ -s "/lib/modules/$KV/modules.dep" ]] || die "/lib/modules/$KV is incomplete"
  # shellcheck disable=SC2012
  if ! ls /boot/init*"$KV"* >/dev/null 2>&1; then warn "there is no initramfs for $KV in /boot. Do not reboot into it before that is fixed."; PROBLEM=1
  else ok "initramfs: $(ls /boot/init*"$KV"* | head -1)"; fi
  fs="$(findmnt -no FSTYPE / 2>/dev/null || true)"
  if [[ -n "$fs" && "$fs" != overlay && "$fs" != tmpfs && "$fs" != rootfs ]] && ! modinfo -k "$KV" "$fs" >/dev/null 2>&1; then
    warn "your root file system is $fs, and $KV has no $fs module. It would NOT start."; PROBLEM=1
  elif [[ -n "$fs" ]]; then ok "root file system ($fs) is supported"; fi
  [[ -r /proc/modules ]] || return 0   # the running kernel has everything built in
  while read -r m _; do modinfo -k "$KV" "$m" >/dev/null 2>&1 || miss+=" $m"; done < /proc/modules
  if [[ -n "$miss" ]]; then warn "loaded now, but not in the new kernel:$miss"; echo "        Modules from DKMS (zfs, nvidia, vboxdrv, lkrg) must support ${KV%%-*}. Update them if they matter to you."
  else ok "every module that is loaded now exists in the new kernel"; fi
}

cmd_install() {
  need_root; PROBLEM=0; choose_built "${1:-}"
  [[ "$(uname -r)" != "$KV" ]] || die "$KV is running right now. Build it again with BUILD=2, that installs next to it."
  say "Installing $KV"
  install_packages
  if have dkms; then dkms autoinstall -k "$KV" || warn "DKMS could not build every module for $KV. See: dkms status"; fi
  finish_boot_files
  say "Check"; inspect_installed
  if secure_boot; then warn "Secure Boot is ON: turn it off in the firmware before you try this kernel."; PROBLEM=1; fi
  echo "  Your current kernel $(uname -r) stays the default."
  if [[ $PROBLEM == 0 ]]; then echo "  Next: sudo ./$SELF try    then: sudo reboot"; else echo "  Fix the warnings above first."; fi
}

cmd_try() {
  need_root; PROBLEM=0; choose_built "${1:-}"; [[ -d "/lib/modules/$KV" ]] || die "$KV is not installed. Run: sudo ./$SELF install"
  say "Next start only: $KV"
  if secure_boot; then die "Secure Boot is on, the firmware or shim would refuse this kernel"; fi
  inspect_installed; [[ $PROBLEM == 0 ]] || die "not set, because of the problems above"
  boot_once
}

cmd_confirm() {
  need_root; KV="$(uname -r)"; [[ "$KV" == *-hardened[0-9]* ]] || die "the running kernel is $KV, not a hardened one. Run 'try' and reboot first."
  say "Default kernel: $KV"; make_default "$KV" || die "the default was not changed"; ok "$KV is the default now. Your distribution's kernel stays in the boot menu."
  echo "  If you use the host hardening script, run its 'apply' once more: some settings depend on the kernel version."
}

cmd_remove() {
  if [[ -z "${1:-}" ]]; then say "Installed"; installed_hardened | sed 's/^/  /' | grep . || echo "  none"; echo "  sudo ./$SELF remove VERSION"; return 0; fi
  need_root; [[ "$1" == *-hardened[0-9]* ]] || die "$1 is not a hardened kernel"
  installed_hardened | grep -xF "$1" >/dev/null || die "$1 is not installed"
  [[ "$(uname -r)" != "$1" ]] || die "$1 is running. Start your distribution's kernel first."
  say "Removing $1"; remove_packages "$1"
  if make_default "$(uname -r)"; then ok "removed. The default is the kernel that runs now: $(uname -r)"; else ok "removed"; fi
}

cmd_clean() { say "Cleaning"; rm -rf -- "${WORK:?}"/src-v* "${WORK:?}"/build-*; ok "source and build files deleted, packages are still in $PKG"; }

main() {
  local cmd="${1:-help}"; shift || true
  case "$cmd" in
    help|-h|--help) sed -n '2,/^$/s/^# \{0,1\}//p' "$0"; return 0;;
  esac
  check_os
  case "$cmd" in
    build|deps)            settings "$@"; "cmd_$cmd";;
    check|clean)           settings "$@"; "cmd_$cmd";;
    install|try|remove)    local v="" a=(); local x; for x in "$@"; do if [[ "$x" == *=* ]]; then a+=("$x"); else v="$x"; fi; done; settings ${a[@]+"${a[@]}"}; "cmd_$cmd" "$v";;
    confirm)               settings "$@"; cmd_confirm;;
    *) die "unknown command '$cmd'. See: ./$SELF help";;
  esac
}

# ================================================================ Debian
LSM_ON="SECURITY_APPARMOR"
cmd_deps() {
  local p="build-essential bc bison flex libssl-dev libelf-dev libdw-dev rsync cpio kmod debhelper python3 perl git gnupg xz-utils zstd ca-certificates"
  if [[ "${CFG[BTF]}" == 1 ]]; then p+=" dwarves"; fi
  say "Build tools"; as_root apt-get -q update
  # shellcheck disable=SC2086
  as_root env DEBIAN_FRONTEND=noninteractive apt-get -y -q install $p
  ok "ready. Optional, makes later builds faster: sudo apt install ccache"
}
installed_hardened() { dpkg-query -W -f '${db:Status-Status} ${Package}\n' 'linux-image-*-hardened*' 2>/dev/null | sed -n 's/^installed linux-image-//p' || true; }

make_packages() {
  local DEBVER="${KV%%-*}-${CFG[BUILD]}"
  rm -f "$WORK"/linux-*_"$DEBVER"_*.deb "$WORK"/linux-*_"$DEBVER"_*.changes "$WORK"/linux-*_"$DEBVER"_*.buildinfo 2>/dev/null || true
  long_run "$OUT/build.log" mk -j"${CFG[JOBS]}" KDEB_PKGVERSION="$DEBVER" bindeb-pkg
  # linux-libc-dev would replace the one of the distribution, so it is not kept.
  rm -f "$WORK"/linux-libc-dev_"$DEBVER"_*.deb "$WORK"/linux-*_"$DEBVER"_*.changes "$WORK"/linux-*_"$DEBVER"_*.buildinfo
  mv -f "$WORK/linux-image-${KV}_${DEBVER}_amd64.deb" "$WORK/linux-headers-${KV}_${DEBVER}_amd64.deb" "$PKG/"
  touch "$PKG/$KV.kv"
}
package_files() { ls "$PKG"/linux-{image,headers}-"${KV}"_*.deb; }
install_packages() {
  # headers first, so that DKMS can build when the kernel package runs its scripts
  # shellcheck disable=SC2046
  dpkg -i $(ls "$PKG"/linux-headers-"${KV}"_*.deb) $(ls "$PKG"/linux-image-"${KV}"_*.deb)
}
remove_packages() { env DEBIAN_FRONTEND=noninteractive apt-get -y -q purge "linux-image-$1" "linux-headers-$1"; rm -rf "/lib/modules/$1"; if have update-grub; then update-grub; fi; }

GRUB_CFG=/boot/grub/grub.cfg
grub_entry() {  # id of the menu entry of one kernel
  local sub ent; sub="$(grep -oE "gnulinux-advanced-[^' ]+" "$GRUB_CFG" | head -1 || true)"; ent="$(grep -oE "gnulinux-$1-advanced-[^' ]+" "$GRUB_CFG" | head -1 || true)"
  if [[ -n "$sub" && -n "$ent" ]]; then echo "$sub>$ent"; fi
}
use_saved_default() {  # GRUB would start the highest version number, and that could be the new kernel
  local f=/etc/default/grub.d/98-hardened-kernel.cfg
  mkdir -p /etc/default/grub.d; echo '# Written by the hardened kernel script: start the kernel that was chosen, not the newest number' > "$f"; echo 'GRUB_DEFAULT=saved' >> "$f"
  update-grub
}
finish_boot_files() {
  if [[ "$(findmnt -no FSTYPE / 2>/dev/null)" == zfs ]] || [[ ! -e "/boot/initrd.img-$KV" ]]; then update-initramfs -c -k "$KV" 2>/dev/null || update-initramfs -u -k "$KV"; fi
  if ! have update-grub || [[ ! -d /boot/grub ]]; then warn "no GRUB found. Other boot menus (ZFSBootMenu, systemd-boot) may start the highest version number by themselves."; return 0; fi
  use_saved_default; make_default "$(uname -r)" || PROBLEM=1
}
make_default() {
  local e; have grub-set-default || { warn "no GRUB: choose the default in your own boot menu"; return 1; }
  e="$(grub_entry "$1")"; if [[ -z "$e" ]]; then warn "no GRUB entry for $1"; return 1; fi
  grub-set-default "$e"
}
boot_once() {
  local e; have grub-reboot && [[ -e "$GRUB_CFG" ]] || die "no GRUB found. Choose $KV by hand in your boot menu."
  case "$(findmnt -no FSTYPE -T /boot/grub 2>/dev/null || true)" in zfs|btrfs) die "GRUB cannot write to this /boot, so 'once' would become 'always'. Choose $KV by hand in the boot menu.";; esac
  if [[ "$(findmnt -no SOURCE -T /boot/grub 2>/dev/null || true)" == /dev/mapper/* ]]; then warn "/boot is on LVM or encrypted: GRUB may not be able to forget the choice after one start."; fi
  e="$(grub_entry "$KV")"; [[ -n "$e" ]] || die "no GRUB entry for $KV. Run: sudo update-grub"
  grub-reboot "$e"; ok "set. If it hangs, switch the machine off and on: your normal kernel starts again."
  echo "  Next: sudo reboot    and if all is well: sudo ./$SELF confirm"
}

# ================================================================ Debian 13
SERIES_ALL="6.12"
series_number() { echo "$1"; }
base_config() {  # newest installed kernel of Debian itself
  local f; f="$(find /boot -maxdepth 1 -name 'config-*+deb*-amd64' | grep -vE 'rt-amd64|cloud-amd64|hardened' | sort -V | tail -1 || true)"
  if [[ -z "$f" ]]; then f="$(find /boot -maxdepth 1 -name 'config-*-amd64' | grep -v hardened | sort -V | tail -1 || true)"; fi
  [[ -n "$f" ]] || die "no configuration of a Debian kernel in /boot. Give one with CONFIG=/path"
  echo "$f"
}
check_os() { . /etc/os-release; PRETTY="$PRETTY_NAME"; [[ "$ID" == debian && "$VERSION_ID" == 13* ]] || die "this script is for Debian 13, you have $PRETTY_NAME"; [[ "$(uname -m)" == x86_64 ]] || die "x86_64 only"; }

main "$@"
