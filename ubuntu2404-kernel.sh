#!/usr/bin/env bash
# ubuntu2404-kernel.sh - a hardened kernel for Ubuntu 24.04
#
# Source: Ubuntu's own 6.8 kernel + the hardening patch of anthraxx linux-hardened, built with Ubuntu's own configuration.
# It is installed next to your normal kernel, and the normal kernel stays the default until you say otherwise.
#
#   ./ubuntu2404-kernel.sh check                 what is new, what is installed, problems on this machine
#   ./ubuntu2404-kernel.sh deps                  install the build tools (uses sudo)
#   ./ubuntu2404-kernel.sh build [KEY=VALUE...]  download, check the signature, compile, make packages (no root needed)
#   sudo ./ubuntu2404-kernel.sh install          install the packages you built
#   sudo ./ubuntu2404-kernel.sh try              start it ONCE at the next reboot, after that the old default is back
#   sudo ./ubuntu2404-kernel.sh confirm          run this after a good "try": makes the running kernel the default
#   sudo ./ubuntu2404-kernel.sh remove [VERSION] without VERSION it lists what can be removed
#   ./ubuntu2404-kernel.sh clean                 delete the build files, keep the packages
#
# Settings for "build":
#   SERIES=6.8|6.6|6.12   default: 6.8
#                       6.8 = Ubuntu's own kernel source with its security updates + anthraxx's patch for 6.8.12
#                       6.6 = the closest long-term kernel, 6.12 = a newer one. Use these if 6.8 does not work for you
#   UBUNTU=6.8.0-163.163   a certain version of Ubuntu's source instead of the newest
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

declare -A CFG=([SERIES]=6.8 [VARIANT]=host [MODULES]=all [USERNS]="" [BTF]=0 [JOBS]="$(nproc)" [BUILD]=1 [TAG]="" [CONFIG]="" [WORK]="" [PROXY]="${PROXY:-}")
declare -A RE=([SERIES]='6\.8|6\.6|6\.12' [VARIANT]='host|vm' [MODULES]='all|local' [USERNS]='0|1' [BTF]='0|1' [JOBS]='[1-9][0-9]*' [BUILD]='[1-9][0-9]*'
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
    if [[ "$s" == 6.8 ]]; then check_ubuntu; continue; fi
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

mQINBE64OEUBEADPS1v+zoCdKA6zyfUtVIaBoIwMhCibqurXi30tVoC9LgM6W1ve
HwPFukWq7DAS0mZUPE3mSV63JFLaTy0bY/6GO1D4wLdWZx4ppH7XKNCvKCbsi70k
UozFykNVf+83WEskuF1oYzXlF3aB5suz2IWJl7ey1EXgIpehwQaTJUA5JIWYFp9A
566LRNJefYMzUR33xc4dRKj6Etg0xdLVq7/vZoo8HpLCBGNWiP0AKqFWEwTg0xQL
7nsJA5tfJJdwAJvrzjpFsvb63PKG6waAtdHhON4q7E2Udak9fz2tRjxA5l9l2zXk
aqsysUzkxPhNjwMENoQ04KZg4aT+ZhhBzTowSWLp3KV2uaZ66kdPUO3s+/1bPp5/
N/IlykaUwyL773iYOZ5dOY/9hIuX/zssihcrGEMW6yIyZR5uKhzYdaM9ExTXP637
UccgNS9/pskPGPx/xK23NDCfeHzL9YHS5KokA2wb/b9hqpwvLaeblbMl2pt79F1R
ac+rZlrRyX3NvlTQP4hqM9Ei2YBAU7QFDJEjH8pVIceL7grxi1Ju1iD5QiSK+je5
Jj5EAikfwSeAttSzsqNvaXJHfABrv5mkkVt1z3icP3HIHTYnG+uj+t8kvW+o9/1i
pD6e6LUh4w5v1aY9kaK/M3+eBH59yNYI99crPUKUBVfW4gv4DBUJAQTWRQARAQAB
iQJ+BB8BCgByBYJli1G3CRD8G1R8jYFyyEcUAAAAAAAeACBzYWx0QG5vdGF0aW9u
cy5zZXF1b2lhLXBncC5vcmfP5tKnKlxi3pW1gbnr3umelFl7xo2SzPFkeMdQ85yA
9wKbAxYhBOJAtX4sRjC6do4vJvwbVHyNgXLIAADGNQ//Vt0zMvBzPT8rbHitkyae
rUIrV8mbJ6yBIyJPavp41eytRNfyjzSOAYda8xxeDZyHOSHT3Az7u3ELxrnLRlJ1
eBaTz+hzUMnln5xO+UzI/khjnQoaV1GgD1nuG7nwRSXRmT6Ii3m2h21NTw0Yii0E
zAa1H6pxC2wkQy6XVd9AH7AIcH48AQ4meHPswG7CtAOUNGJEdzD6qsNrZDNeIfUW
8Czq7gKKfmwEyTLsh2ZthTVJjCFVfCNmi5h6OLEoOqIsGUJto0Tf7SsuPBNdtSLl
TzDU2ehVXYe76gt50AHM9al9EOU7l/25x5bLSLtG6ZUpU5yMj4q2IiCkcuXclFEp
bhDPxE9v5+tzmMPpjaMtzzcnBiSjAI1oDprog3LEmD3uWCcEB+X7zkez4g5ixJPZ
frZFSOEUgb6uX4Hx6aqTNr4/UfrRW1mCPHbof1MGNQHrgRfN/sQuf13IoQSXsPJz
sRt/JdHJZujD2mc+nZz2gST6thx8/O6mqs75ceexPY/fG2fevV9ClfQq7/4kHxUU
qWORz2HdBrbreURXFiHzJ90mSVHf37lIzFd5CY86/C3v82R0Ugk0GEaXbliAaJ9U
2g2vuyzoGNdkOfktlYutvzQkBw+6dO2/OMC/KT6syLHyL07UgbFk1J4hLIa8k4jO
3gzw7Xzxo6UJYZk/JnAhwmG0J0xldmVudGUgUG9seWFrIDxhbnRocmF4eEBhcmNo
bGludXgub3JnPokCVAQTAQoAPgIbAwIeAQIXgAULCQgHAwUVCgkICwUWAgMBABYh
BOJAtX4sRjC6do4vJvwbVHyNgXLIBQJpFNrDBQkeX6LlAAoJEPwbVHyNgXLISZwQ
AKGFQPuq4C2MvosOWDwVx2hNq/6GKebixlrKNn5rJ3N89rOu7a5rJD7EXDVGNAx7
AYYaxnWNUIuXrpTsqWLu0YHWJVkiK/IMW+VgCZ/KRTFv1liwP8GooRIrCWiJoWxW
ZsAYKZDYPNecq7BPswC9NScyE3UhJihfIiMpDfTuielsh6DVZAb8Y6OocBXjuKvH
2K3mmGv8GEqRaCXkxaD95KBU1XIC5oxjB4hNdlnRSICF5uoPqQlcHXxwYb1mNF0I
e8vSXxmc2j69IWw/dFLxSsYAPxwZSXz14XRv6p9AwEMSfNvpZR5LkRJcbiTpdN5Q
2aEJitwCHc0SlrraPijO9ChzCUf8Q6YB78dr2IjFdIz+hPbHqg0m2XnAI82P6cVO
YGPg8ldDewVJlhQkfAP9HLXuju8+lZuh4Pnr20ULUDkYAnFcMgt6ljHr09XWtyWu
D6fKnRrKijgKyRH1PcqOO2zQpx64q29aDKvWpbYSEkCuGKFfePiALI1J9qOaVOBv
bvofMEL/AzxRfaGkFT0z9Cf+xo1yOo7D/W2TqdzI/91KRgmhnw1mIqsgzZgpPI9F
VPkFQH2f2kVk4Gimdap0SOfnODE8AqdttPiWrslENJmI6o8wO54LkEan93sNlHha
w/OI7VsxZ+rioYx6trABWTtDiAYdwcl8btcD1C1ERE2j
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

get_source_lts() {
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
  local p="build-essential bc bison flex libssl-dev libelf-dev libdw-dev rsync cpio kmod debhelper python3 perl git gnupg xz-utils zstd ca-certificates patch curl bzip2"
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

# ================================================================ Ubuntu 24.04
# SERIES=6.8 is Ubuntu's own kernel source, with all of Ubuntu's security updates, plus anthraxx's patch for 6.8.12.
# anthraxx does not update that patch any more (last: June 2024), Ubuntu does update its 6.8. The fixes come from Ubuntu, the hardening from the patch.
# 6.6 and 6.12 are long-term kernels of kernel.org. anthraxx updates the patch for these himself.
SERIES_ALL="6.8 6.6 6.12"
UB_TAG=v6.8.12-hardened1
UB_PATCH_SHA256=56176e7d661e02943ba046180bc60ecd39976bd9aa09f546e1c69315bd491bbb
VM_OFF+=" UBUNTU_ODM_DRIVERS"   # drivers for single PC models
CFG[UBUNTU]=""; RE[UBUNTU]='6\.8\.0-[0-9]+\.[0-9]+'
series_number() { echo "$1"; }
check_os() { . /etc/os-release; PRETTY="$PRETTY_NAME"; [[ "$ID" == ubuntu && "$VERSION_ID" == 24.04 ]] || die "this script is for Ubuntu 24.04, you have $PRETTY_NAME"; [[ "$(uname -m)" == x86_64 ]] || die "x86_64 only"; }

ubuntu_newest() { apt-cache madison linux-source-6.8.0 2>/dev/null | awk '{print $3}' | sort -V | tail -1; }
apt_get_file() {  # directory package=version    apt checks the signature of the package lists and the checksum of the file
  mkdir -p "$1"; (cd "$1" && apt-get -q download "$2" 2>&1 | { grep -vE 'unsandboxed' || true; }) >&2
}

check_ubuntu() {
  local n; n="$(ubuntu_newest)"
  if [[ -z "$n" ]]; then warn "SERIES=6.8: apt does not know linux-source-6.8.0. Run: sudo apt update"; return 0; fi
  ok "SERIES=6.8: Ubuntu's source $n (as of your last 'apt update') + $UB_TAG"
  if installed_hardened | grep -qE '^6\.8\.' && ! installed_hardened | grep -qE "^6\.8\.[0-9]+-$(sed -E 's/.*-([0-9]+)\..*/\1/' <<<"$n")-"; then warn "your hardened 6.8 is older than Ubuntu's. Run 'build' and 'install' again to get the security fixes."; fi
  if [[ "$(uname -r)" =~ ^([0-9]+)\.([0-9]+)\. ]] && (( BASH_REMATCH[1] * 100 + BASH_REMATCH[2] > 608 )) && [[ "$(uname -r)" != *-hardened* ]]; then
    warn "you run $(uname -r) (HWE). 6.8 is older: very new hardware may miss a driver. 'try' is safe, it is for one start only."; fi
}

base_config() {  # Ubuntu's own 6.8 configuration, from /boot or else from the package of the same version
  local f n; f="$(find /boot -maxdepth 1 -name 'config-6.8.0-*-generic' | sort -V | tail -1 || true)"
  if [[ -n "$f" ]]; then echo "$f"; return 0; fi
  n="${UV:-$(ubuntu_newest)}"; [[ -n "$n" ]] || die "apt does not know Ubuntu's 6.8 kernel. Run: sudo apt update"
  f="$WORK/ubuntu/config-${n%.*}-generic"
  if [[ ! -s "$f" ]]; then
    echo "  downloading the configuration (inside linux-modules, about 40 MB)" >&2
    apt_get_file "$WORK/ubuntu" "linux-modules-${n%.*}-generic=$n"
    dpkg-deb --fsys-tarfile "$WORK/ubuntu/linux-modules-${n%.*}-generic_${n}_amd64.deb" | tar -xO "./boot/config-${n%.*}-generic" > "$f" || die "cannot read Ubuntu's configuration"
    rm -f "$WORK/ubuntu/linux-modules-${n%.*}-generic_${n}_amd64.deb"
  fi
  echo "$f"
}

signed_patch() {  # anthraxx's patch file, signature and checksum checked
  local f="linux-hardened-$UB_TAG.patch" u home out; u="$HARDENED/releases/download/$UB_TAG/$f"
  mkdir -p "$WORK/ubuntu"; PATCH="$WORK/ubuntu/$f"
  if ! sha256sum -c --status <<<"$UB_PATCH_SHA256  $PATCH" 2>/dev/null || [[ ! -s "$PATCH.sig" ]]; then
    curl -fsSL --retry 5 --retry-all-errors --connect-timeout 20 -o "$PATCH" "$u" && curl -fsSL --retry 5 --retry-all-errors --connect-timeout 20 -o "$PATCH.sig" "$u.sig" || die "cannot download $u. Behind a filter? Add PROXY=http://127.0.0.1:PORT"
  fi
  home="$(mktemp -d)"; chmod 700 "$home"; signing_key | GNUPGHOME="$home" gpg --batch -q --import 2>/dev/null || die "cannot read the built-in signing key"
  out="$(GNUPGHOME="$home" gpg --batch --status-fd 1 --verify "$PATCH.sig" "$PATCH" 2>/dev/null || true)"; rm -rf "$home"
  if ! grep -qE "^\[GNUPG:\] VALIDSIG .* $KEY_FPR\$" <<<"$out" || ! sha256sum -c --status <<<"$UB_PATCH_SHA256  $PATCH"; then die "the signature of $f is NOT valid. Delete $PATCH and try another network."; fi
  ok "$f is signed by anthraxx ($KEY_FPR)"
}

# What has to change in anthraxx's patch before it fits Ubuntu's source. It is applied to the patch file, not to the kernel.
#   left out:  the switches for user namespaces and perf in fork.c, events/core.c and two headers. Ubuntu has the same ones already
#   changed:   the places that sit next to Ubuntu's own changes (brk, protected_fifos, sysctl.c, slub.c, stat.c, three Kconfig files)
ubuntu_adaptation() { cat <<'ADAPT'
--- a.patch
+++ b.patch
@@ -1,35 +1 @@
-diff --git a/Documentation/admin-guide/kernel-parameters.txt b/Documentation/admin-guide/kernel-parameters.txt
-index 9bfc972af240..160b5b213e7b 100644
---- a/Documentation/admin-guide/kernel-parameters.txt
-+++ b/Documentation/admin-guide/kernel-parameters.txt
-@@ -601,17 +601,6 @@
- 			nokmem -- Disable kernel memory accounting.
- 			nobpf -- Disable BPF memory accounting.
- 
--	checkreqprot=	[SELINUX] Set initial checkreqprot flag value.
--			Format: { "0" | "1" }
--			See security/selinux/Kconfig help text.
--			0 -- check protection applied by kernel (includes
--				any implied execute protection).
--			1 -- check protection requested by application.
--			Default value is set via a kernel config option.
--			Value can be changed at runtime via
--				/sys/fs/selinux/checkreqprot.
--			Setting checkreqprot to 1 is deprecated.
--
- 	cio_ignore=	[S390]
- 			See Documentation/arch/s390/common_io.rst for details.
- 
-@@ -4334,6 +4323,11 @@
- 			the specified number of seconds.  This is to be used if
- 			your oopses keep scrolling off the screen.
- 
-+	extra_latent_entropy
-+			Enable a very simple form of latent entropy extraction
-+			from the first 4GB of memory as the bootmem allocator
-+			passes the memory pages to the buddy allocator.
-+
- 	pcbit=		[HW,ISDN]
- 
- 	pci=option[,option...]	[PCI] various PCI subsystem options.
 diff --git a/Documentation/admin-guide/sysctl/kernel.rst b/Documentation/admin-guide/sysctl/kernel.rst
@@ -407,11 +373,11 @@
  	if (newval != cr4) {
-@@ -1030,7 +1033,10 @@ unsigned long arch_align_stack(unsigned long sp)
- 
+@@ -1048,9 +1051,9 @@
  unsigned long arch_randomize_brk(struct mm_struct *mm)
  {
--	return randomize_page(mm->brk, 0x02000000);
-+	if (mmap_is_ia32())
+ 	if (mmap_is_ia32())
+-		return randomize_page(mm->brk, SZ_32M);
 +		return mm->brk + get_random_long() % SZ_32M + PAGE_SIZE;
-+	else
-+		return mm->brk + get_random_long() % SZ_1G + PAGE_SIZE;
+ 
+-	return randomize_page(mm->brk, SZ_1G);
++	return mm->brk + get_random_long() % SZ_1G + PAGE_SIZE;
  }
@@ -760,12 +726,8 @@
 +++ b/fs/namei.c
-@@ -1028,10 +1028,10 @@ static inline void put_link(struct nameidata *nd)
- 		path_put(&last->link);
- }
+@@ -1035,8 +1035,8 @@
  
--static int sysctl_protected_symlinks __read_mostly;
--static int sysctl_protected_hardlinks __read_mostly;
+ static int sysctl_protected_symlinks __read_mostly = 1;
+ static int sysctl_protected_hardlinks __read_mostly = 1;
 -static int sysctl_protected_fifos __read_mostly;
 -static int sysctl_protected_regular __read_mostly;
-+static int sysctl_protected_symlinks __read_mostly = 1;
-+static int sysctl_protected_hardlinks __read_mostly = 1;
 +static int sysctl_protected_fifos __read_mostly = 2;
@@ -779,6 +741,6 @@
 +++ b/fs/nfs/Kconfig
-@@ -195,7 +195,6 @@ config NFS_DEBUG
+@@ -197,7 +197,6 @@
+ config NFS_DEBUG
  	bool
  	depends on NFS_FS && SUNRPC_DEBUG
- 	select CRC32
 -	default y
@@ -857,4 +819,4 @@
  	stat->blocks = inode->i_blocks;
-@@ -131,10 +136,16 @@ int vfs_getattr_nosec(const struct path *path, struct kstat *stat,
- 				  STATX_ATTR_DAX);
+@@ -135,10 +140,16 @@
+ 				  STATX_ATTR_VERITY);
  
@@ -999,21 +961,2 @@
  const struct kobj_ns_type_operations *kobj_ns_ops(const struct kobject *kobj);
-diff --git a/include/linux/perf_event.h b/include/linux/perf_event.h
-index d2a15c0c6f8a..0330a6b4a7da 100644
---- a/include/linux/perf_event.h
-+++ b/include/linux/perf_event.h
-@@ -1618,6 +1618,14 @@ static inline int perf_is_paranoid(void)
- 	return sysctl_perf_event_paranoid > -1;
- }
- 
-+static inline int perf_allow_open(struct perf_event_attr *attr)
-+{
-+	if (sysctl_perf_event_paranoid > 2 && !perfmon_capable())
-+		return -EACCES;
-+
-+	return security_perf_event_open(attr, PERF_SECURITY_OPEN);
-+}
-+
- static inline int perf_allow_kernel(struct perf_event_attr *attr)
- {
- 	if (sysctl_perf_event_paranoid > 1 && !perfmon_capable())
 diff --git a/include/linux/sysctl.h b/include/linux/sysctl.h
@@ -1073,24 +1016,2 @@
  #endif
-diff --git a/include/linux/user_namespace.h b/include/linux/user_namespace.h
-index 6030a8235617..60b7fe5fa74a 100644
---- a/include/linux/user_namespace.h
-+++ b/include/linux/user_namespace.h
-@@ -156,6 +156,8 @@ static inline void set_userns_rlimit_max(struct user_namespace *ns,
- 
- #ifdef CONFIG_USER_NS
- 
-+extern int unprivileged_userns_clone;
-+
- static inline struct user_namespace *get_user_ns(struct user_namespace *ns)
- {
- 	if (ns)
-@@ -189,6 +191,8 @@ extern bool current_in_userns(const struct user_namespace *target_ns);
- struct ns_common *ns_get_owner(struct ns_common *ns);
- #else
- 
-+#define unprivileged_userns_clone 0
-+
- static inline struct user_namespace *get_user_ns(struct user_namespace *ns)
- {
- 	return &init_user_ns;
 diff --git a/include/net/tcp.h b/include/net/tcp.h
@@ -1248,65 +1169,2 @@
  /**
-diff --git a/kernel/events/core.c b/kernel/events/core.c
-index f0f0f71213a1..f2a813fcea86 100644
---- a/kernel/events/core.c
-+++ b/kernel/events/core.c
-@@ -415,8 +415,13 @@ static struct kmem_cache *perf_event_cache;
-  *   0 - disallow raw tracepoint access for unpriv
-  *   1 - disallow cpu events for unpriv
-  *   2 - disallow kernel profiling for unpriv
-+ *   3 - disallow all unpriv perf event use
-  */
-+#ifdef CONFIG_SECURITY_PERF_EVENTS_RESTRICT
-+int sysctl_perf_event_paranoid __read_mostly = 3;
-+#else
- int sysctl_perf_event_paranoid __read_mostly = 2;
-+#endif
- 
- /* Minimum for 512 kiB + 1 user control page */
- int sysctl_perf_event_mlock __read_mostly = 512 + (PAGE_SIZE / 1024); /* 'free' kiB per user */
-@@ -12445,7 +12450,7 @@ SYSCALL_DEFINE5(perf_event_open,
- 		return err;
- 
- 	/* Do we allow access to perf_event_open(2) ? */
--	err = security_perf_event_open(&attr, PERF_SECURITY_OPEN);
-+	err = perf_allow_open(&attr);
- 	if (err)
- 		return err;
- 
-diff --git a/kernel/fork.c b/kernel/fork.c
-index 3b9cdb42e757..e2be8b256a23 100644
---- a/kernel/fork.c
-+++ b/kernel/fork.c
-@@ -82,6 +82,7 @@
- #include <linux/perf_event.h>
- #include <linux/posix-timers.h>
- #include <linux/user-return-notifier.h>
-+#include <linux/user_namespace.h>
- #include <linux/oom.h>
- #include <linux/khugepaged.h>
- #include <linux/signalfd.h>
-@@ -2261,6 +2262,10 @@ __latent_entropy struct task_struct *copy_process(
- 	if ((clone_flags & (CLONE_NEWUSER|CLONE_FS)) == (CLONE_NEWUSER|CLONE_FS))
- 		return ERR_PTR(-EINVAL);
- 
-+	if ((clone_flags & CLONE_NEWUSER) && !unprivileged_userns_clone)
-+		if (!capable(CAP_SYS_ADMIN))
-+			return ERR_PTR(-EPERM);
-+
- 	/*
- 	 * Thread groups must share signals as well, and detached threads
- 	 * can only be started up within the thread group.
-@@ -3407,6 +3412,12 @@ int ksys_unshare(unsigned long unshare_flags)
- 	if (unshare_flags & CLONE_NEWNS)
- 		unshare_flags |= CLONE_FS;
- 
-+	if ((unshare_flags & CLONE_NEWUSER) && !unprivileged_userns_clone) {
-+		err = -EPERM;
-+		if (!capable(CAP_SYS_ADMIN))
-+			goto bad_unshare_out;
-+	}
-+
- 	err = check_unshare_flags(unshare_flags);
- 	if (err)
- 		goto bad_unshare_out;
 diff --git a/kernel/printk/sysctl.c b/kernel/printk/sysctl.c
@@ -1434,17 +1292,6 @@
 +++ b/kernel/sysctl.c
-@@ -80,6 +80,9 @@
- #ifdef CONFIG_RT_MUTEXES
- #include <linux/rtmutex.h>
- #endif
-+#ifdef CONFIG_USER_NS
-+#include <linux/user_namespace.h>
-+#endif
- 
- /* shared constants to be used in various sysctls */
- const int sysctl_vals[] = { 0, 1, 2, 3, 4, 100, 200, 1000, 3000, INT_MAX, 65535, -1 };
-@@ -808,6 +811,35 @@ static int proc_taint(struct ctl_table *table, int write,
- 	return err;
+@@ -810,6 +810,35 @@
  }
  
-+/**
+ /**
 + * proc_dointvec_minmax_sysadmin - read a vector of integers with min/max values
@@ -1477,5 +1324,6 @@
 +
- /**
++/**
   * struct do_proc_dointvec_minmax_conv_param - proc_dointvec_minmax() range checking structure
   * @min: pointer to minimum allowable value
+  * @max: pointer to maximum allowable value
 @@ -1540,6 +1572,12 @@ int proc_dou8vec_minmax(struct ctl_table *table, int write,
@@ -1493,18 +1341,2 @@
  {
-@@ -1623,6 +1661,15 @@ static struct ctl_table kern_table[] = {
- 		.mode		= 0644,
- 		.proc_handler	= proc_dointvec,
- 	},
-+#ifdef CONFIG_USER_NS
-+	{
-+		.procname	= "unprivileged_userns_clone",
-+		.data		= &unprivileged_userns_clone,
-+		.maxlen		= sizeof(int),
-+		.mode		= 0644,
-+		.proc_handler	= proc_dointvec,
-+	},
-+#endif
- #ifdef CONFIG_PROC_SYSCTL
- 	{
- 		.procname	= "tainted",
 @@ -2261,6 +2308,7 @@ EXPORT_SYMBOL(proc_douintvec);
@@ -1547,9 +1379,8 @@
 +++ b/kernel/user_namespace.c
-@@ -22,6 +22,13 @@
- #include <linux/bsearch.h>
- #include <linux/sort.h>
- 
-+/* sysctl */
+@@ -26,7 +26,11 @@
+  * sysctl determining whether unprivileged users may unshare a new
+  * userns.  Allowed by default
+  */
 +#ifdef CONFIG_USER_NS_UNPRIVILEGED
-+int unprivileged_userns_clone = 1;
+ int unprivileged_userns_clone = 1;
 +#else
@@ -1557,6 +1388,5 @@
 +#endif
-+
+ 
  static struct kmem_cache *user_ns_cachep __ro_after_init;
  static DEFINE_MUTEX(userns_state_mutex);
- 
 diff --git a/lib/Kconfig.debug b/lib/Kconfig.debug
@@ -1773,10 +1603,10 @@
  	help
-@@ -156,6 +156,7 @@ config DEBUG_WX
+@@ -156,6 +156,7 @@
  	depends on ARCH_HAS_DEBUG_WX
+ 	depends on ARCH_HAS_PTDUMP
  	depends on MMU
- 	select PTDUMP_CORE
 +	default y
+ 	select PTDUMP
  	help
  	  Generate a warning if any W+X mappings are found at boot.
- 
 diff --git a/mm/internal.h b/mm/internal.h
@@ -2037,4 +1867,4 @@
  	if (kmem_cache_debug_flags(s, SLAB_RED_ZONE))
-@@ -752,6 +759,33 @@ static inline bool slab_update_freelist(struct kmem_cache *s, struct slab *slab,
- 	return false;
+@@ -799,6 +806,33 @@
+ 	return *(unsigned long *)p;
  }
@@ -2151,6 +1981,6 @@
  
-@@ -2121,7 +2173,14 @@ bool slab_free_hook(struct kmem_cache *s, void *x, bool init)
- 		rsize = (s->flags & SLAB_RED_ZONE) ? s->red_left_pad : 0;
- 		memset((char *)kasan_reset_tag(x) + inuse, 0,
- 		       s->size - inuse - rsize);
+@@ -2141,7 +2193,14 @@
+ 		 */
+ 		set_orig_size(s, x, orig_size);
+ 
 +		if (!IS_ENABLED(CONFIG_SLAB_SANITIZE_VERIFY) && s->ctor)
@@ -2677,16 +2507,14 @@
  	  syslog via dmesg(8).
-@@ -19,10 +19,34 @@ config SECURITY_DMESG_RESTRICT
+@@ -22,6 +22,7 @@
+ config SECURITY_PERF_EVENTS_RESTRICT
+ 	bool "Restrict unprivileged use of performance events"
+ 	depends on PERF_EVENTS
++	default y
+ 	help
+ 	  If you say Y here, the kernel.perf_event_paranoid sysctl
+ 	  will be set to 3 by default, and no unprivileged use of the
+@@ -60,10 +61,24 @@
  
- 	  If you are unsure how to answer this question, answer N.
+ endchoice
  
-+config SECURITY_PERF_EVENTS_RESTRICT
-+	bool "Restrict unprivileged use of performance events"
-+	depends on PERF_EVENTS
-+	default y
-+	help
-+	  If you say Y here, the kernel.perf_event_paranoid sysctl
-+	  will be set to 3 by default, and no unprivileged use of the
-+	  perf_event_open syscall will be permitted unless it is
-+	  changed.
-+
 +config SECURITY_TIOCSTI_RESTRICT
ADAPT
}

get_source() {
  if [[ "${CFG[SERIES]}" != 6.8 ]]; then
    if [[ -n "${CFG[UBUNTU]}" ]]; then die "UBUNTU= goes with SERIES=6.8"; fi
    get_source_lts; return 0; fi
  local abi mark log fuzz="" f
  if [[ -n "${CFG[TAG]}" && "${CFG[TAG]}" != "$UB_TAG" ]]; then die "SERIES=6.8 works with $UB_TAG only"; fi
  TAG="$UB_TAG"; UV="${CFG[UBUNTU]:-$(ubuntu_newest)}"
  [[ "$UV" =~ ^6\.8\.0-([0-9]+)\.[0-9]+$ ]] || die "apt does not know linux-source-6.8.0. Run: sudo apt update"
  abi="${BASH_REMATCH[1]}"; SRC="$WORK/src-v$UV"; log="$WORK/ubuntu/patch-$UV.log"
  say "Source: Ubuntu $UV + $TAG"
  signed_patch
  ubuntu_adaptation | patch -s -F0 -o "$PATCH.ubuntu" "$PATCH" - || die "the adaptation does not fit the patch"
  mark="$(sha256sum < "$PATCH.ubuntu")"
  if [[ "$(cat "$SRC/.hardened" 2>/dev/null || true)" != "$mark" ]]; then
    rm -rf -- "${SRC:?}"; mkdir -p "$SRC"
    echo "  downloading Ubuntu's source with apt (about 360 MB)"
    [[ -s "$WORK/ubuntu/linux-source-6.8.0_${UV}_all.deb" ]] || apt_get_file "$WORK/ubuntu" "linux-source-6.8.0=$UV"
    dpkg-deb --fsys-tarfile "$WORK/ubuntu/linux-source-6.8.0_${UV}_all.deb" | tar -xO ./usr/src/linux-source-6.8.0/linux-source-6.8.0.tar.bz2 | tar -xj -C "$SRC" --strip-components=1 || die "cannot unpack Ubuntu's source"
    # Every place must match exactly (-F0), or all but one line at the edge of it (-F1), with a warning. Never less, and never only a part of the patch.
    for f in 0 1; do if patch -d "$SRC" -p1 -f --dry-run "-F$f" < "$PATCH.ubuntu" > "$log" 2>&1; then fuzz=$f; break; fi; done
    if [[ -z "$fuzz" ]]; then
      grep -E '^checking|FAILED|No file' "$log" | grep -B1 -E 'FAILED|No file' | head -20 >&2; rm -rf -- "${SRC:?}"
      die "Ubuntu changed its source at these places, so the patch does not fit $UV any more. Choose an older source (UBUNTU=6.8.0-163.163 was tested), or a long-term kernel: SERIES=6.6"
    fi
    patch -d "$SRC" -p1 -f "-F$fuzz" --no-backup-if-mismatch < "$PATCH.ubuntu" > "$log" 2>&1
    sed -i "s/^EXTRAVERSION = -\(hardened[0-9]*\)$/EXTRAVERSION = -$abi-\1/" "$SRC/Makefile"
    rm -f "$WORK/ubuntu/linux-source-6.8.0_${UV}_all.deb"; echo "$mark" > "$SRC/.hardened"
  fi
  if grep -q 'with fuzz' "$log"; then warn "Ubuntu changed a line next to these places, please look at them in $SRC:"; grep -E '^patching|with fuzz' "$log" | grep -B1 'with fuzz' | grep -v '^--' | sed 's/^/        /' >&2
  else ok "the patch fits exactly: $(grep -c '^patching file' "$log") files"; fi
  KV="$(make -s -C "$SRC" kernelversion)-${CFG[VARIANT]}"; if [[ "${CFG[BUILD]}" != 1 ]]; then KV+=".${CFG[BUILD]}"; fi
  OUT="$WORK/build-$KV"; mkdir -p "$OUT" "$PKG"
}

main "$@"
