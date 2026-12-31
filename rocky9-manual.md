# Rocky Linux 9 by hand

Everything the scripts and playbooks do, as plain commands. Same values, same file names.
Read [README.md](README.md) for the reasons behind the settings.

**Use one way per machine: this page, or the scripts, or the playbooks.**

| Part | |
|---|---|
| [1. Prepare](#1-prepare) | backup, root shell, your choices |
| [2. Repositories and packages](#2-repositories-and-packages) | |
| [3. Hardened kernel](#3-hardened-kernel-optional) | optional, takes the longest |
| [4. sysctl](#4-sysctl) to [6. Boot arguments](#6-boot-arguments) | KSPP settings |
| [7. SELinux and crypto policy](#7-selinux-and-crypto-policy) | |
| [8. Core dumps and setuid programs](#8-core-dumps-and-setuid-programs) | |
| [9. Passwords](#9-passwords) to [12. Audit, updates, USB](#12-audit-updates-usb) | accounts, SSH, firewall |
| [13. hardened_malloc](#13-hardened_malloc) and [14. LKRG](#14-lkrg) | |
| [15. Virtual machines](#15-virtual-machines) | KVM, VirtualBox, VMware |
| [16. Check](#16-check) | after the restart |
| [17. CIS and DISA STIG](#17-cis-and-disa-stig) to [19. GRUB password, Secure Boot](#19-grub-password-secure-boot) | optional |
| [20. Undo](#20-undo) | |

## 1. Prepare

Take a snapshot or a backup. On a remote machine, put your SSH key on it first and keep a second session open.

```bash
sudo dnf upgrade && sudo reboot
```

Your user must be in the group `wheel` and have a password: `sudo usermod -aG wheel YOUR_USER`.

Everything except part 3 runs in a **root shell**. Set your two choices in **every new root shell**:

```bash
sudo -i
```

```bash
set +H
P=server        # server, desktop or vm (a locked-down guest)
HV=kvm          # none, kvm, or mixed = VirtualBox or VMware
B=/root/hardening-backup; mkdir -p $B
# only behind a local proxy:
# export http_proxy=http://127.0.0.1:PORT https_proxy=http://127.0.0.1:PORT
```

If a block says `P: parameter null or not set`, you forgot this step. Write down how the system was:

```bash
tar -C / -czf $B/etc-before.tar.gz etc
cp /proc/cmdline $B/cmdline.before
find /usr -xdev -type f -perm /6000 -printf '%m %U:%G %p\n' > $B/suid.before
update-crypto-policies --show > $B/crypto-policy.before
authselect current --raw > $B/authselect.before
```

## 2. Repositories and packages

```bash
dnf -y install dnf-plugins-core epel-release elrepo-release
dnf config-manager --set-enabled crb
dnf -y install https://rpms.remirepo.net/enterprise/remi-release-9.rpm
dnf -y install rocky-release-security                 # Rocky SIG/Security
dnf config-manager --set-enabled security-common
```

```bash
dnf -y install git mokutil policycoreutils-python-utils authselect firewalld audit dnf-automatic
case ${P:?} in
  server) dnf -y install openssh-server openssh-clients aide podman;;
  vm)     dnf -y install openssh-server openssh-clients aide;;
  desktop) dnf -y install openssh-clients podman;;
esac
```

From SIG/Security:

```bash
dnf -y install passwdqc passwdqc-utils pam_passwdqc control control-pam control-shadow-utils control-util-linux hardened_malloc lkrg-logger
dnf -y upgrade 'glibc*' 'openssh*'
rpm -q glibc openssh
```

The newest version of glibc and OpenSSH wins, Rocky's or SIG's. SIG builds them for one minor release, so on a newer Rocky you keep Rocky's own.
That is right: pinning an old SIG build would block security updates. To never take them from SIG:

```bash
dnf config-manager --save --setopt='security-common.excludepkgs=glibc* openssh* libnsl* nscd* nss_db* nss_hesiod* pam_ssh_agent_auth*'
```

## 3. Hardened kernel (optional)

Linux 6.1 LTS with the linux-hardened patch of anthraxx. Skip this part if you want to keep the normal kernel, everything else works without it.
**Secure Boot must be off, this kernel is not signed.** Build it as your normal user, in one terminal, block by block. Stop at the first error.

### 3.1 Tools

```bash
sudo dnf -y install gcc make bc bison flex openssl openssl-devel elfutils-libelf-devel perl python3 rsync cpio kmod rpm-build git gnupg2 tar xz zstd bzip2 findutils diffutils gawk hostname
```

### 3.2 Newest release

```bash
set +H
W=~/hardened-kernel; mkdir -p $W/packages $W/gnupg; chmod 700 $W/gnupg
TAG=$(git ls-remote --tags --refs https://github.com/anthraxx/linux-hardened 'v6.1.*' | sed 's#.*refs/tags/##' | grep -E '^v6[.]1[.][0-9]+-hardened[0-9]+$' | sort -V | tail -1)
echo "$TAG"
```

```bash
cat > $W/env.sh <<E
set +H
W=$W; TAG=$TAG; V=host; N=1
SRC=\$W/src-\$TAG; KV=\${TAG#v}-\$V; if [ \$N != 1 ]; then KV=\$KV.\$N; fi; OUT=\$W/build-\$KV
mk() { make -C "\$SRC" O="\$OUT" LOCALVERSION= CC=gcc "\$@"; }
E
. $W/env.sh; mkdir -p $SRC $OUT; echo $KV
```

- In a new terminal, run `. ~/hardened-kernel/env.sh` first.
- For a **guest**, change `V=host` to `V=vm` in that file and load it again.
- To build the same version again, set `N=2`. It installs next to the first one.

### 3.3 Source, with signature check

About 280 MB. Run the second line again if the download breaks off.

```bash
git init -q $SRC
git -C $SRC fetch --depth 1 https://github.com/anthraxx/linux-hardened refs/tags/$TAG:refs/tags/$TAG
```

The key of anthraxx (Levente Polyak):

```bash
cat > $W/gnupg/anthraxx.asc <<'E'
-----BEGIN PGP PUBLIC KEY BLOCK-----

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
=/HFW
-----END PGP PUBLIC KEY BLOCK-----
E
export GNUPGHOME=$W/gnupg
gpg --batch --import $GNUPGHOME/anthraxx.asc
git -C $SRC verify-tag --raw $TAG 2>&1 | grep -E 'VALIDSIG|BADSIG|ERRSIG|REVKEYSIG'
git -C $SRC cat-file tag $TAG | sed -n '1,/^$/s/^tag //p'
```

You must see **one** line with `VALIDSIG` that ends with `E240B57E2C4630BA768E2F26FC1B547C8D8172C8`, no `BADSIG`, `ERRSIG` or `REVKEYSIG`,
and then the name of the release you asked for. Otherwise stop and do not use this source.

```bash
git -C $SRC -c advice.detachedHead=false checkout -q -f $TAG
```

### 3.4 Base configuration

Choose one of the two. **ELRepo's `kernel-lt`**, for desktops and laptops, it has more drivers:

```bash
git init -q $W/elrepo
git -C $W/elrepo fetch -q --depth 1 https://github.com/elrepo/kernel afad4a915e329f7bc95febf61c1bdd04fbb8e498
git -C $W/elrepo show afad4a915e329f7bc95febf61c1bdd04fbb8e498:kernel-lt/el9/config-6.1.196-x86_64 > $W/config-elrepo-lt
echo "90d736c09320b06821b855eb1b77a50ddaf22df1db2c7790579f139fe4918f74  $W/config-elrepo-lt" | sha256sum -c
BASE=$W/config-elrepo-lt
```

**Or Rocky SIG/Kernel LTS.** Turn its LTS repository on and mainline off:

```bash
sudo dnf -y install rocky-release-security rocky-release-kernel dnf-plugins-core
LTS=$(find /etc/yum.repos.d -iname 'Rocky-SIG-Kernel-lts.repo'); MAIN=$(find /etc/yum.repos.d -iname 'Rocky-SIG-Kernel-mainline.repo'); echo "$LTS $MAIN"
ids() { sed -n 's/^\[\(.*\)\][[:space:]]*$/\1/p' "$1"; }
for i in $(ids "$LTS" | grep -viE 'debug|source|src'); do sudo dnf config-manager --set-enabled "$i"; done
for i in $(ids "$MAIN"); do sudo dnf config-manager --set-disabled "$i"; done
dnf repolist | grep -i kernel
```

For x86_64 that repository has no kernel to install, only the source package of 6.1.31 from 2023. Do not run that old version.
Take only its configuration, the code stays the newest 6.1 from part 3.3:

```bash
mkdir -p $W/sig/db; cd $W/sig
dnf -y download --source --disablerepo='*' --enablerepo="$(ids "$LTS" | grep -iE 'source|src' | head -1)" kernel-lts-6.1
K=$(sed -n 's#^gpgkey[[:space:]]*=[[:space:]]*file://\([^[:space:]]*\).*#\1#p' "$LTS" | head -1)
rpmkeys --dbpath $W/sig/db --import "$K"
rpmkeys --dbpath $W/sig/db -K kernel-lts-6.1-*.src.rpm          # must end with: signatures OK
rpm2cpio kernel-lts-6.1-*.src.rpm | cpio -idm --quiet '*.config'
ls *x86_64*.config
```

```bash
cp THE_X86_64_FILE_WITHOUT_DEBUG.config $W/config-sig-lts       # if there is one with "rhel" in its name, take that
BASE=$W/config-sig-lts; cd $W
```

### 3.5 Hardening options

The lists. `A/B` means that the option was renamed between versions.

```bash
cat > $W/options.sh <<'E'
# always on
ON="SLAB_FREELIST_RANDOM SLAB_FREELIST_HARDENED SLAB_CANARY SLAB_SANITIZE_VERIFY PAGE_SANITIZE_VERIFY RANDOM_KMALLOC_CACHES SLAB_BUCKETS
 SHUFFLE_PAGE_ALLOCATOR INIT_ON_ALLOC_DEFAULT_ON INIT_ON_FREE_DEFAULT_ON HARDENED_USERCOPY FORTIFY_SOURCE BUG_ON_DATA_CORRUPTION LIST_HARDENED
 SCHED_STACK_END_CHECK VMAP_STACK RANDOMIZE_BASE RANDOMIZE_MEMORY RANDOMIZE_KSTACK_OFFSET RANDOMIZE_KSTACK_OFFSET_DEFAULT STACKPROTECTOR
 STACKPROTECTOR_STRONG ZERO_CALL_USED_REGS KFENCE STRICT_DEVMEM IO_STRICT_DEVMEM SECURITY_DMESG_RESTRICT SECURITY_PERF_EVENTS_RESTRICT
 SECURITY_TIOCSTI_RESTRICT BPF_UNPRIV_DEFAULT_OFF BPF_JIT_ALWAYS_ON SECURITY_YAMA SECURITY_LANDLOCK SECURITY_LOCKDOWN_LSM SECURITY_LOCKDOWN_LSM_EARLY
 SECCOMP SECCOMP_FILTER UBSAN UBSAN_BOUNDS INIT_STACK_ALL_ZERO INTEL_IOMMU INTEL_IOMMU_DEFAULT_ON AMD_IOMMU PROC_MEM_FORCE_PTRACE
 X86_USER_SHADOW_STACK CPU_MITIGATIONS MITIGATION_RETPOLINE/RETPOLINE MITIGATION_PAGE_TABLE_ISOLATION/PAGE_TABLE_ISOLATION MITIGATION_SLS/SLS
 MODULE_SIG MODULE_SIG_ALL MODULE_SIG_SHA512 MODULE_SIG_KEY_TYPE_RSA X86_KERNEL_IBT LEGACY_VSYSCALL_NONE RESET_ATTACK_MITIGATION"
# LKRG needs the first four, containers and virtual machines the rest
NEED="KPROBES KALLSYMS KALLSYMS_ALL JUMP_LABEL MODULES MODULE_UNLOAD USER_NS PID_NS NET_NS CGROUPS CGROUP_BPF MEMCG IKCONFIG SECURITY_SELINUX"
# always off
OFF="SLUB_TINY SLAB_MERGE_DEFAULT LEGACY_TIOCSTI LDISC_AUTOLOAD COMPAT_BRK COMPAT_VDSO X86_X32_ABI DEVKMEM ACPI_CUSTOM_METHOD SECURITY_SELINUX_DISABLE
 LEGACY_VSYSCALL_XONLY LEGACY_VSYSCALL_EMULATE TCP_SIMULT_CONNECT_DEFAULT_ON INIT_STACK_NONE PROC_MEM_ALWAYS_FORCE UBSAN_TRAP UBSAN_SHIFT UBSAN_BOOL
 UBSAN_ENUM UBSAN_ALIGNMENT UBSAN_DIV_ZERO MODULE_FORCE_LOAD USELIB ACPI_CONFIGFS HWPOISON_INJECT NOTIFIER_ERROR_INJECTION MTD_SLRAM MTD_PHRAM
 PUNIT_ATOM_DEBUG VIDEO_VIVID INPUT_EVBUG MMIOTRACE EFI_TEST PROVIDE_OHCI1394_DMA_INIT TIPC N_GSM IP_DCCP MODULE_SIG_FORCE TRIM_UNUSED_KSYMS WERROR
 DRM_WERROR DRM_I915_WERROR KVM_WERROR OBJTOOL_WERROR GCC_PLUGINS RUST LOCALVERSION_AUTO SYSTEM_REVOCATION_LIST GDB_SCRIPTS KASAN DEBUG_PAGEALLOC"
# guests: hardware they do not have, and what they need
VMOFF="KVM SOUND WIRELESS WLAN CFG80211 BT NFC INFINIBAND MEDIA_SUPPORT FIREWIRE PCMCIA PCCARD PARPORT STAGING IIO USB4 USB_SERIAL USB_PRINTER CAN HAMRADIO
 ATM MTD TARGET_CORE COMEDI GREYBUS W1 DRM_I915 DRM_XE DRM_AMDGPU DRM_RADEON DRM_NOUVEAU DRM_GMA500 DRM_MGAG200 DRM_AST INPUT_JOYSTICK INPUT_TABLET
 INPUT_TOUCHSCREEN SURFACE_PLATFORMS CHROME_PLATFORMS MELLANOX_PLATFORM X86_PLATFORM_DEVICES HIBERNATION ACCESSIBILITY MEMSTICK MMC UWB HWMON
 WATCHDOG_PRETIMEOUT_GOV IP_SCTP RDS TIPC AF_RXRPC"
VMON="VIRTIO_PCI VIRTIO_BLK VIRTIO_NET SCSI_VIRTIO VIRTIO_BALLOON VIRTIO_CONSOLE VIRTIO_FS DRM_VIRTIO_GPU HW_RANDOM_VIRTIO VIRTIO_VSOCKETS HYPERVISOR_GUEST
 PARAVIRT KVM_GUEST IA32_EMULATION_DEFAULT_DISABLED"
# kept in a small build even when not loaded: other disks, USB, containers, virtual machines, firewalls
KEEP="virtio virtio_ring virtio_pci virtio_blk virtio_net virtio_scsi virtio_balloon virtio_console virtio_rng virtio_gpu virtiofs virtio_input
 vmw_vsock_virtio_transport vsock vsock_loopback ext4 jbd2 mbcache xfs btrfs vfat fat exfat isofs udf nls_utf8 nls_iso8859_1 nls_cp437 nls_ascii
 squashfs overlay fuse cuse loop nfs nfsd nfsv4 cifs autofs4 binfmt_misc configfs efivarfs efi_pstore dm_mod dm_crypt dm_thin_pool dm_snapshot
 dm_mirror dm_integrity dm_verity dm_bufio raid0 raid1 raid10 raid456 md_mod zram ahci libahci libata ata_piix ata_generic nvme nvme_core sd_mod
 sr_mod sg cdrom usb_storage uas xhci_pci xhci_hcd ehci_pci ehci_hcd uhci_hcd usbhid hid hid_generic i2c_hid hid_multitouch kvm kvm_intel kvm_amd
 irqbypass ccp vhost vhost_net vhost_vsock vhost_iotlb tun tap macvlan macvtap ipvlan bridge br_netfilter veth vxlan dummy bonding 8021q wireguard stp
 llc vfio vfio_pci vfio_iommu_type1 nf_tables nft_ct nft_nat nft_masq nft_chain_nat nft_compat nft_fib nft_fib_inet nft_fib_ipv4 nft_fib_ipv6
 nft_reject nft_reject_inet nft_reject_ipv4 nft_reject_ipv6 nft_limit nft_log nft_redir nft_tproxy nft_socket nft_flow_offload nft_objref nft_quota
 nft_connlimit nft_hash nft_numgen nf_conntrack nf_conntrack_netlink nf_nat nf_nat_tftp nf_conntrack_tftp nf_nat_ftp nf_conntrack_ftp nf_reject_ipv4
 nf_reject_ipv6 nf_log_syslog nfnetlink nfnetlink_log nfnetlink_queue ip_set ip_set_hash_ip ip_set_hash_net ip_set_hash_ipport x_tables ip_tables
 ip6_tables iptable_filter iptable_nat iptable_mangle iptable_raw ip6table_filter ip6table_nat ip6table_mangle ip6table_raw ipt_REJECT ip6t_REJECT
 xt_MASQUERADE xt_conntrack xt_comment xt_addrtype xt_mark xt_multiport xt_LOG xt_limit xt_hl xt_recent xt_state xt_tcpudp xt_nat xt_CHECKSUM xt_set
 xt_socket xt_owner xt_cgroup xt_CT ip6t_rt ip6t_frag ip6t_hbh ip6t_ah ip6t_eui64 ip6t_mh ip6t_ipv6header ip6t_rpfilter ipt_rpfilter ipt_ah xt_physdev
 xt_pkttype xt_helper xt_connmark xt_length xt_string e1000 e1000e vmxnet3 vmw_pvscsi vmwgfx vmw_balloon hv_vmbus hv_netvsc hv_storvsc hv_utils
 hyperv_drm qxl bochs simpledrm cirrus drm drm_kms_helper snd_hda_intel snd_hda_codec_generic snd_hda_codec_hdmi snd_intel8x0 tls tcp_bbr sch_fq_codel
 sch_fq sch_cake sch_ingress cls_u32 cls_bpf act_mirred aesni_intel ghash_clmulni_intel crc32c_intel crc32_pclmul crct10dif_pclmul sha256_ssse3
 sha512_ssse3 af_alg algif_hash algif_skcipher rfkill psmouse serio_raw evdev input_leds joydev mousedev uinput pcspkr i2c_piix4 i2c_i801 lpc_ich
 intel_rapl_msr coretemp"
opts() { local o a=(); for o in ${2//\// }; do a+=("$1" "$o"); done; "$SRC/scripts/config" --file "$OUT/.config" "${a[@]}"; }
E
. $W/options.sh
```

Start from the base. Keys of the distribution are not in this source, so they are taken out:

```bash
cp $BASE $OUT/.config; chmod u+w $OUT/.config
$SRC/scripts/config --file $OUT/.config --set-str SYSTEM_TRUSTED_KEYS "" --set-str SYSTEM_REVOCATION_KEYS "" --set-str MODULE_SIG_KEY certs/signing_key.pem \
  --set-str MODULE_SIG_HASH sha512 --set-str LOCALVERSION "-${KV#*-hardened*-}" --set-str BUILD_SALT "$KV"
cp $OUT/.config $OUT/base.config
mk -s olddefconfig > /dev/null 2> $OUT/config.log
# an option that was a module and cannot be one here would be dropped with everything below it, so build it in
for o in $(sed -n "s/.*symbol value 'm' invalid for \([A-Z0-9_]*\)$/\1/p" $OUT/config.log | grep -v '^ANDROID_'); do sed -i "s/^CONFIG_$o=m$/CONFIG_$o=y/" $OUT/base.config; done
cp $OUT/base.config $OUT/.config; mk -s olddefconfig > /dev/null 2>&1
```

**Optional, a small and fast build for this machine only:** the modules that are loaded now plus the common set. It needs about 8 GB and
much less time. Plug in your devices first. Without this block every driver is built, which can take hours and about 25 GB.

```bash
{ awk 'BEGIN{print "Module Size Used by"} NF{print $1, 1, 0}' /proc/modules; for o in $KEEP; do echo "$o 1 0"; done; } > $OUT/lsmod
yes "" | mk -s LSMOD=$OUT/lsmod localmodconfig > $OUT/localmod.log 2>&1
```

**Only for a guest (`V=vm`):**

```bash
if [ $V = vm ]; then opts -d "$VMOFF"; opts -e "$VMON"
opts -d "$(grep -oE '^CONFIG_NET_VENDOR_[A-Z0-9_]+' $OUT/.config | sed 's/CONFIG_//' | grep -vE '_(INTEL|AMAZON|GOOGLE|MICROSOFT|AMD|REALTEK)$' | tr '\n' ' ')"; fi
```

**For everyone:**

```bash
opts -e "$NEED $ON"; opts -d "$OFF"
# namespaces for normal users: rootless Podman, browsers and Flatpak need them. Off in guests
if [ $V = vm ]; then U=-d; else U=-e; fi; opts $U "USER_NS_UNPRIVILEGED OVERLAY_FS_UNPRIVILEGED"
# no debug information, it needs a lot of memory and disk
opts -d "DEBUG_INFO DEBUG_INFO_BTF DEBUG_INFO_BTF_MODULES DEBUG_INFO_DWARF_TOOLCHAIN_DEFAULT DEBUG_INFO_DWARF4 DEBUG_INFO_DWARF5"; opts -e DEBUG_INFO_NONE
mk -s olddefconfig > /dev/null
```

Look at the result:

```bash
MUST="$NEED SLAB_CANARY SLAB_FREELIST_HARDENED INIT_ON_ALLOC_DEFAULT_ON HARDENED_USERCOPY STACKPROTECTOR_STRONG MODULE_SIG OVERLAY_FS NF_TABLES HYPERV CPU_MITIGATIONS MITIGATION_RETPOLINE/RETPOLINE MITIGATION_PAGE_TABLE_ISOLATION/PAGE_TABLE_ISOLATION"
if [ $V = vm ]; then MUST="$MUST VIRTIO_PCI VIRTIO_BLK VIRTIO_NET"; else MUST="$MUST KVM KVM_INTEL KVM_AMD USER_NS_UNPRIVILEGED OVERLAY_FS_UNPRIVILEGED"; fi
missing() { for o in $1; do grep -qE "^CONFIG_(${o//\//|})=[ym]$" $OUT/.config || printf '%s ' "$o"; done; echo; }
echo "must be empty: $(missing "$MUST")"
echo "not in this series or compiler, that is normal: $(missing "$ON")"
echo "$KV = $(mk -s kernelrelease)"
```

The first line must be empty, and both versions in the last line must be the same.

### 3.6 Compile and make packages

```bash
mk -j$(nproc) bzImage modules > $OUT/build.log 2>&1; echo "code $?"; tail -2 $OUT/build.log
```

`code 0` is good. Watch it in another terminal with `tail -f ~/hardened-kernel/build-*/build.log`. `Killed` means too little memory: use `-j2`.

Collect the files. The headers are needed for DKMS modules such as LKRG, ZFS or VirtualBox:

```bash
ST=$OUT/stage; L=$ST/lib/modules/$KV; H=$ST/usr/src/kernels/$KV; rm -rf $ST; mkdir -p $L
mk -s INSTALL_MOD_PATH=$ST INSTALL_MOD_STRIP=1 modules_install > $OUT/install.log 2>&1; echo "code $?"
rm -f $L/build $L/source; ln -s /usr/src/kernels/$KV $L/build; ln -s build $L/source
cp $OUT/$(mk -s image_name) $L/vmlinuz; chmod 0755 $L/vmlinuz
cp $OUT/System.map $L/System.map; cp $OUT/.config $L/config; gzip -c $OUT/Module.symvers > $L/symvers.gz
mkdir -p $H
( cd $SRC; { find . arch/x86 -maxdepth 1 -name 'Makefile*'; find include scripts -type f -o -type l; find arch/x86 -name Kbuild.platforms -o -name Platform
    find $(find arch/x86 -name include -o -name scripts -type d) -type f; } | tar -c -f - -T - ) | tar -x -f - -C $H
( cd $OUT; { if [ -e tools/objtool/objtool ]; then echo tools/objtool/objtool; fi; find arch/x86/include Module.symvers include scripts -type f; } | tar -c -f - -T - ) | tar -x -f - -C $H
cp $OUT/.config $OUT/Module.symvers $H/; find $H \( -name '*.o' -o -name '.*.cmd' \) -delete
```

The package is called `kernel-hardened`. With the name `kernel`, dnf would stop updating Rocky's own kernel.

```bash
VER=${KV%%-*}; REL=$N.${KV#*-}; REL=${REL//-/.}.el9
cat > $OUT/kernel-hardened.spec <<E
%define _build_id_links none
%define debug_package %{nil}
%define __os_install_post %{nil}
%define __requires_exclude .*
%global __brp_mangle_shebangs %{nil}
Name: kernel-hardened
Version: $VER
Release: $REL
Summary: Long-term Linux kernel with the linux-hardened patch
License: GPL-2.0-only
URL: https://github.com/anthraxx/linux-hardened
AutoReqProv: no
Provides: installonlypkg(kernel)
Provides: kernel-hardened-uname-r($KV)
%description
linux-hardened $KV
%package devel
Summary: Files to build modules for kernel-hardened $KV
AutoReqProv: no
Provides: installonlypkg(kernel)
%description devel
Headers and build files for $KV.
%prep
%build
%install
cp -a "$ST/." "%{buildroot}/"
%posttrans
depmod -a $KV || :
if command -v kernel-install >/dev/null 2>&1; then kernel-install add $KV /lib/modules/$KV/vmlinuz || :; fi
%preun
if command -v kernel-install >/dev/null 2>&1; then kernel-install remove $KV /lib/modules/$KV/vmlinuz || :; fi
%postun
rm -rf /lib/modules/$KV
%files
%defattr(-,root,root)
/lib/modules/$KV
%files devel
%defattr(-,root,root)
/usr/src/kernels/$KV
E
rpmbuild -bb --define "_topdir $OUT/rpm" --define "_rpmdir $W/packages" --define '_rpmfilename %%{NAME}-%%{VERSION}-%%{RELEASE}.%%{ARCH}.rpm' \
  --define '_binary_payload w3.zstdio' $OUT/kernel-hardened.spec > $OUT/rpm.log 2>&1; echo "code $?"
ls -lh $W/packages/kernel-hardened-*$VER-$REL*
```

### 3.7 Install, your old kernel stays the default

```bash
OLD=$(sudo grubby --default-kernel); echo $OLD
sudo dnf -y --disablerepo='*' --setopt=localpkg_gpgcheck=0 install $W/packages/kernel-hardened-$VER-$REL.x86_64.rpm $W/packages/kernel-hardened-devel-$VER-$REL.x86_64.rpm
if command -v dkms > /dev/null; then sudo dkms autoinstall -k $KV; fi
if [ "$(findmnt -no FSTYPE /)" = zfs ]; then sudo dracut -f /boot/initramfs-$KV.img $KV; fi      # now with zfs.ko
sudo grubby --set-default $OLD
```

Check before you restart. **Both lines must say ok:**

```bash
ls /boot/init*$KV* > /dev/null && echo "initramfs ok"
modinfo -k $KV $(findmnt -no FSTYPE /) > /dev/null && echo "root file system ok"
while read -r m x; do modinfo -k $KV $m > /dev/null 2>&1 || echo "loaded now, but missing in the new kernel: $m"; done < /proc/modules
```

A missing module matters only if you use it. Modules from DKMS (`zfs`, `nvidia`, `vboxdrv`) must support 6.1.

### 3.8 Try it once

If it hangs, switch the machine off and on: the old kernel starts again. This does not work when `/boot` is on ZFS or Btrfs, and may not work on
LVM or an encrypted `/boot`. Choose the kernel by hand in the menu there.

```bash
sudo grub2-reboot "$(basename $(sudo find /boot/loader/entries -name "*-$KV.conf") .conf)"
sudo reboot
```

When all is well, make it the default. Do this while the new kernel is running:

```bash
uname -r
sudo grubby --set-default /boot/vmlinuz-$(uname -r)
```

**Updates are your job.** Look for a new release every week (part 3.2) and build again. After every new kernel do parts 6 and 14 again.
Delete old build files with `rm -rf ~/hardened-kernel/src-v* ~/hardened-kernel/build-*`.

To remove an old hardened kernel, while another one runs:

```bash
rpm -q kernel-hardened kernel-hardened-devel
sudo dnf remove kernel-hardened-VERSION kernel-hardened-devel-VERSION
```

## 4. sysctl

From here on in the **root shell** with `P` and `HV` set (part 1).

```bash
F=/etc/sysctl.d/zz-host-hardening.conf
cat > $F <<'E'
# a "-" in front: skip it quietly when the kernel does not have it
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.perf_event_paranoid = 3
kernel.randomize_va_space = 2
kernel.unprivileged_bpf_disabled = 1
net.core.bpf_jit_harden = 2
-vm.unprivileged_userfaultfd = 0
dev.tty.ldisc_autoload = 0
-dev.tty.legacy_tiocsti = 0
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
-net.ipv6.conf.all.accept_redirects = 0
-net.ipv6.conf.default.accept_redirects = 0
-net.ipv6.conf.all.accept_source_route = 0
-net.ipv6.conf.default.accept_source_route = 0
E
case ${P:?} in
  desktop) echo 'kernel.yama.ptrace_scope = 1' >> $F;;
  *)       printf 'kernel.yama.ptrace_scope = 2\nkernel.core_pattern = |/bin/false\n' >> $F;;
esac
if [ $P = vm ]; then echo 'user.max_user_namespaces = 0' >> $F; fi       # no rootless containers, no browser sandbox
chmod 644 $F; /usr/lib/systemd/systemd-sysctl $F
```

## 5. Module blocklist

Old network protocols and file systems that nobody should load. Servers and guests also block USB disks and Bluetooth.

```bash
M="dccp sctp rds tipc can atm ax25 netrom rose cramfs freevxfs jffs2 hfs hfsplus firewire-core"
if [ ${P:?} != desktop ]; then M="$M usb-storage uas bluetooth btusb"; fi
for m in $M; do echo "install $m /bin/false"; echo "blacklist $m"; done > /etc/modprobe.d/host-hardening.conf
```

## 6. Boot arguments

```bash
A="init_on_alloc=1 init_on_free=1 slab_nomerge page_alloc.shuffle=1 randomize_kstack_offset=on vsyscall=none debugfs=off"
if [ ${P:?} != vm ] && ! systemd-detect-virt -q --vm; then
  A="$A iommu.passthrough=0 iommu.strict=1"
  if grep -q GenuineIntel /proc/cpuinfo; then A="$A intel_iommu=on"; fi
fi
if [ $P != vm ] && modinfo -p kvm 2>/dev/null | grep '^enable_virt_at_load' > /dev/null; then A="$A kvm.enable_virt_at_load=0"; fi    # KVM and VirtualBox can take turns
if [ "$(printf '%s\n' 6.12 "$(uname -r)" | sort -V | head -1)" = 6.12 ]; then       # kernel 6.12 or newer
  if [ $P = desktop ]; then A="$A proc_mem.force_override=ptrace"; else A="$A proc_mem.force_override=never"; fi
fi
A="$A audit=1 audit_backlog_limit=8192"
echo "$A"
```

- Host with **untrusted guests**: also `A="$A mitigations=auto,nosmt"`. It turns hyperthreading off on vulnerable CPUs.
- Turn on **VT-d** or **AMD-Vi** in the firmware, otherwise the IOMMU arguments do nothing.

```bash
grubby --update-kernel=ALL --args="$A"
echo "$A" > $B/boot-args
grubby --info=DEFAULT | grep ^args
```

If the machine does not start: press `e` in GRUB, remove the arguments once, Ctrl+X. Black screen with Intel graphics: use `intel_iommu=on,igfx_off`.

## 7. SELinux and crypto policy

```bash
getenforce
setenforce 1
sed -i 's/^SELINUX=.*/SELINUX=enforcing/' /etc/selinux/config
```

If it says `Disabled`, set `SELINUX=enforcing`, run `fixfiles -F onboot` and restart first.

```bash
ls /usr/share/crypto-policies/policies/modules/{NO-SHA1,PQ}.pmod          # leave out a part below whose file is missing
update-crypto-policies --set DEFAULT:NO-SHA1:PQ
if [ -x /usr/sbin/sshd ]; then sshd -t && echo "sshd ok"; fi
```

If `sshd -t` shows an error, OpenSSH is too old for this policy: go back with `update-crypto-policies --set "$(cat $B/crypto-policy.before)"`.
On a FIPS system leave the policy as it is.

## 8. Core dumps and setuid programs

Crash dumps can contain secrets. Servers and guests only:

```bash
if [ ${P:?} != desktop ]; then
mkdir -p /etc/systemd/coredump.conf.d
printf '[Coredump]\nStorage=none\nProcessSizeMax=0\n' > /etc/systemd/coredump.conf.d/host-hardening.conf
printf '* hard core 0\nroot hard core 0\n' > /etc/security/limits.d/99-host-hardening.conf
fi
```

Take root rights from helper programs that few people need.
SIG's `control` also keeps them after updates:

```bash
for f in chage gpasswd newgrp write pam_timestamp_check mount unix_chkpwd newuidmap newgidmap password-policy password-hash; do echo "$f $(control $f)"; done > $B/control.before
for f in chage gpasswd newgrp write pam_timestamp_check; do control $f restricted; done
if [ ${P:?} != desktop ]; then control mount restricted; control unix_chkpwd restricted; fi
if [ $P = vm ]; then U=restricted; else U=public; fi; control newuidmap $U; control newgidmap $U
```

If `control mount restricted` ends with an error, put the old rights back: `chown root:root /usr/bin/{mount,umount}; chmod 4755 /usr/bin/{mount,umount}`.

`newuidmap` and `newgidmap` need a file capability, or rootless Podman does not start. `control` can remove it, so put it back:

```bash
if [ ${P:?} != vm ]; then rpm --setcaps $(rpm -qf /usr/bin/newuidmap); getcap /usr/bin/newuidmap /usr/bin/newgidmap; fi     # must show two lines
```

## 9. Passwords

A mistake here can lock you out. **Keep a second root shell open** until you have tested `sudo` and a new login.

Lock an account for 15 minutes after 5 wrong passwords, never root:

```bash
printf 'deny = 5\nunlock_time = 900\nfail_interval = 900\naudit\nsilent\n' > /etc/security/faillock.conf
```

```bash
authselect check
```

If it says that files were changed by hand, stop here and look at them: the next commands would overwrite them.

```bash
authselect enable-feature with-faillock
control password-policy passwdqc                    # passphrases instead of "one digit, one symbol"
if [ ${P:?} != vm ]; then control password-hash yescrypt8; fi       # slower hash for new passwords, about 128 MB per login
control password-policy; control password-hash
```

`No such facility` means that the package `control-pam` or `control-shadow-utils` is missing. The first command must show `passwdqc`.

Test now, in another terminal: `sudo -k; sudo true`. The new hash is used when you change a password. Locked out: `faillock --user NAME --reset`.

## 10. SSH server

Desktops without an SSH server skip this part. Passwords are turned off below, so **your key must already work**.

```bash
for u in $(getent group wheel sudo | cut -d: -f4 | tr ',' ' '); do ls -l $(getent passwd $u | cut -d: -f6)/.ssh/authorized_keys; done
```

If no file is shown, put your key there first, or delete the two lines with `PasswordAuthentication` and `KbdInteractiveAuthentication` below.

```bash
sshd -t && echo "the old configuration is ok"
F=/etc/ssh/sshd_config.d/00-host-hardening.conf
if [ ${P:?} = desktop ]; then T=yes; else T=no; fi          # tunnels and jump hosts
cat > $F <<E
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitEmptyPasswords no
MaxAuthTries 4
LoginGraceTime 60
ClientAliveInterval 300
ClientAliveCountMax 3
X11Forwarding no
AllowTcpForwarding $T
AllowAgentForwarding $T
PermitUserEnvironment no
LogLevel VERBOSE
E
# post-quantum key exchange first, only what this OpenSSH knows. Leave it out on a FIPS system
KEX=""; for k in mlkem768x25519-sha256 mlkem1024nistp384-sha384 mlkem768nistp256-sha256 sntrup761x25519-sha512 sntrup761x25519-sha512@openssh.com \
  curve25519-sha256 curve25519-sha256@libssh.org ecdh-sha2-nistp521 ecdh-sha2-nistp384 ecdh-sha2-nistp256 diffie-hellman-group16-sha512 diffie-hellman-group18-sha512; do
  if ssh -Q kex | grep -qxF $k; then KEX="$KEX,$k"; fi; done
echo "KexAlgorithms ${KEX#,}" >> $F
chmod 600 $F; grep -i '^include' /etc/ssh/sshd_config; sshd -t && echo "the new configuration is ok"
```

`Include /etc/ssh/sshd_config.d/*.conf` must be there. Remote machine: this puts the old state back after 5 minutes, unless you stop it.

```bash
systemd-run --on-active=5min --unit=ssh-rollback /bin/sh -c 'rm -f /etc/ssh/sshd_config.d/00-host-hardening.conf; systemctl reload sshd'
systemctl reload sshd
```

Open a **new** login from another terminal. If it works, keep the settings:

```bash
systemctl stop ssh-rollback.timer
```

## 11. Firewall

SSH is allowed before the firewall starts:

```bash
firewall-offline-cmd --add-service=ssh
for p in $(sshd -T 2>/dev/null | awk '$1=="port" && $2!=22 {print $2}'); do firewall-offline-cmd --add-port=$p/tcp; done
systemctl enable --now firewalld
firewall-cmd --list-all
```

If firewalld was running already, use `firewall-cmd --permanent --add-service=ssh && firewall-cmd --reload` instead of the first two lines.

## 12. Audit, updates, USB

```bash
cat > /etc/audit/rules.d/60-host-hardening.rules <<'E'
-a always,exit -F arch=b64 -F path=/etc/passwd -F perm=wa -F key=identity
-a always,exit -F arch=b64 -F path=/etc/group -F perm=wa -F key=identity
-a always,exit -F arch=b64 -F path=/etc/shadow -F perm=wa -F key=identity
-a always,exit -F arch=b64 -F path=/etc/gshadow -F perm=wa -F key=identity
-a always,exit -F arch=b64 -F path=/etc/security/opasswd -F perm=wa -F key=identity
-a always,exit -F arch=b64 -F path=/etc/sudoers -F perm=wa -F key=sudoers
-a always,exit -F arch=b64 -F dir=/etc/sudoers.d -F perm=wa -F key=sudoers
-a always,exit -F arch=b64 -F dir=/etc/pam.d -F perm=wa -F key=pam
-a always,exit -F arch=b64 -F dir=/etc/ssh -F perm=wa -F key=sshd
-a always,exit -F arch=b64 -F path=/etc/ld.so.preload -F perm=wa -F key=preload
-a always,exit -F arch=b64 -F dir=/etc/modprobe.d -F perm=wa -F key=modules
-a always,exit -F arch=b64 -S init_module,finit_module,delete_module -F key=modules
-a always,exit -F arch=b64 -S adjtimex,settimeofday,clock_settime -F key=time
-a always,exit -F arch=b64 -S execve -C uid!=euid -F euid=0 -F key=user_emulation
E
chmod 640 /etc/audit/rules.d/60-host-hardening.rules
for d in sudoers.d pam.d ssh; do if [ ! -d /etc/$d ]; then sed -i "\|dir=/etc/$d |d" /etc/audit/rules.d/60-host-hardening.rules; fi; done     # one missing folder would stop all later rules
augenrules --load; systemctl enable auditd
```

Security updates by themselves, never a restart by itself:

```bash
printf '[commands]\nupgrade_type = security\ndownload_updates = yes\napply_updates = yes\nreboot = never\n[emitters]\nemit_via = stdio\n[base]\ndebuglevel = 1\n' > /etc/dnf/automatic.conf
systemctl enable --now dnf-automatic.timer
```

**Optional, USBGuard:** only the USB devices that are plugged in now will work. Plug in your keyboard and mouse first.

```bash
dnf -y install usbguard
usbguard generate-policy > /etc/usbguard/rules.conf; chmod 600 /etc/usbguard/rules.conf; cat /etc/usbguard/rules.conf
```

Start it only when your keyboard is in the list: `systemctl enable --now usbguard`.

**Optional, a text before login:** write it into `/etc/issue` and `/etc/issue.net`, and add `Banner /etc/issue.net` to the SSH file of part 10.

**AIDE** shows which system files were changed. Servers and guests. Do this **last**, when everything else is finished:

```bash
aide --init && mv -f /var/lib/aide/aide.db.new.gz /var/lib/aide/aide.db.gz
printf '[Unit]\nDescription=AIDE check\n[Service]\nType=oneshot\nExecStart=/usr/sbin/aide --check\n' > /etc/systemd/system/host-hardening-aide.service
printf '[Unit]\nDescription=Daily AIDE check\n[Timer]\nOnCalendar=daily\nRandomizedDelaySec=1h\nPersistent=true\n[Install]\nWantedBy=timers.target\n' > /etc/systemd/system/host-hardening-aide.timer
systemctl daemon-reload; systemctl enable --now host-hardening-aide.timer
```

Keep a copy of the database on another machine.

## 13. hardened_malloc

The package came from SIG/Security in part 2.

```bash
rpm -q hardened_malloc
```

Desktops take the light variant, the others the strong one. **Test it before every root program depends on it:**

```bash
case ${P:?} in desktop) L=/usr/lib64/libhardened_malloc-light.so;; *) L=/usr/lib64/libhardened_malloc.so;; esac
echo 'vm.max_map_count = 1048576' > /etc/sysctl.d/80-hardened_malloc.conf; /usr/lib/systemd/systemd-sysctl /etc/sysctl.d/80-hardened_malloc.conf
LD_PRELOAD=$L /bin/sh -c 'grep -q libhardened_malloc /proc/$$/maps && echo works'
```

Only if it says `works`:

```bash
echo $L > /etc/ld.so.preload; chmod 600 /etc/ld.so.preload
```

- **Mode 600** means that only programs started by root get it. With `chmod 644` every program gets it: slower, and some break. Never do that with VirtualBox or VMware.
- **One program with it:** `LD_PRELOAD=/usr/lib64/libhardened_malloc-light.so PROGRAM`
- **One root program without it:** `LD_PRELOAD=/lib64/libc.so.6 PROGRAM`
- About 13 TB of **virtual** memory per process is normal.
- Nothing starts any more: boot a live USB and delete `/etc/ld.so.preload`.

## 14. LKRG

LKRG 1.0.1 watches the running kernel. Settings first, so that it never runs with too strict values:

```bash
case ${HV:?} in mixed) V="2 0 1"; O="kint_validate=2 pcfi_validate=1 ";; *) V="3 0 2"; O="";; esac
set -- $V
printf 'lkrg.profile_validate = %s\nlkrg.profile_enforce = %s\nlkrg.pcfi_validate = %s\nlkrg.msr_validate = 0\nlkrg.block_modules = 0\n' $1 $2 $3 > /etc/sysctl.d/01-lkrg.conf
echo "options lkrg ${O}kint_enforce=0 pint_enforce=0 pcfi_enforce=0 umh_enforce=0 smep_enforce=0 smap_enforce=0" > /etc/modprobe.d/lkrg.conf
chmod 600 /etc/modprobe.d/lkrg.conf; cat /etc/sysctl.d/01-lkrg.conf
```

This is **log mode**: it reports, but stops nothing. `msr_validate` must stay 0 on machines that run VMs.

### With Rocky's own kernel, Secure Boot off

```bash
dnf -y install lkrg
modinfo lkrg | head -3
```

If `modinfo` shows an error, the package does not fit your kernel. Update and restart, or build it as below.

### With the hardened kernel, with Secure Boot, or if the package does not fit

Remove the package first: `dnf -y remove lkrg`.

```bash
K=$(uname -r)
dnf -y install dkms gcc make gawk elfutils-libelf-devel openssl git
case $K in
  *-hardened*) ls /lib/modules/$K/build/Makefile;;      # from part 3.7
  *.elrepo.*)  dnf -y --enablerepo=elrepo-kernel install $(rpm -qf --qf '%{NAME}\n' /lib/modules/$K/vmlinuz | grep -oE '^kernel-(ml|lt)' | head -1)-devel-$K;;
  *)           dnf -y install kernel-devel-$K kernel-devel-matched-$K;;
esac
```

**Important:** installing `dkms` can bring in a new kernel without its `kernel-modules`. That kernel would start without network and graphics. Complete it:

```bash
for v in $(rpm -q kernel-core --qf '%{VERSION}-%{RELEASE}.%{ARCH}\n'); do rpm -q kernel-modules-$v > /dev/null || dnf -y install kernel-modules-$v; done
```

```bash
cd /root; git init -q lkrg; cd lkrg
git fetch -q --depth 1 https://github.com/lkrg-org/lkrg refs/tags/v1.0.1
git checkout -q e18822fc6b91ad5711381e261017018c4fd60a49 && echo "source ok"
```

Only if it says `source ok`:

```bash
rm -rf /root/lkrg/.git; mv /root/lkrg /usr/src/lkrg-1.0.1; cd /root
dkms add -m lkrg -v 1.0.1
dkms build -m lkrg -v 1.0.1 -k $K && dkms install -m lkrg -v 1.0.1 -k $K
cp /usr/src/lkrg-1.0.1/scripts/bootup/systemd/lkrg.service /etc/systemd/system/lkrg.service; systemctl daemon-reload
```

Later, for **another kernel**, the source is there already. Do the block with `K=$(uname -r)` again, and then only the line with `dkms build`.

### Start it

With **Secure Boot** and the normal kernel, enroll the key once: `mokutil --import /var/lib/dkms/mok.pub`, restart, choose **Enroll MOK**.

```bash
systemctl enable lkrg; systemctl restart lkrg
cat /proc/sys/lkrg/profile_validate /proc/sys/lkrg/profile_enforce; journalctl -k -b | grep LKRG | tail -5
```

If the machine does not start any more: press `e` in GRUB, add `nolkrg` to the `linux` line, Ctrl+X.

### Alerts

A small timer that looks every 5 minutes. For mail, put your address into `MAIL_TO` and install a working `mail` command.

```bash
mkdir -p /var/lib/host-hardening
cat > /usr/local/sbin/host-hardening-alert <<'E'
#!/bin/bash
MAIL_TO=''
cur=/var/lib/host-hardening/alert.cursor
new="$(journalctl -k --no-pager -o short-iso --cursor-file="$cur" 2>/dev/null | grep -E 'LKRG: (ALERT|FAULT|FATAL)' || true)"
[ -n "$new" ] || exit 0
printf '%s\n' "$new" | logger -p authpriv.alert -t lkrg-alert
if [ -n "$MAIL_TO" ] && command -v mail >/dev/null; then printf '%s\n' "$new" | mail -s "LKRG alert on $(uname -n)" "$MAIL_TO"; fi
E
chmod 700 /usr/local/sbin/host-hardening-alert
printf '[Unit]\nDescription=Report LKRG alerts\n[Service]\nType=oneshot\nExecStart=/usr/local/sbin/host-hardening-alert\n' > /etc/systemd/system/host-hardening-alert.service
printf '[Unit]\nDescription=Report LKRG alerts every 5 minutes\n[Timer]\nOnBootSec=2min\nOnUnitActiveSec=5min\n[Install]\nWantedBy=timers.target\n' > /etc/systemd/system/host-hardening-alert.timer
systemctl daemon-reload; systemctl enable --now host-hardening-alert.timer
```

### Later: enforce

Use the machine normally for some days. This must show **nothing**:

```bash
journalctl -k --since '14 days ago' | grep 'LKRG: ' | grep -Ev 'LKRG: (ALIVE|STATE|DYING)|ovl_dentry_is_whiteout'
```

Then let it stop attacks. In this mode it can kill a process or panic the machine:

```bash
case ${HV:?} in
  mixed) V="2 1 1"; echo 'options lkrg kint_validate=2 pcfi_validate=1 kint_enforce=1' > /etc/modprobe.d/lkrg.conf;;
  *)     V="3 2 2"; : > /etc/modprobe.d/lkrg.conf;;
esac
set -- $V
printf 'lkrg.profile_validate = %s\nlkrg.profile_enforce = %s\nlkrg.pcfi_validate = %s\nlkrg.msr_validate = 0\nlkrg.block_modules = 0\n' $1 $2 $3 > /etc/sysctl.d/01-lkrg.conf
echo 'kernel.panic = 60' >> /etc/sysctl.d/zz-host-hardening.conf         # restart one minute after a panic
sysctl -p /etc/sysctl.d/01-lkrg.conf; sysctl kernel.panic=60
```

## 15. Virtual machines

```bash
dnf -y install qemu-kvm libvirt virt-install virt-viewer edk2-ovmf swtpm swtpm-tools guestfs-tools
if [ ${P:?} = desktop ]; then dnf -y install virt-manager; fi
for d in qemu network nodedev nwfilter secret storage interface proxy; do systemctl enable --now virt${d}d.socket; done
virsh -c qemu:///system net-autostart default; virsh -c qemu:///system net-start default
virt-host-validate qemu
```

To manage VMs without a password, a user must be in the group `libvirt`. That equals root.

- **KVM:** nothing of this page needs to be weaker.
- **VirtualBox or VMware:** set `HV=mixed` and do part 14 again **before** you install them, because VirtualBox changes the running kernel. Keep hardened_malloc
  at mode 600. If VirtualBox says that VT-x is in use, close all KVM guests first.
- **Guests:** use `P=vm` inside them. Make a template with `virt-sysprep -d NAME --operations defaults,-ssh-userdir`.

## 16. Check

```bash
reboot
```

Then open a root shell, set `P` and `HV` again, and:

```bash
echo "== boot arguments: must show nothing"
for a in $(cat $B/boot-args); do grep -qwF -- "$a" /proc/cmdline || echo "missing: $a"; done
echo "== sysctl: must show nothing"
grep -hE '^-?[a-z]' /etc/sysctl.d/zz-host-hardening.conf | sed 's/^-//' | while IFS= read -r l; do k=${l%% =*}; v=${l#*= }; f=/proc/sys/${k//.//}; if [ -e $f ] && [ "$(cat $f)" != "$v" ]; then echo "$k is $(cat $f), not $v"; fi; done
echo "== IOMMU: must show names on real hardware"; ls /sys/class/iommu
echo "== SELinux: Enforcing"; getenforce
echo "== LKRG: 3 0 2, mixed: 2 0 1"; cat /proc/sys/lkrg/{profile_validate,profile_enforce,pcfi_validate} | paste -sd' '
echo "== hardened_malloc: one or more lines"; bash -c 'grep -m1 libhardened_malloc /proc/$$/maps'
echo "== SSH: no, no, mlkem or sntrup first"; sshd -T | grep -Ei '^(permitrootlogin|passwordauthentication|kexalgorithms)' | cut -c1-90
echo "== firewall: running"; firewall-cmd --state
echo "== PAM: both must be found"; grep -l pam_faillock /etc/pam.d/password-auth; grep -l pam_passwdqc /etc/pam.d/system-auth
echo "== updates: enabled"; systemctl is-enabled dnf-automatic.timer
echo "== kernels without modules: must show nothing"; for v in $(rpm -q kernel-core --qf '%{VERSION}-%{RELEASE}.%{ARCH}\n'); do rpm -q kernel-modules-$v > /dev/null || echo $v; done
echo "== audit: active"; systemctl is-active auditd
echo "== empty passwords: must show nothing"; awk -F: '($2 == "") {print $1}' /etc/shadow
```

The files have the same names as those of the script, so it can check your work too. It changes nothing except its own files in `/etc/host-hardening.conf` and `/var/lib/host-hardening`:

```bash
./rocky9-hardening.sh init $P HYPERVISOR=$HV
./rocky9-hardening.sh verify
```

Do not run its `apply` afterwards.

## 17. CIS and DISA STIG

The rules are applied with the roles of [ansible-lockdown](https://github.com/ansible-lockdown). Doing hundreds of rules by hand makes no sense.
**This changes the whole system and has no undo. Take a snapshot.** It has not been run to the end on Rocky Linux 9 with these values yet.

```bash
dnf -y install git python3.12 python3.12-pip            # the roles need Ansible 2.16, Rocky 9 has 2.14
mkdir -p /opt/ansible-lockdown; cd /opt/ansible-lockdown; python3.12 -m venv venv
venv/bin/pip install ansible-core==2.18.7 jmespath passlib netaddr
export LC_ALL=C.UTF-8 ANSIBLE_COLLECTIONS_PATH=/opt/ansible-lockdown/collections
for c in community.general:207ea056a76703f07d3e6f2dffad2feeb4d5d25a community.crypto:e58fe63dde2a684ca5803d092c8a34c7a94b6ead ansible.posix:4c6898ee6ef4e945f72ef3752203ed767a6e0e7f; do
  venv/bin/ansible-galaxy collection install --no-deps -p collections git+https://github.com/ansible-collections/${c%%:*}.git,${c#*:}; done
git clone -q https://github.com/ansible-lockdown/RHEL9-CIS && git -C RHEL9-CIS -c advice.detachedHead=false checkout -q 10ec76701bf3d1c4a12a580ced0109ab03ec4aca      # 2.5.0
git clone -q https://github.com/ansible-lockdown/RHEL9-STIG && git -C RHEL9-STIG -c advice.detachedHead=false checkout -q d01963d8216a156078a9dbcec7220b60d9eb955a      # 2.9.1
```

### CIS

Values, so that the role does not break what you use. **Put your user name into the first line:**

```bash
ME=YOUR_USER
cat > cis.yml <<E
rhel9cis_level_2: false
rhel9cis_rule_1_4_1: false
rhel9cis_crypto_policy_ansiblemanaged: false
rhel9cis_sshd_allowusers: "$ME"
rhel9cis_allow_authselect_updates: false
rhel9cis_authselect_custom_profile_name: cis_rocky
E
case ${P:?} in
  server) cat >> cis.yml <<'E'
rhel9cis_is_router: true
E
;;
  desktop) cat >> cis.yml <<'E'
rhel9cis_is_router: true
rhel9cis_rule_1_8_1: false
rhel9cis_rule_2_1_2: false
rhel9cis_rule_2_1_11: false
rhel9cis_rule_2_1_20: false
rhel9cis_rule_3_1_2: false
rhel9cis_rule_1_1_1_8: false
rhel9cis_rule_3_1_3: false
rhel9cis_rule_5_1_10: false
rhel9cis_config_aide: false
E
;;
esac
# passwords and lockout are done by part 9 already
grep -hoE '^rhel9cis_rule_5_3_[0-9_]+' RHEL9-CIS/defaults/main/main.yml | sort -u | sed 's/$/: false/' >> cis.yml
printf -- '- hosts: localhost\n  connection: local\n  roles: [/opt/ansible-lockdown/RHEL9-CIS]\n' > cis-play.yml
```

For level 2, change `rhel9cis_level_2` to `true`. If your user has no password (cloud image), add `rhel9cis_rule_5_2_4: false`, otherwise nobody can become root any more.

### DISA STIG

```bash
cat > stig.yml <<E
rhel_09_611160: false
rhel_09_611165: false
rhel_09_631015: false
rhel_09_271045: false
rhel_09_271050: false
rhel_09_433010: false
rhel_09_433015: false
rhel_09_433016: false
rhel_09_652055: false
rhel_09_411080: false
rhel_09_411090: false
rhel_09_291015: false
rhel_09_291020: false
rhel_09_291025: false
rhel_09_671010: false
rhel_09_671015: false
rhel_09_215105: false
rhel_09_672020: false
E
case ${P:?} in
  server) cat >> stig.yml <<'E'
rhel9stig_system_is_router: true
rhel_09_213105: false
E
;;
  desktop) cat >> stig.yml <<'E'
rhel9stig_system_is_router: true
rhel_09_213105: false
rhel9stig_gui_approved: true
rhel_09_291040: false
rhel_09_291010: false
rhel_09_291035: false
rhel9stig_use_aide: false
E
;;
esac
printf -- '- hosts: localhost\n  connection: local\n  roles: [/opt/ansible-lockdown/RHEL9-STIG]\n' > stig-play.yml
```

If your user has no password (cloud image), add `rhel_09_611085: false`.

### Run it

```bash
R=cis        # or stig
# audit only: downloads an audit program to /opt, changes no settings
venv/bin/ansible-playbook -i localhost, -e ansible_python_interpreter=/usr/bin/python3 -e @$R.yml -e audit_only=true -e setup_audit=true -e run_audit=true $R-play.yml
```

```bash
# apply
tar -C / -czf $B/etc-before-$R.tar.gz etc
venv/bin/ansible-playbook -i localhost, -e ansible_python_interpreter=/usr/bin/python3 -e @$R.yml $R-play.yml
sshd -t && echo "sshd ok"
```

Before you log out, test a **new** SSH login and `sudo`. SSH now accepts only `$ME`. Then do parts 4 to 14 again, so that the values of this page win, and restart.

## 18. Audit with OpenSCAP

It only reads. Rules that do not fit are skipped.

```bash
dnf -y install openscap-scanner openscap-utils scap-security-guide
mkdir -p $B/scap; cd $B/scap
D=/usr/share/xml/scap/ssg/content; DS=$(grep -l 'cpe:/o:rocky:rocky:9' $D/ssg-rl9-ds.xml $D/ssg-*9-ds.xml 2>/dev/null | head -1)
# without rules for Rocky, the RHEL file calls every rule "not applicable". A copy without that check works
if [ -z "$DS" ]; then sed -E 's|<([a-z0-9.-]+:)?platform idref="cpe:/o:redhat:enterprise_linux:9(\.[0-9]+)?"/>||g' $D/ssg-rhel9-ds.xml > ssg-local-ds.xml; DS=$PWD/ssg-local-ds.xml; fi
echo $DS; oscap info --profiles $DS
```

| | CIS level 1 | CIS level 2 | STIG | CUI |
|---|---|---|---|---|
| Server, guest | `cis_server_l1` | `cis` | `stig` | `cui` |
| Desktop | `cis_workstation_l1` | `cis_workstation_l2` | `stig_gui` | `cui` |

```bash
PROF=cis_server_l1        # from the table
SKIP="install_smartcard_packages sssd_enable_smartcards sssd_enable_certmap sssd_enable_user_cert sssd_has_trust_anchor sssd_certification_path_trust_anchor
 sssd_certificate_verification smartcard_pam_enabled smartcard_configure_ca smartcard_configure_cert_checking smartcard_configure_crl
 dconf_gnome_lock_screen_on_smartcard_removal rsyslog_remote_loghost systemd_journal_upload_url systemd_journal_upload_server_tls auditd_offload_logs
 aide_build_database auditd_data_disk_full_action auditd_data_disk_error_action auditd_data_disk_full_action_stig auditd_data_disk_error_action_stig
 auditd_data_retention_admin_space_left_action banner_etc_issue banner_etc_issue_net banner_etc_profiled_ssh_confirm dconf_gnome_banner_enabled
 dconf_gnome_login_banner_text sshd_enable_warning_banner sshd_enable_warning_banner_net ensure_redhat_gpgkey_installed
 installed_OS_is_vendor_supported package_fapolicyd_installed service_fapolicyd_enabled fapolicy_default_deny sysctl_net_ipv4_conf_all_rp_filter
 package_ufw_removed package_nftables_installed service_nftables_enabled set_nftables_table set_nftables_base_chain set_nftables_loopback_traffic
 nftables_ensure_default_deny_policy nftables_rules_permanent sysctl_crypto_fips_enabled is_fips_mode_enabled aide_use_fips_hashes
 configure_crypto_policy crypto_policy_not_overridden configure_bind_crypto_policy harden_sshd_ciphers_openssh_conf_crypto_policy
 harden_sshd_ciphers_opensshserver_conf_crypto_policy harden_sshd_macs_openssh_conf_crypto_policy harden_sshd_macs_opensshserver_conf_crypto_policy
 package_usbguard_installed service_usbguard_enabled usbguard_generate_policy configure_usbguard_auditbackend configure_custom_crypto_policy_cis
 accounts_password_pam_pwquality_enabled accounts_password_pam_pwquality_password_auth accounts_password_pam_pwquality_system_auth
 accounts_password_pam_pwquality_retry package_pam_pwquality_installed accounts_password_pam_minlen accounts_password_pam_minclass
 accounts_password_pam_dcredit accounts_password_pam_dictcheck accounts_password_pam_difok accounts_password_pam_enforce_local
 accounts_password_pam_enforce_root accounts_password_pam_enforcing accounts_password_pam_lcredit accounts_password_pam_ucredit
 accounts_password_pam_ocredit accounts_password_pam_maxclassrepeat accounts_password_pam_maxrepeat accounts_password_pam_maxsequence
 accounts_password_pam_retry"
case ${P:?} in
  server) SKIP="$SKIP sysctl_net_ipv4_ip_forward sysctl_net_ipv4_conf_all_forwarding sysctl_net_ipv4_conf_default_forwarding sysctl_net_ipv6_conf_all_forwarding
 sysctl_net_ipv6_conf_default_forwarding set_ufw_default_rule kernel_module_overlayfs_disabled mount_option_home_noexec
 sysctl_user_max_user_namespaces sysctl_user_max_user_namespaces_no_remediation";;
  desktop) SKIP="$SKIP kernel_module_squashfs_disabled kernel_module_udf_disabled wireless_disable_interfaces xwayland_disabled service_avahi-daemon_disabled
 service_cups_disabled package_cups_removed package_avahi_removed package_rsync_removed package_tuned_removed dconf_gnome_disable_automount
 dconf_gnome_disable_restart_shutdown sysctl_net_ipv4_ip_forward sysctl_net_ipv4_conf_all_forwarding sysctl_net_ipv4_conf_default_forwarding
 sysctl_net_ipv6_conf_all_forwarding sysctl_net_ipv6_conf_default_forwarding set_ufw_default_rule kernel_module_overlayfs_disabled
 mount_option_home_noexec sysctl_user_max_user_namespaces sysctl_user_max_user_namespaces_no_remediation kernel_module_usb-storage_disabled
 kernel_module_bluetooth_disabled service_bluetooth_disabled sshd_disable_forwarding";;
esac
SKIP="$SKIP $(grep -oE 'content_rule_accounts_passwords_pam_faillock_[a-z_]+' $DS | sed 's/content_rule_//' | sort -u | tr '\n' ' ')"      # done by part 9 in another way
U=(); for r in $SKIP; do if grep -q "content_rule_$r\"" $DS; then U+=(-u $r); fi; done
ID=xccdf_org.ssgproject.content_profile_${PROF}_tailored
autotailor "${U[@]}" -p $ID --title "$PROF tailored" -o tailoring.xml $DS $PROF
oscap xccdf eval --tailoring-file tailoring.xml --profile $ID --results results.xml --report report.html $DS > scan.log 2>&1; echo "code $?"
tr -d '\r' < scan.log | awk '$1=="Rule"{r=$2} $1=="Result"&&$2=="fail"{sub(/.*content_rule_/,"",r); print r}' | sort > failed-$(date +%F).txt
wc -l failed-*.txt
```

Code 0 or 2 is normal. Open `report.html` in a browser. Compare two scans with `diff failed-OLD.txt failed-NEW.txt`.

## 19. GRUB password, Secure Boot

**GRUB password.** Normal starts stay free, editing an entry needs the user `root` and this password:

```bash
grub2-setpassword
```

**Secure Boot** works with the normal kernel and the key from part 14. It must stay off for the hardened kernel, which is not signed yet.

**FIPS:** best at installation with `fips=1`. `fips-mode-setup --enable` on a running system is deprecated by Red Hat. ed25519 keys and post-quantum SSH stop working.
Leave out the crypto policy and the `KexAlgorithms` line then.

## 20. Undo

```bash
systemctl disable --now lkrg; systemctl disable --now host-hardening-alert.timer; systemctl disable --now host-hardening-aide.timer
if [ -d /proc/sys/lkrg ]; then modprobe -r lkrg; fi
rm -f /etc/ld.so.preload /etc/sysctl.d/{zz-host-hardening,80-hardened_malloc,01-lkrg}.conf /etc/modprobe.d/{host-hardening,lkrg}.conf
rm -f /etc/systemd/coredump.conf.d/host-hardening.conf /etc/security/limits.d/99-host-hardening.conf
rm -f /etc/ssh/sshd_config.d/00-host-hardening.conf /etc/audit/rules.d/60-host-hardening.rules
rm -f /usr/local/sbin/host-hardening-alert /etc/systemd/system/host-hardening-* /etc/systemd/system/*.service.d/host-hardening-malloc.conf
systemctl disable --now dnf-automatic.timer
tar -C / -xzf $B/etc-before.tar.gz etc/security/faillock.conf
D=""; for a in $(cat $B/boot-args); do grep -qwF -- "$a" $B/cmdline.before || D="$D $a"; done; grubby --update-kernel=ALL --remove-args="${D# }"
update-crypto-policies --set "$(cat $B/crypto-policy.before)"
while read -r f v x; do if [ $v = unknown ]; then v=public; fi; control $f $v; done < $B/control.before
authselect select $(cat $B/authselect.before) --force
while read -r m o p; do if [ -e $p ]; then chown $o $p; chmod $m $p; fi; done < $B/suid.before
rpm --setcaps $(rpm -qf /usr/bin/newuidmap)
systemctl daemon-reload; systemctl reload sshd
```

Restart afterwards. Packages, repositories, the firewall, USBGuard and the changes of ansible-lockdown stay. `$B/etc-before.tar.gz` has the whole old `/etc`.

## What was tested

Compared with the script, on small throwaway systems, for all three profiles:

- **Same result:** the settings files of parts 4, 5, 6, 8, 9, 10 and 12, the log mode of part 14, and the complete kernel configuration of part 3.5
  (for a host and a guest). The signature check of part 3.3 worked.
- **Not covered there:** SIG's `control` did not know `password-policy` and `password-hash` on that system, so these lines of part 9 are untested.
  `control mount restricted` failed there too, part 8 says what to do then.
- **Not run:** the whole page from top to bottom on a real Rocky Linux 9 machine, the package installation, and parts 15 to 20.

What the scripts themselves were tested for is in [README-scripts.md](README-scripts.md). Use a virtual machine first.
