# Ubuntu 24.04 by hand

Everything the scripts and playbooks do, as plain commands. Same values, same file names.
Read [README.md](README.md) for the reasons behind the settings.

**Use one way per machine: this page, or the scripts, or the playbooks.**

| Part | |
|---|---|
| [1. Prepare](#1-prepare) | backup, root shell, your choices |
| [2. Repositories and packages](#2-repositories-and-packages) | |
| [3. Hardened kernel](#3-hardened-kernel-optional) | optional, takes the longest |
| [4. sysctl](#4-sysctl) to [6. Boot arguments](#6-boot-arguments) | KSPP settings |
| [7. AppArmor](#7-apparmor) | |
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
sudo apt update && sudo apt full-upgrade && sudo reboot
```

Your user must be in the group `sudo` and have a password. If `sudo` is missing, do this once as root: `apt install sudo && adduser YOUR_USER sudo`.
On real hardware, look that `intel-microcode` or `amd64-microcode` is installed. Ubuntu normally does that itself.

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
```

## 2. Repositories and packages

```bash
apt-get -y install software-properties-common; add-apt-repository -y universe       # GCC 14 and Podman are in universe
apt-get update
apt-get -y install git mokutil apparmor apparmor-utils ufw auditd unattended-upgrades passwdqc libpam-passwdqc
case ${P:?} in
  server) apt-get -y install openssh-server podman;;
  vm)     apt-get -y install openssh-server;;
  desktop) apt-get -y install podman;;
esac
if [ ${P:?} != desktop ]; then apt-get -y install --no-install-recommends aide aide-common; fi    # with "recommends" it brings a mail server
```

## 3. Hardened kernel (optional)

Skip this part if you want to keep the normal kernel, everything else works without it. You have two choices:

- **A. Ubuntu's own 6.8 kernel with the hardening patch of anthraxx.** The normal choice. Ubuntu's security updates are in the source. The patch is made for 6.8.12,
  is from June 2024 and gets no updates any more, so the fixes come from Ubuntu and the hardening from the patch.
- **B. A long-term kernel of kernel.org with the same patch**, which anthraxx updates himself: 6.6 is the closest, 6.12 a newer one. Take it if A does not work for you.
  It has no changes by Ubuntu.

If your Ubuntu runs a newer kernel (HWE, look at `uname -r`), 6.8 may lack a driver for very new hardware. Part 3.8 tries it for one start only.

**Secure Boot must be off, this kernel is not signed.** Build it as your normal user, in one terminal, block by block. Stop at the first error.

### 3.1 Tools

```bash
sudo apt-get -y install build-essential bc bison flex libssl-dev libelf-dev libdw-dev rsync cpio kmod debhelper python3 perl git gnupg xz-utils zstd ca-certificates
sudo apt-get -y install patch curl bzip2
```

### 3.2 Which source

```bash
set +H
W=~/hardened-kernel; mkdir -p $W/packages $W/gnupg $W/ubuntu; chmod 700 $W/gnupg
```

**A. Ubuntu's own kernel**, the newest version that apt knows:

```bash
UV=$(apt-cache madison linux-source-6.8.0 | awk '{print $3}' | sort -V | tail -1); ABI=${UV#*-}; ABI=${ABI%.*}
SRC=$W/src-v$UV; REL=6.8.12-$ABI-hardened1; echo "$UV $REL"
```

**Or B. the long-term kernel:**

```bash
S=6.6          # or 6.12
TAG=$(git ls-remote --tags --refs https://github.com/anthraxx/linux-hardened "v$S.*" | sed 's#.*refs/tags/##' | grep -E "^v${S/./[.]}[.][0-9]+-hardened[0-9]+$" | sort -V | tail -1)
SRC=$W/src-$TAG; REL=${TAG#v}; echo "$TAG"
```

For both:

```bash
cat > $W/env.sh <<E
set +H
W=$W; SRC=$SRC; REL=$REL; UV=${UV:-}; TAG=${TAG:-}; V=host; N=1
KV=\$REL-\$V; if [ \$N != 1 ]; then KV=\$KV.\$N; fi; OUT=\$W/build-\$KV
mk() { make -C "\$SRC" O="\$OUT" LOCALVERSION= CC=gcc "\$@"; }
E
. $W/env.sh; mkdir -p $SRC $OUT; echo $KV
```

- In a new terminal, run `. ~/hardened-kernel/env.sh` first.
- For a **guest**, change `V=host` to `V=vm` in that file and load it again.
- To build the same version again, set `N=2`. It installs next to the first one.

### 3.3 Source, with signature check

The key of anthraxx (Levente Polyak):

```bash
cat > $W/gnupg/anthraxx.asc <<'E'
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
E
export GNUPGHOME=$W/gnupg
gpg --batch --import $GNUPGHOME/anthraxx.asc
```

#### A. Ubuntu's own kernel

First the patch and its signature:

```bash
cd $W/ubuntu; F=linux-hardened-v6.8.12-hardened1.patch
for f in $F $F.sig; do curl -fsSLO --retry 5 https://github.com/anthraxx/linux-hardened/releases/download/v6.8.12-hardened1/$f; done
gpg --batch --status-fd 1 --verify $F.sig $F 2>/dev/null | grep -E 'VALIDSIG|BADSIG|ERRSIG|REVKEYSIG'
echo "56176e7d661e02943ba046180bc60ecd39976bd9aa09f546e1c69315bd491bbb  $F" | sha256sum -c
```

You must see **one** line with `VALIDSIG` that ends with `E240B57E2C4630BA768E2F26FC1B547C8D8172C8`, no `BADSIG`, `ERRSIG` or `REVKEYSIG`, and `OK`. Otherwise stop.

The patch was made for the kernel of kernel.org. Ubuntu has changed a few of the same places, so the patch file needs small changes. They leave out what Ubuntu has
already (the switches for user namespaces and perf) and adjust nine files where the patch sits next to Ubuntu's own changes. `+` and `-` below are changes to the **patch**, not to the kernel:

```bash
cat > adapt.diff <<'E'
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
E
patch -s -F0 -o $F.ubuntu $F adapt.diff && echo "patch file ok"
```

Now Ubuntu's source, about 360 MB. apt checks it:

```bash
apt-get download linux-source-6.8.0=$UV
dpkg-deb --fsys-tarfile linux-source-6.8.0_${UV}_all.deb | tar -xO ./usr/src/linux-source-6.8.0/linux-source-6.8.0.tar.bz2 | tar -xj -C $SRC --strip-components=1
patch -d $SRC -p1 -f -F0 --dry-run < $F.ubuntu > patch.log && echo "it fits"
```

`-F0` means that every place must match exactly. If it does **not** say `it fits`, Ubuntu has changed something since this page was written. Look at it with
`grep -E 'FAILED|fuzz' patch.log`, then try the same line with `-F1`, which accepts one changed line at the edge of a place. If that fits, use `-F1` below too.
If not, delete the folder `$SRC` and start again at 3.2 with `UV=6.8.0-163.163`, which was tested, or with choice B. Never go on with a half patched source.

```bash
patch -d $SRC -p1 -f -F0 --no-backup-if-mismatch < $F.ubuntu > patch.log && echo "source ok"; grep -c '^patching file' patch.log
sed -i "s/^EXTRAVERSION = -hardened1$/EXTRAVERSION = -${REL#6.8.12-}/" $SRC/Makefile
rm linux-source-6.8.0_${UV}_all.deb; cd $W
```

It must say `source ok` and `91`.

#### B. The long-term kernel

About 280 MB. Run the second line again if the download breaks off.

```bash
git init -q $SRC
git -C $SRC fetch --depth 1 https://github.com/anthraxx/linux-hardened refs/tags/$TAG:refs/tags/$TAG
git -C $SRC verify-tag --raw $TAG 2>&1 | grep -E 'VALIDSIG|BADSIG|ERRSIG|REVKEYSIG'
git -C $SRC cat-file tag $TAG | sed -n '1,/^$/s/^tag //p'
```

You must see **one** line with `VALIDSIG` that ends with `E240B57E2C4630BA768E2F26FC1B547C8D8172C8`, no `BADSIG`, `ERRSIG` or `REVKEYSIG`,
and then the name of the release you asked for. Otherwise stop and do not use this source.

```bash
git -C $SRC -c advice.detachedHead=false checkout -q -f $TAG
```

### 3.4 Base configuration

Ubuntu's own configuration of its 6.8 kernel, also for choice B. If your machine runs a newer HWE kernel, it comes from the package:

```bash
BASE=$(find /boot -maxdepth 1 -name 'config-6.8.0-*-generic' | sort -V | tail -1)
if [ -z "$BASE" ]; then
  P68=$(apt-cache madison linux-source-6.8.0 | awk '{print $3}' | sort -V | tail -1); K=${P68%.*}-generic; cd $W/ubuntu
  apt-get download linux-modules-$K=$P68
  dpkg-deb --fsys-tarfile linux-modules-${K}_${P68}_amd64.deb | tar -xO ./boot/config-$K > config-$K; BASE=$PWD/config-$K; cd $W
fi
echo $BASE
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
NEED="KPROBES KALLSYMS KALLSYMS_ALL JUMP_LABEL MODULES MODULE_UNLOAD USER_NS PID_NS NET_NS CGROUPS CGROUP_BPF MEMCG IKCONFIG SECURITY_APPARMOR"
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
 WATCHDOG_PRETIMEOUT_GOV IP_SCTP RDS TIPC AF_RXRPC UBUNTU_ODM_DRIVERS"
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
D=${KV%%-*}-$N
mk -j$(nproc) KDEB_PKGVERSION=$D bindeb-pkg > $OUT/build.log 2>&1; echo "code $?"; tail -2 $OUT/build.log
```

`code 0` is good. Watch it in another terminal with `tail -f ~/hardened-kernel/build-*/build.log`. `Killed` means too little memory: use `-j2`.

```bash
mv $W/linux-image-${KV}_${D}_amd64.deb $W/linux-headers-${KV}_${D}_amd64.deb $W/packages/
rm -f $W/linux-libc-dev_${D}_*.deb          # it would replace the one of Ubuntu
ls -lh $W/packages
```

### 3.7 Install, your old kernel stays the default

Headers first, so that DKMS can build when the kernel package runs its scripts:

```bash
sudo dpkg -i $W/packages/linux-headers-${KV}_${D}_amd64.deb $W/packages/linux-image-${KV}_${D}_amd64.deb
if command -v dkms > /dev/null; then sudo dkms autoinstall -k $KV; fi
if [ "$(findmnt -no FSTYPE /)" = zfs ] || [ ! -e /boot/initrd.img-$KV ]; then sudo update-initramfs -c -k $KV || sudo update-initramfs -u -k $KV; fi
```

GRUB must start the kernel you choose, not the one with the highest number:

```bash
printf 'GRUB_DEFAULT=saved\n' | sudo tee /etc/default/grub.d/98-hardened-kernel.cfg
sudo update-grub
entry() { local s e; s=$(sudo grep -oE "gnulinux-advanced-[^' ]+" /boot/grub/grub.cfg | head -1); e=$(sudo grep -oE "gnulinux-$1-advanced-[^' ]+" /boot/grub/grub.cfg | head -1); echo "$s>$e"; }
entry $(uname -r)                              # must show two names with ">" between them
sudo grub-set-default "$(entry $(uname -r))"
```

With ZFSBootMenu or systemd-boot leave this block out, and choose the kernel in that menu.

Check before you restart. **Both lines must say ok:**

```bash
ls /boot/init*$KV* > /dev/null && echo "initramfs ok"
modinfo -k $KV $(findmnt -no FSTYPE /) > /dev/null && echo "root file system ok"
while read -r m x; do modinfo -k $KV $m > /dev/null 2>&1 || echo "loaded now, but missing in the new kernel: $m"; done < /proc/modules
```

A missing module matters only if you use it. Modules from DKMS (`zfs`, `nvidia`, `vboxdrv`) must support 6.8.
Ubuntu's ready-made `zfs.ko` belongs to Ubuntu's kernels only. With ZFS, install `zfs-dkms` before this part.

### 3.8 Try it once

If it hangs, switch the machine off and on: the old kernel starts again. This does not work when `/boot` is on ZFS or Btrfs, and may not work on
LVM or an encrypted `/boot`. Choose the kernel by hand in the menu there.

```bash
sudo grub-reboot "$(entry $KV)"
sudo reboot
```

When all is well, make it the default. Do this while the new kernel is running:

```bash
uname -r
entry() { local s e; s=$(sudo grep -oE "gnulinux-advanced-[^' ]+" /boot/grub/grub.cfg | head -1); e=$(sudo grep -oE "gnulinux-$1-advanced-[^' ]+" /boot/grub/grub.cfg | head -1); echo "$s>$e"; }
sudo grub-set-default "$(entry $(uname -r))"
```

**Updates are your job.** Run `sudo apt update` and part 3.2 every week. If a newer version shows up, build again. After every new kernel do parts 6 and 14 again.
Delete old build files with `rm -rf ~/hardened-kernel/src-v* ~/hardened-kernel/build-*`.

To remove an old hardened kernel, while another one runs:

```bash
dpkg -l 'linux-image-*hardened*'
sudo apt purge linux-image-VERSION linux-headers-VERSION && sudo update-grub
```

## 4. sysctl

From here on in the **root shell** with `P` and `HV` set (part 1).

```bash
F=/etc/sysctl.d/zz-host-hardening.conf
cat > $F <<'E'
# a "-" in front: skip it quietly when the kernel does not have it
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.perf_event_paranoid = 4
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

`log_martians` is missing on purpose: `ufw` sets it itself at every start.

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
mkdir -p /etc/default/grub.d
printf 'GRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX %s"\n' "$A" > /etc/default/grub.d/99-host-hardening.cfg
update-grub
```

If the machine does not start: press `e` in GRUB, remove the arguments once, Ctrl+X. Black screen with Intel graphics: use `intel_iommu=on,igfx_off`.

## 7. AppArmor

```bash
cat /sys/module/apparmor/parameters/enabled
```

It must say `Y`. If not, remove `apparmor=0` from the boot arguments.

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
`dpkg-statoverride` also keeps them after updates:

```bash
S="/usr/bin/chage /usr/bin/gpasswd /usr/bin/newgrp /usr/bin/chfn /usr/bin/chsh /usr/bin/expiry /usr/bin/write"
if [ ${P:?} != desktop ]; then S="$S /usr/bin/mount /usr/bin/umount /usr/sbin/unix_chkpwd"; fi
if [ $P = vm ]; then S="$S /usr/bin/newuidmap /usr/bin/newgidmap"; fi
for p in $S; do if [ -u $p ] || [ -g $p ]; then dpkg-statoverride --update --add root root 0755 $p && echo $p >> $B/suid.ours; fi; done
```

## 9. Passwords

A mistake here can lock you out. **Keep a second root shell open** until you have tested `sudo` and a new login.

Lock an account for 15 minutes after 5 wrong passwords, never root:

```bash
printf 'deny = 5\nunlock_time = 900\nfail_interval = 900\naudit\nsilent\n' > /etc/security/faillock.conf
```

```bash
sed -E -i 's|(pam_passwdqc\.so)[[:space:]]*$|\1 config=/etc/passwdqc.conf|' /usr/share/pam-configs/passwdqc
printf 'Name: Account lockout, record failures\nDefault: yes\nPriority: 0\nAuth-Type: Primary\nAuth:\n\t[default=die]\tpam_faillock.so authfail\n' > /usr/share/pam-configs/faillock
printf 'Name: Account lockout, check and reset\nDefault: yes\nPriority: 1024\nAuth-Type: Primary\nAuth:\n\trequisite\tpam_faillock.so preauth\nAccount-Type: Primary\nAccount:\n\trequired\tpam_faillock.so\n' > /usr/share/pam-configs/faillock_notify
pam-auth-update --package --enable passwdqc faillock faillock_notify
grep -E 'faillock|passwdqc' /etc/pam.d/common-auth /etc/pam.d/common-account /etc/pam.d/common-password
```

You must see `preauth` and `authfail` in `common-auth`, and `passwdqc` in `common-password`. A slower hash for new passwords, about 128 MB per login:

```bash
if [ ${P:?} != vm ]; then sed -E -i '/pam_unix\.so/{s/ rounds=[0-9]+//;s/[[:space:]]*$/ rounds=8/}' /etc/pam.d/common-password; fi
```

Test now, in another terminal: `sudo -k; sudo true`. The new hash is used when you change a password. Locked out: `faillock --user NAME --reset`.

## 10. SSH server

Desktops without an SSH server skip this part. Passwords are turned off below, so **your key must already work**.

```bash
for u in $(getent group wheel sudo | cut -d: -f4 | tr ',' ' '); do ls -l $(getent passwd $u | cut -d: -f6)/.ssh/authorized_keys; done
```

If no file is shown, put your key there first, or delete the two lines with `PasswordAuthentication` and `KbdInteractiveAuthentication` below.

```bash
mkdir -p /run/sshd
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
systemd-run --on-active=5min --unit=ssh-rollback /bin/sh -c 'rm -f /etc/ssh/sshd_config.d/00-host-hardening.conf; systemctl reload ssh'
systemctl reload ssh
```

Open a **new** login from another terminal. If it works, keep the settings:

```bash
systemctl stop ssh-rollback.timer
```

## 11. Firewall

```bash
for p in $(sshd -T 2>/dev/null | awk '$1=="port" {print $2}'); do ufw limit $p/tcp; done       # SSH first, with a rate limit
ufw default deny incoming; ufw default allow outgoing
ufw --force enable
ufw status verbose
```

If `ufw` cannot start on a small self-built kernel, a netfilter module is missing: build it without the "small build" block of part 3.5.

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
printf 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\nUnattended-Upgrade::Automatic-Reboot "false";\n' > /etc/apt/apt.conf.d/52-host-hardening
```

**Optional, USBGuard:** only the USB devices that are plugged in now will work. Plug in your keyboard and mouse first.

```bash
ln -sf /dev/null /etc/systemd/system/usbguard.service       # the package would block devices as soon as it is installed
apt-get -y install usbguard
rm -f /etc/systemd/system/usbguard.service; systemctl daemon-reload
usbguard generate-policy > /etc/usbguard/rules.conf; chmod 600 /etc/usbguard/rules.conf; cat /etc/usbguard/rules.conf
```

Start it only when your keyboard is in the list: `systemctl enable --now usbguard`.

**Optional, a text before login:** write it into `/etc/issue` and `/etc/issue.net`, and add `Banner /etc/issue.net` to the SSH file of part 10.

**AIDE** shows which system files were changed. Servers and guests. Do this **last**, when everything else is finished:

```bash
aideinit -y -f
if [ ! -e /var/lib/aide/aide.db ]; then cp /var/lib/aide/aide.db.new /var/lib/aide/aide.db; fi
systemctl enable --now dailyaidecheck.timer
```

Keep a copy of the database on another machine.

## 13. hardened_malloc

Debian has no package, so build the fixed release 2026121600:

```bash
apt-get -y install gcc-14 g++-14 make git
```

```bash
cd /root; git init -q hm; cd hm
git fetch -q --depth 1 https://github.com/GrapheneOS/hardened_malloc refs/tags/2026121600
git checkout -q d84693b1e0cf48f1308d672da9824205a967d97b && echo "source ok"
```

Only if it says `source ok`:

```bash
for v in default light; do make -s CC=gcc-14 CXX=g++-14 VARIANT=$v CONFIG_NATIVE=false CONFIG_WERROR=false; done
# a new file and then a rename, so programs that use the old one keep running
for f in out/libhardened_malloc.so out-light/libhardened_malloc-light.so; do install -m 755 $f /usr/lib/x86_64-linux-gnu/.hm.new; mv -f /usr/lib/x86_64-linux-gnu/.hm.new /usr/lib/x86_64-linux-gnu/$(basename $f); done
cd /root; rm -rf /root/hm
```

Desktops take the light variant, the others the strong one. **Test it before every root program depends on it:**

```bash
case ${P:?} in desktop) L=/usr/lib/x86_64-linux-gnu/libhardened_malloc-light.so;; *) L=/usr/lib/x86_64-linux-gnu/libhardened_malloc.so;; esac
echo 'vm.max_map_count = 1048576' > /etc/sysctl.d/80-hardened_malloc.conf; /usr/lib/systemd/systemd-sysctl /etc/sysctl.d/80-hardened_malloc.conf
LD_PRELOAD=$L /bin/sh -c 'grep -q libhardened_malloc /proc/$$/maps && echo works'
```

Only if it says `works`:

```bash
for u in sssd.service php8.3-fpm.service pcsd.service; do      # these mix allocators and are known to break
  if systemctl cat $u > /dev/null 2>&1; then mkdir -p /etc/systemd/system/$u.d; printf '[Service]\nEnvironment=LD_PRELOAD=/lib/x86_64-linux-gnu/libc.so.6\n' > /etc/systemd/system/$u.d/host-hardening-malloc.conf; fi; done
systemctl daemon-reload
echo $L > /etc/ld.so.preload; chmod 600 /etc/ld.so.preload
```

- **Mode 600** means that only programs started by root get it. With `chmod 644` every program gets it: slower, and some break. Never do that with VirtualBox or VMware.
- **One program with it:** `LD_PRELOAD=/usr/lib/x86_64-linux-gnu/libhardened_malloc-light.so PROGRAM`
- **One root program without it:** `LD_PRELOAD=/lib/x86_64-linux-gnu/libc.so.6 PROGRAM`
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

```bash
K=$(uname -r)
apt-get -y install dkms gcc make gawk libelf-dev openssl git
case $K in
  *-hardened*)    ls /lib/modules/$K/build/Makefile;;      # from part 3.7
  *-aws|*-azure|*-gcp|*-oracle|*-kvm) apt-get -y install linux-headers-$K linux-headers-${K##*-};;
  *) if dpkg -s linux-image-generic-hwe-24.04 > /dev/null 2>&1; then H=linux-headers-generic-hwe-24.04; else H=linux-headers-generic; fi; apt-get -y install linux-headers-$K $H;;
esac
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

With **Secure Boot** and the normal kernel, make a key **before** `dkms build` and enroll it once: `apt-get -y install shim-signed; SHIM_NOTRIGGER=y update-secureboot-policy --new-key`,
then `mokutil --import /var/lib/shim-signed/mok/MOK.der`, restart, choose **Enroll MOK**.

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
apt-get -y install qemu-system-x86 qemu-utils libvirt-daemon-system libvirt-clients virtinst ovmf swtpm swtpm-tools
if [ ${P:?} = desktop ]; then apt-get -y install virt-manager; fi
virsh -c qemu:///system net-autostart default; virsh -c qemu:///system net-start default
virt-host-validate qemu
```

To manage VMs without a password, a user must be in the group `libvirt`. That equals root.
Ubuntu puts every user of the group `sudo` into it by itself. To get password prompts instead: `gpasswd -d YOUR_USER libvirt`.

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
for a in $(sed -n 's/.*GRUB_CMDLINE_LINUX //; s/"$//p' /etc/default/grub.d/99-host-hardening.cfg); do grep -qwF -- "$a" /proc/cmdline || echo "missing: $a"; done
echo "== sysctl: must show nothing"
grep -hE '^-?[a-z]' /etc/sysctl.d/zz-host-hardening.conf | sed 's/^-//' | while IFS= read -r l; do k=${l%% =*}; v=${l#*= }; f=/proc/sys/${k//.//}; if [ -e $f ] && [ "$(cat $f)" != "$v" ]; then echo "$k is $(cat $f), not $v"; fi; done
echo "== IOMMU: must show names on real hardware"; ls /sys/class/iommu
echo "== AppArmor: Y"; cat /sys/module/apparmor/parameters/enabled
echo "== LKRG: 3 0 2, mixed: 2 0 1"; cat /proc/sys/lkrg/{profile_validate,profile_enforce,pcfi_validate} | paste -sd' '
echo "== hardened_malloc: one or more lines"; bash -c 'grep -m1 libhardened_malloc /proc/$$/maps'
echo "== SSH: no, no, mlkem or sntrup first"; sshd -T | grep -Ei '^(permitrootlogin|passwordauthentication|kexalgorithms)' | cut -c1-90
echo "== firewall: active"; ufw status | head -1
echo "== PAM: both must be found"; grep -l 'pam_faillock.so preauth' /etc/pam.d/common-auth; grep -l pam_passwdqc /etc/pam.d/common-password
echo "== updates: 1"; apt-config dump APT::Periodic::Unattended-Upgrade
echo "== audit: active"; systemctl is-active auditd
echo "== empty passwords: must show nothing"; awk -F: '($2 == "") {print $1}' /etc/shadow
```

The files have the same names as those of the script, so it can check your work too. It changes nothing except its own files in `/etc/host-hardening.conf` and `/var/lib/host-hardening`:

```bash
./ubuntu2404-hardening.sh init $P HYPERVISOR=$HV
./ubuntu2404-hardening.sh verify
```

Do not run its `apply` afterwards.

## 17. CIS and DISA STIG

The rules are applied with the roles of [ansible-lockdown](https://github.com/ansible-lockdown). Doing hundreds of rules by hand makes no sense.
**This changes the whole system and has no undo. Take a snapshot.** It has not been run to the end on Ubuntu 24.04 with these values yet.

```bash
apt-get -y install git python3 python3-venv python3-apt
mkdir -p /opt/ansible-lockdown; cd /opt/ansible-lockdown; python3 -m venv venv
venv/bin/pip install ansible-core==2.18.7 jmespath passlib netaddr
export LC_ALL=C.UTF-8 ANSIBLE_COLLECTIONS_PATH=/opt/ansible-lockdown/collections
for c in community.general:207ea056a76703f07d3e6f2dffad2feeb4d5d25a community.crypto:e58fe63dde2a684ca5803d092c8a34c7a94b6ead ansible.posix:4c6898ee6ef4e945f72ef3752203ed767a6e0e7f; do
  venv/bin/ansible-galaxy collection install --no-deps -p collections git+https://github.com/ansible-collections/${c%%:*}.git,${c#*:}; done
git clone -q https://github.com/ansible-lockdown/UBUNTU24-CIS && git -C UBUNTU24-CIS -c advice.detachedHead=false checkout -q 976beb8b2d15faee0dcb61c80aa0dfed2634e24e      # 2.0.0
git clone -q https://github.com/ansible-lockdown/UBUNTU24-STIG && git -C UBUNTU24-STIG -c advice.detachedHead=false checkout -q c3176df55eaf3885e9fcdf283a9cf2ae47066e36      # 1.6.0
```

### CIS

Values, so that the role does not break what you use. **Put your user name into the first line:**

```bash
ME=YOUR_USER
cat > cis.yml <<E
ubtu24cis_level_2: false
ubtu24cis_disruption_high: false
ubtu24cis_rule_1_4_1: false
ubtu24cis_rule_1_1_1_7: false
ubtu24cis_sshd_allow_users: "$ME"
E
case ${P:?} in
  server) cat >> cis.yml <<'E'
ubtu24cis_is_router: true
ubtu24cis_rule_1_1_1_6: false
ubtu24cis_rule_4_1_5: false
E
;;
  desktop) cat >> cis.yml <<'E'
ubtu24cis_is_router: true
ubtu24cis_rule_1_1_1_6: false
ubtu24cis_rule_4_1_5: false
ubtu24cis_desktop_required: true
ubtu24cis_rule_1_7_4: false
ubtu24cis_rule_1_7_7: false
ubtu24cis_rule_2_1_3: false
ubtu24cis_rule_2_1_14: false
ubtu24cis_rule_2_1_23: false
ubtu24cis_rule_3_1_2: false
ubtu24cis_rule_4_1_4: false
ubtu24cis_rule_1_1_1_10: false
ubtu24cis_rule_3_1_3: false
ubtu24cis_rule_5_1_8: false
ubtu24cis_config_aide: false
E
;;
esac
# passwords and lockout are done by part 9 already
grep -hoE '^ubtu24cis_rule_5_3_[0-9_]+' UBUNTU24-CIS/defaults/main/main.yml | sort -u | sed 's/$/: false/' >> cis.yml
# a locked root account is fine too, but the role would stop
if ! passwd -S root | grep -q '^root P'; then echo 'ubtu24cis_rule_5_4_2_4: false' >> cis.yml; fi
printf -- '- hosts: localhost\n  connection: local\n  roles: [/opt/ansible-lockdown/UBUNTU24-CIS]\n' > cis-play.yml
```

For level 2, change `ubtu24cis_level_2` to `true`. If your user has no password (cloud image), add `ubtu24cis_rule_5_2_4: false`, otherwise nobody can become root any more.

### DISA STIG

```bash
cat > stig.yml <<E
ubtu24stig_100450: false
ubtu24stig_100900: false
ubtu24stig_100910: false
ubtu24stig_102000: false
ubtu24stig_200610: false
ubtu24stig_200640: false
ubtu24stig_200650: false
ubtu24stig_200660: false
ubtu24stig_200680: false
ubtu24stig_600160: false
ubtu24stig_600130: false
ubtu24stig_300014: false
ubtu24stig_300016: false
ubtu24stig_400260: false
ubtu24stig_400270: false
ubtu24stig_400280: false
ubtu24stig_400290: false
ubtu24stig_400320: false
ubtu24stig_400330: false
ubtu24stig_600030: false
ubtu24stig_400400: false
ubtu24stig_100820: false
ubtu24stig_100830: false
ubtu24stig_100840: false
ubtu24stig_100850: false
ubtu24stig_100860: false
E
case ${P:?} in
  server) cat >> stig.yml <<'E'
ubtu24stig_system_is_router: true
E
;;
  desktop) cat >> stig.yml <<'E'
ubtu24stig_system_is_router: true
ubtu24stig_600230: false
ubtu24stig_200040: false
ubtu24stig_100800: false
ubtu24stig_100810: false
ubtu24stig_300039: false
ubtu24stig_100100: false
ubtu24stig_100110: false
ubtu24stig_100120: false
ubtu24stig_100130: false
ubtu24stig_909890: false
E
;;
esac
printf -- '- hosts: localhost\n  connection: local\n  roles: [/opt/ansible-lockdown/UBUNTU24-STIG]\n' > stig-play.yml
```

If your user has no password (cloud image), add `ubtu24stig_300020: false`.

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

Ubuntu's own package is too old for 24.04, so take the release of the project, about 200 MB:

```bash
apt-get -y install openscap-scanner openscap-utils unzip curl
mkdir -p $B/scap; cd $B/scap
curl -fLO https://github.com/ComplianceAsCode/content/releases/download/v0.1.83/scap-security-guide-0.1.83.zip
echo "3e21457ece7c922204e30c4f03306b7c6d9db1dd1f616335927f3b366e217f80c7ef96ca143c6683883c7837fa9f9ce96983840c7fc229ad943614468739c5b1  scap-security-guide-0.1.83.zip" | sha512sum -c
unzip -p scap-security-guide-0.1.83.zip scap-security-guide-0.1.83/ssg-ubuntu2404-ds.xml > ssg-ubuntu2404-ds.xml
DS=$PWD/ssg-ubuntu2404-ds.xml; oscap info --profiles $DS
```

| | CIS level 1 | CIS level 2 | STIG |
|---|---|---|---|
| Server, guest | `cis_level1_server` | `cis_level2_server` | `stig` |
| Desktop | `cis_level1_workstation` | `cis_level2_workstation` | `stig` |

```bash
PROF=cis_level1_server        # from the table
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

**GRUB password.** Normal starts stay free, editing an entry needs the user `bootadmin` and this password:

```bash
grub-mkpasswd-pbkdf2                       # copy the grub.pbkdf2... line
cat > /etc/grub.d/01_password <<'E'
#!/bin/sh
cat <<'G'
set superusers="bootadmin"
password_pbkdf2 bootadmin grub.pbkdf2.PASTE_IT_HERE
G
E
chmod 700 /etc/grub.d/01_password
sed -i 's/^CLASS="--class gnu-linux/CLASS="--unrestricted --class gnu-linux/' /etc/grub.d/10_linux
update-grub && grep -c unrestricted /boot/grub/grub.cfg      # must not be 0
```

**Secure Boot** works with the normal kernel and the key from part 14. It must stay off for the hardened kernel, which is not signed yet.

**FIPS:** needs Ubuntu Pro, free for personal use on 5 machines: `pro attach`, then `pro enable fips-updates`. It installs another kernel, so do parts 6 and 14 again.
Leave out the `KexAlgorithms` line then.

## 20. Undo

```bash
systemctl disable --now lkrg; systemctl disable --now host-hardening-alert.timer
if [ -d /proc/sys/lkrg ]; then modprobe -r lkrg; fi
rm -f /etc/ld.so.preload /etc/sysctl.d/{zz-host-hardening,80-hardened_malloc,01-lkrg}.conf /etc/modprobe.d/{host-hardening,lkrg}.conf
rm -f /etc/systemd/coredump.conf.d/host-hardening.conf /etc/security/limits.d/99-host-hardening.conf
rm -f /etc/ssh/sshd_config.d/00-host-hardening.conf /etc/audit/rules.d/60-host-hardening.rules
rm -f /usr/local/sbin/host-hardening-alert /etc/systemd/system/host-hardening-* /etc/systemd/system/*.service.d/host-hardening-malloc.conf
rm -f /etc/apt/apt.conf.d/52-host-hardening /etc/default/grub.d/99-host-hardening.cfg; update-grub
pam-auth-update --package --remove faillock faillock_notify; pam-auth-update --disable passwdqc
rm -f /usr/share/pam-configs/faillock /usr/share/pam-configs/faillock_notify; sed -E -i 's/ rounds=[0-9]+//' /etc/pam.d/common-password
tar -C / -xzf $B/etc-before.tar.gz etc/security/faillock.conf
if [ -e $B/suid.ours ]; then while read -r p; do dpkg-statoverride --remove $p; done < $B/suid.ours; rm $B/suid.ours; fi
while read -r m o p; do if [ -e $p ]; then chown $o $p; chmod $m $p; fi; done < $B/suid.before
systemctl daemon-reload; systemctl reload ssh
```

Restart afterwards. Packages, repositories, the firewall, USBGuard and the changes of ansible-lockdown stay. `$B/etc-before.tar.gz` has the whole old `/etc`.

## What was tested

Compared with the script, on small throwaway systems, for all three profiles:

- **Same result:** the settings files of parts 4, 5, 6, 8, 9, 10 and 12, the log mode of part 14, and the complete kernel configuration of part 3.5
  (for a host and a guest). The signature check of part 3.3 worked.
- Part 3 with choice A ran for real up to the configuration: signature, patch, Ubuntu's source 6.8.0-163.163. The kernel compiled with this configuration (small build)
  and started in an emulator. For choice B only the configuration was checked, nothing was compiled.
- **Not run:** the whole page from top to bottom on a real Ubuntu 24.04 machine, the package installation, and parts 15 to 20.

What the scripts themselves were tested for is in [README-scripts.md](README-scripts.md). Use a virtual machine first.
