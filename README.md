> [!CAUTION]
>  ⚠️ **Experimental project statement**: This project is still in the experimental research stage, with limited operational stability. The probability of kernel panic is significantly higher than the two vulnerabilities CVE-2026-98260 and CVE-2026-99491. It is recommended to prioritize the above items for daily use. Welcome to submit PR and various optimization suggestions.
>  ⚠️ **AI Statement**: This project is essentially entirely written by AI and there may be any potential issues that may arise

# o3pe-143466

Local privilege-escalation tool for **CVE-2026-143466** on
Android 17 / Linux 6.18 (`6.18.21-android17-5-gc3cd730ba182-abogki587179908-4k`,
aarch64, 4 CPUs, Xiaomi Pad 9 ProMax).

The binary is a standalone aarch64 static executable written in Zig 0.17.1 with
no libc. It uses raw syscalls and tracefs kprobes to escalate from `adb shell`
(`uid=2000`) to `uid=0` with full capabilities, disable SELinux enforcing, and
load a KernelSU LKM in-process.

## Requirements

- Target device running the kernel version above with 4 CPUs.
- `adb` access at the shell user (`uid=2000`), with access to tracefs and
  `panic_on_oops=1` (the chain is designed to be fault-free under this setting).
- Android `sh` at `/system/bin/sh`.
- A writable `/data/local/tmp` (or substitute another shell-writable path).
- KernelSU module `ksu.ko` for the LKM step (optional for the capability
  rootproof, required for KernelSU).

## Repository Layout

```
build.zig / build.zig.zon
src/sys.zig          Self-contained aarch64 syscall layer
src/kernel_addrs.zig AUTO-GENERATED kernel symbol addresses (from kernel/syms.txt)
src/target.zig       Structure offsets, geometry; re-exports LINK_* symbol addresses
src/log.zig          stderr logging
src/util.zig         File I/O, integer parsing, bufPrintZ
src/status.zig       /proc/self/status parser
src/trace.zig        tracefs kprobe setup, rearm, raw trace page parser
src/skb.zig          DGRAM payload builder for detection and writes
src/uds.zig          AF_UNIX SOCK_DGRAM spray (24 socket pairs, CPU-partitioned)
src/trigger.zig      Socket choreography: listener -> IPV6_ADDRFORM -> 64 children
src/ksu.zig          Generic LKM loader (symbol rebinding + finit_module)
src/kallsyms.zig     Lookup over the compact target symbol table
src/kallsyms.bin     ~9,526-symbol map (~114 KB: exports + 469 9romax + LKM imports + variants)
src/ksu_ko_imports.zig  247 strong imports of the current 9romax LKM (test fixture)
src/main.zig         Entry point and exploit orchestration
src/x466_test.zig    Host unit tests
src/ksu_test.zig     LKM symbol-rebinding / ELF bounds host tests
tools/gen_kernel_addrs.py   generates src/kernel_addrs.zig
tools/kernel_addrs.txt      manifest: Zig constant <TAB> kernel symbol <TAB> doc
tools/gen_kallsyms.py       generates src/kallsyms.bin
tools/ksu_syms.txt          allow-list for KSU LKM imports
tools/verify_ko.py          checks an LKM against src/kallsyms.bin (missing count)
```

## Build and Test

Requires Zig 0.17.1.

```bash
zig build test            # Host unit tests
zig build -Drelease=true  # Produces zig-out/bin/o3pe (aarch64 static)
```

`src/kallsyms.bin` (~114 KB, ~9,526 symbols) is embedded at compile time:
all exported target-kernel symbols (`__ksymtab_*`) plus `tools/ksu_syms.txt`
(the 469-symbol 9romax target table from exp61821s gc3cd730ba182, all 247
imports of the current 9romax LKM, and the 7spro reference KernelSU variant
imports).  For another LKM regenerate it
with `python3 tools/gen_kallsyms.py --ko /path/ksu.ko` (`--no-exports` for a
~6 KB allow-list-only build, `--all` for the full 139,832-symbol map).  Check
coverage before pushing with `python3 tools/verify_ko.py /path/ksu.ko`.
If your Zig global cache must not be placed on the
system drive, set `ZIG_GLOBAL_CACHE_DIR` to a path on another drive.

### LKM compatibility (currently used 9romax LKM)

The module currently used on the target is
`android17-6.18-kg5_kernelsu.ko` (510,672 bytes, sha256
`7d40113e8b0da3807d2c7530c64b77b3ea7d0ab8db460c65fbf35edbf59fa94b`).
It has 247 strong undefined symbols and 0 weak symbols; all 247 are in the
embedded table (the `--no-exports` 472-entry allow-list also covers all 247):

```
$ python3 tools/verify_ko.py /path/to/android17-6.18-kg5_kernelsu.ko
size: 510672 bytes  e_machine: 183
name: kernelsu  vermagic: 6.18.32-4k-g47cc22554442-dirty SMP preempt mod_unload modversions aarch64
__versions: present, size=0 bytes
symbol table: 9526 entries, base=0xffffffc080000000
strong undefined: 247  resolved: 247  missing: 0
```

The `6.18.32-4k-...` release prefix differs from the target
`6.18.21-android17-5-...` release, but it does not block loading: the module
has an empty `__versions` section and the target has `CONFIG_MODVERSIONS=y`,
so the kernel compares only the ` SMP preempt mod_unload modversions aarch64`
suffix, warns once per missing CRC entry and continues; all imports are
rebound to `SHN_ABS` before `finit_module` anyway.  Expected success lines
are `KSU_INPROC_FINIT ok bound=247 missing=0 size=510672` and
`ROOT_PROOF ... kernelsu_live=true` (then `su` is available).

## Kernel upgrade

Every kernel-image symbol address used at runtime is generated into
`src/kernel_addrs.zig` from `kernel/syms.txt` and `tools/kernel_addrs.txt`:

```bash
# 1. replace kernel/syms.txt with the new System.map / kallsyms dump
python3 tools/gen_kernel_addrs.py         # regenerate src/kernel_addrs.zig
python3 tools/gen_kallsyms.py             # regenerate src/kallsyms.bin (base follows _text)
python3 tools/gen_kernel_addrs.py --check # optional: fail if stale
zig build test && zig build -Drelease=true
```

- `tools/kernel_addrs.txt` maps each Zig constant to a kernel symbol and doc
  comment; add a row there if the chain starts using another symbol.  Missing
  or ambiguous symbols abort generation.
- The link base is taken from `_text` (must be 2 MiB aligned);
  `gen_kallsyms.py` derives the same base from `syms.txt`, so a kernel rebuilt
  at a different base needs no Python edits.
- Structure offsets and spray geometry in `src/target.zig` remain manual —
  re-verify them against the new kernel's BTF before trusting a new build.
- The host tests cross-check `kernel_addrs.zig` against the embedded
  `kallsyms.bin` table.

## Usage

### 1. Deploy

```bash
adb push prebuilt/o3pe /data/local/tmp/o3pe
adb push assets/ksu.ko /data/local/tmp/ksu.ko
adb shell chmod 755 /data/local/tmp/o3pe
```

Use fresh filenames if writing to `/data/local/tmp` is denied.

### 2. Pre-flight Check

```bash
adb shell /data/local/tmp/o3pe check
```

`check` verifies tracefs probe setup, the kernel slide, per-CPU offsets, and
credential capture without creating triggers or entering the hazardous state.
It exits with status `0` on success and non-zero on failure.

Expected markers:

```
[*] trace ready: group=... ids(u6=... pcr=... pco=... sr=...)
[*] trace selftest ok: slide=... cpu=... np=...
[*] per_cpu_offset: ... ... ... ...
[*] CHECK_OK cred=...
```

### 3. Run the Full Chain

```bash
adb shell "/data/local/tmp/o3pe 2>&1" | tee o3pe.log
```

The command intentionally **does not return** on success or on a failure after
the hazard point: the on-device process remains parked in `QUARANTINE` holding
the required file descriptors. Wait for `[QUARANTINE] reason=rootproof done`
(or another quarantine reason), then disconnect the host-side client with
Ctrl-C. Do not send signals to the on-device process.

On success the log ends with:

```
[ROOTPROOF] uid=0 euid=0 gid=0 egid=0 CapEff=ffffffffffffffff
[+] SECUREBITS clear: ...->0 ...
[+] CAP_BSET: ... -> ffffffffffffffff ...
[*] selinux permissive for LKM load (addr=...)
[+] KSU_INPROC_FINIT ok bound=... missing=0 size=...
[+] SELINUX_RESTORED enforce=1
[+] ROOT_PROOF uid=0 euid=0 capeff=ffffffffffffffff ... kernelsu_live=true ... enforce=1 ...
[WIN] child shell output:
uid=0(root) gid=0(root) groups=0(root) ... context=u:r:ksu:s0
...
[QUARANTINE] reason=rootproof done
```

SELinux is only made permissive immediately before `finit_module` (skipped
when KernelSU is already live) and is restored to `/sys/fs/selinux/enforce=1`
right after the load attempt: KernelSU does this during init, and the tool
writes/verifies the same state via selinuxfs even on `EEXIST` or load failure.
To switch to permissive mode afterward:

```bash
adb shell su -c setenforce 0
```

After a reboot, the LKM is unloaded, SELinux returns to Enforcing, and
`/data/local/tmp` may be rolled back. Push the files again before the next run.

## Exploit Chain

1. **Tracefs probes.** Installs four kprobes (falling back to the `irq` group
   when the dedicated group cannot be enabled):
   - `u6` at `inet6_cleanup_sock`: captures the `pinet6` pointer `np` and the
     marker at `pinfo+0x68`.
   - `pcr` on `prepare_creds` (kretprobe): captures the credential pointer for
     the forked child.
   - `pco` on `__arm64_sys_getuid`: reads `__per_cpu_offset[0..3]`.
   - `sr` at `sock_rfree`: confirms the fake skb reached the destructor and
     reports its truesize and CPU.

   Raw `trace_pipe_raw` pages are parsed in binary format. `trace.rearm()`
   periodically re-enables the events and `tracing_on` against external
   tracefs resets.

2. **Create triggers.** Builds 300 trigger objects. Each trigger is an
   `AF_INET6` dual-stack listener whose accepted socket is converted with
   `IPV6_ADDRFORM(PF_INET)`, then `connect(AF_UNSPEC)`, rebound on
   `127.0.0.1:<port>`, and put into listen mode. 64 IPv4 children are accepted
   per trigger. The synchronous `IPV6_ADDRFORM` call produces a `u6` record
   that maps each trigger's parent `pinet6` pointer `np`.

3. **Free, reclaim, and locate.** Closes all 300 parents to free the
   `tcp6_sock` objects (`TCPv6` SLUB objects are `0xa40` bytes, 12 per order-3
   page) and waits for RCU callbacks. 24 `AF_UNIX` `SOCK_DGRAM` pairs send
   48,768-byte datagrams: each becomes a 16,000-byte linear head plus a 32 KiB
   order-3 frag page, so page offset `O` maps to `payload[16000+O]` and the
   entire freed slab page is controllable. The detection payload is sprayed
   across all allowed CPUs (120 datagrams total) and marks `pinfo+0x68` in
   every slot with `MARK_MAGIC`. Closing `child[0]` one trigger at a time hits
   a reclaimed page; the matching `u6` record gives `np` and the KASLR slide
   (`ip - LINK_INET6_CLEANUP_SOCK`). The `np` value identifies the hit trigger
   and the slab page base `B`.

4. **Write primitive.** The remaining 63 children of the hit trigger form a
   pool. For each write, a fully controlled fake skb/sk/proto structure is
   sprayed into the reclaimed page:
   - fake skb: `head=0`, `fclone=1`, `fclone_cnt=2`, `users=1`,
     `destructor=sock_rfree+slide`, truesize = `pages << 12`;
   - fake proto: `memory_allocated` points inside the page,
     `per_cpu_fw_alloc = addr - per_cpu_offset[cpu]`.

   Closing one pool child triggers
   `inet6_cleanup_sock -> sk_skb_reason_drop -> __kfree_skb -> sock_rfree ->
   __sk_mem_reduce_allocated`, which performs
   `*(u32 *)addr -= pages` on the current CPU. `sr` validates the truesize and
   CPU before the write is accepted. Steps are limited to `0x7ffff` pages and
   keep the intermediate 32-bit value above `-256` (the
   `sysctl_mem_pcpu_rsv` threshold).

5. **Privilege escalation.** Using the write primitive on the captured cred:
   - sets the four `cap_permitted` / `cap_effective` words to `0xffffffff`;
   - clears the eight uid/gid words;
   - clears `cred->securebits` so a uid-0 exec retains capabilities;
   - sets `cap_bset` to all ones.

6. **Load KernelSU.** The generic loader reads the LKM, resolves every strong
   `SHN_UNDEF` symbol in `.symtab` by name from the compact `src/kallsyms.bin`
   (regenerate with `tools/gen_kallsyms.py --ko <module.ko>` for another LKM), rewrites
   it to `SHN_ABS` with `link_addr + slide`, copies the patched image to a
   memfd, and calls `finit_module`.  Immediately before that call (and only
   when KernelSU is not already live) `selinux_state.enforcing` is decremented
   from 1 to 0 to pass the SELinux `kernel_load_module` check; immediately
   after the call the tool verifies/restores `/sys/fs/selinux/enforce=1` via
   selinuxfs (covers `EEXIST` and failed loads).  Push the 9romax LKM
   (`android17-6.18-kg5_kernelsu.ko`, sha256 `7d40113e…`) to
   `/data/local/tmp/ksu.ko`; other symbol-compatible aarch64 KernelSU
   variants can be substituted after checking them with
   `python3 tools/verify_ko.py <module.ko>`.

7. **Proof and quarantine.** Forks and executes `/system/bin/sh` to print
   `id`, uid/gid, and capabilities (`[WIN]`). The process then ignores
   termination signals, removes the tracefs kprobes, stops tracing and parks
   in an untimed futex wait (no periodic timers) while keeping all socket
   descriptors open.

## Safety Notes

- **Never kill the on-device process after the hazard begins.** It holds
  dangling `pinet6` references; tearing down its descriptors can trigger a
  kernel panic. The only reset is a device reboot.
- Only one full run is possible per boot. Reboot before retrying.
- The process ignores `INT`, `QUIT`, `TERM`, `HUP`, and `PIPE` once started.
  Ctrl-C on the host only closes the adb logging connection.
- Do not modify the fake skb layout or payload geometry without re-validating
  all constraints; the target kernel panics on any oops (`panic_on_oops=1`).

## Idle power after root

- On success, failure with hazard retained, or pre-hazard error, the tool
  disables tracing, disables the `o3pe`/`irq` event groups, unregisters the
  four kprobes and shrinks the ring buffer before exiting or parking.
- The quarantined process blocks in an untimed `futex` wait, so it does not
  wake up periodically.
- Do not load extra kernel helper modules (for example syscall-hook helpers):
  they are not needed for `su` and add hot-path kprobe overhead.  Delete stale
  copies from `/data/local/tmp` before using the device.

## Troubleshooting

| Symptom | Action |
|---|---|
| `Permission denied` when pushing/writing `/data/local/tmp` | Use a new filename/path and `chmod 755`. |
| `check` exits non-zero (`SelftestTimeout`, `PcoNotObserved`, etc.) | Reboot to a clean state and rerun `check`. |
| `KSU_INPROC_FINIT err=NotFound` | Push `assets/ksu.ko` to `/data/local/tmp/ksu.ko`. |
| No `[ORACLE]` marker hit | The run has entered quarantine; reboot and retry. |
| Command does not exit | Expected after hazard; disconnect the host client with Ctrl-C. |

## Machine-readable events

Both builds print a small append-only event protocol on their log stream that a launcher app
can parse. Each event is a single line starting with `O3PE_EVT v=1 ` followed by
space-separated `key=value` fields (`reason=` is always last and takes the rest of the line):

```
O3PE_EVT v=1 kind=start profile=143204|143466 [mode=full|check]
O3PE_EVT v=1 kind=phase name=<phase> [slide=<hex>]
O3PE_EVT v=1 kind=result status=ok|fail reason=<text>
O3PE_EVT v=1 kind=exit code=<n>
```

`kind=result` is the terminal verdict; the worker stays resident by design after it arrives,
so consumers must not wait for process exit. `kind=exit` is emitted only on clean early exits.
143466 logs to stderr; 143204 logs to stdout; merge both streams.
