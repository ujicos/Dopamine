# SPTM bypass for A15–A17 / iOS 17.4–18.7.1

Status: **scaffolded, needs on-device validation.**
Base: 3.0.13 (`5b1d2c1`).

## Current status (A17 / 18.7)

Recon and mechanism are done and verified on device; the port is blocked on one
point.

Verified working:
* ASC register at `0x292050000`, descriptor `0x100007c0001` -> firmware PA via a
  48-bit tag mask (rvalue is not a plain PA).
* 18.7 boot header at `+0x200`: `"uuid"` tag, data offset `+0x234`, split VA base
  at `+0x23C/+0x240` (`0x10001ECC000`), image slide `0x170C000`.
* Own L1/L2 built with the kernel's real geometry (`T1SZ_BOOT=0x11`,
  `ARM_TT_L1_INDEX_MASK=0x7ff000000000` -> 11-bit L1 at 46:36, L2 at 35:25).
  Image mapped as one 32M block, PTE window at `0x10020000000`.
* Patch sites from disassembly: `bl` at `0x2484` (feeds `msr ttbr1_el1, x0` at
  `0x2488`), loop `cmp x1,#0` at `0x2528`. Stub: set TTBR1, `ret`; hook: branch
  to the PTE writer, `str` the PTE, `cmp`, branch back.
* AGX transport (`gpu.c`): `IOGPU` service, open type 1, command queue,
  notification queue + bind, two shared memories, submit — all `kIOReturnSuccess`.
  Buffer and notification addresses are ordinary user mappings, so they can be
  read/written directly and completion entries are observable.

Blocked:
* **The firmware carveout is not writable from the AP.** Confirmed stalls for:
  default, writeback and uncached mappings, with the GFX suspended, after papt
  translation; the page is absent from the kernel VM map; `kwritebuf` needs a
  kernel VA that does not exist for it.
* Therefore the three patches cannot be applied by the AP and must be applied by
  the AGX. Everything needed for that exists except the **command encoding**.

AGX opcode map (offline, from the firmware dump):
* Command dispatcher at `0x15434`: `wOp = [x19] & 0x3f`, `sub #1`, switch over 14
  handlers (table `0x190d0`, base `0x15460`). `x19 = ctx + 0x38`.
* Second switch at `0x3a9bc` (`sub #4`, 44 handlers, table `0x3bb5c`).
* Handler `val 14` (`0x3b0e8`) is a word store: `ldur x19,[x24,#4]` (address),
  `ldr w21,[x24,#0xc]` (value), tail `str w21,[x19]`; `[x24,#0x10]` and
  `[x24,#0x14]` feed a state slot.

Framing attempts that submit OK but do not execute (word stays `0x14000091`):
packet at offset 0 in buf1; packet at 0x38 in buf1; packet at 0 in buf2 with a
zeroed buf1. So the queue wants a job/command header we have not identified —
that is the next thing to reverse (`submit` 56-byte argument record, and what the
firmware expects before the opcode stream).

Handler `val 14` always reaches its store: both branches of the `ldp/cmp/ccmp`
at `0x3b124` converge on `str w21,[x19]` at `0x3b1b4`. So a packet that is
dispatched always writes; if the word does not move, the packet is not reaching
dispatch. Two candidates only: the `0x15434` dispatcher reads the job from a
global (`[x10+0x30]`) that may belong to a different path, or the kernel builds a
header our argument doesn't influence. Resolve by tracing the AGX kext's submit
selector, not the firmware.

Submit-argument shape: only `(arg_count=1, arg_size=56)` is accepted; `(2, 112)`
and `(1, 0x100)` both return `kIOReturnBadArgument`. So the argument is one fixed
56-byte descriptor and the packet belongs in the buffer, which means one of the
buffer offsets (0, 0x38, 0x3c) is right but the opcode or a preceding buffer
header is not. The buffer header and the true opcode are the open items.

Kext pointer: `com.apple.AGXG16P` extracts from the 18.7 kernelcache with
`ipsw kernel extract <kc> com.apple.AGXG16P -o out` (untested: the kext is fully
stripped, no symtab, no dispatch table in __DATA/__DATA_CONST; `cmp #0x1a` only
matches MIG trap ids, so the selector switch is elsewhere — likely
`externalMethod` with a computed jump).

Also seen: exiting with leaked IOSurface mappings panics in
`vm_page_validate_no_references` (e.g. page `0x10002bf0000`, our DRAM control
page). Unmapping or avoiding the control store on exit is a cleanup item.

Next task (precise):
Submit a command buffer that stores a 32-bit value to `0x100007c2000`
(`shc_offset 0x2000`), `0x100007c2488`, `0x100007c2528`. Validate the format
first by storing into a shared-memory buffer and reading it back. Files:
`Exploits/momentarius/gpu.c` (transport), `sptm.c` (`SPTM_WINDOW_VA`, target
addresses, patch buffers).

## Why this shape

Dopamine 3.0.13 already carries the entire SPTM plumbing:

* `BaseBin/XPF/src/sptm_txm.c` patchfinds the SPTM/TXM images and the
  `sptm_frame*` structures, with sets gated on 18.3-down, 18.4–26.x and 27+.
* `libjailbreak` has SPTM-aware `info.c` (frame table, `SPTMArgs`, TODOs for
  `libsptm_*`), `physrw_pte`, and `physwritebuf`.
* `DOJailbreaker` logs “Bypassing SPTM” and only needs an exploit of type
  `PPL` that ends with `gPrimitives.physwritebuf` set.

So the missing piece is exactly one exploit that turns kernel R/W into
page-table write access on A15+ / 17.4+. It is **not** a new jailbreak.

Available public bypasses and why they were not used as-is:

| Bypass | Covers | Why not |
| --- | --- | --- |
| Titan (`Exploits/Titan`) | A14–A17, 16.1–17.3.1 | Hibernation `TTBR1_EL1` restore was removed in 17.4b4, and the AGX thread-state ROP gadget got `PACGA` verification in 18.1b4. |
| momentarius | A12/A13, 15.0–26.0.1 | Per-SoC GFX data only for A12/A13. |
| Dopamine 3.x `Titan`-path | — | Same as Titan. |

This patch **extends momentarius** to A15/A16/A17. Its mechanism does not rely on
either of the things Apple broke: it hot-patches GFX (RTKit) firmware
instructions so the *next* GFX resume loads an attacker `TTBR1_EL1` and stores
an attacker PTE, then spins until the AP side observes the PTE and lets the
firmware continue. Everything it needs is 16 KiB page table work identical on
A12–A17; only the SoC descriptor differs.

## Changes

* `Application/Dopamine/Exploits/momentarius/sptm.c` (new)
  * SoC table (IORVBAR, mask, GFX `__TEXT` VA base, scratch mapping base) for
    A15/A16/A17, values taken from Titan’s verified A14–A17 tables.
  * Firmware parse (RTKit marker in the reset vector page, same layout the A13
    path and Titan use), mangled `__DATA`/TTBR page-address decode.
  * Patchfinder for the 17.4+ firmware shape (`bfxil x0, x1, #0, #8` → walk
    back to the immediate load), loop hook after `mrs SCTLR_EL1`, shellcode
    generation with a fully generalised `movz/movk` `x9` build.
  * `sptm_recon()`: dumps the first 256 KiB of GFX firmware plus resolved
    offsets to `$HOME/Documents/sptm_dump.bin` / `sptm_info.txt`.
  * `SPTM_RECON=1` (env) runs parse + recon and returns failure without
    touching firmware.
* `momentarius.h` / `momentarius.c`: route A15/A16/A17/A18 to the SPTM path,
  keep A12/A13 untouched. The SPTM path refuses to run below 17.4.
* `momentarius/Info.plist`: split into two flavours so per-device ranges are
  possible — `a12a13` (A12/A13, 15.0–26.0.1) and `sptm18` (A15–A17,
  17.4–18.7.1, priority 998, below Titan’s 999).
* `DOEnvironmentManager.m`: support string now reports 16.1–18.7.1 (SPTM).
* `project.pbxproj`: `sptm.c` added to the `momentarius` target.

A18 (`CPUFAMILY_ARM_TAHITI`) is routed but has no descriptor yet, so it fails
cleanly.

## Build

Requires macOS, current Xcode and `ldid` from `brew install ldid`.

```sh
git submodule update --init --recursive
make -C Application            # produces Application/Dopamine.tipa
# or, for an unsigned app bundle to sign yourself:
xcodebuild -scheme Dopamine -destination 'generic/platform=iOS' \
  CODE_SIGN_IDENTITY="" CODE_SIGNING_REQUIRED=NO
```

For the device, either install through TrollStore (preferred — gives the app
the platform entitlements it expects), or add your team under *Signing &
Capabilities* and use SideStore/AltStore with a 7-day profile. `sign_and_install.sh`
expects a `zsign` setup in `./.sign`.

## Test procedure

1. This needs a working kernel R/W first. On 18.7 the selected kernel exploit
   must be ClearSword/DarkSword; both are in-tree and cover 18.7.1 for A17.
   Check the log shows `Exploiting Kernel (...)` and not “Kernel exploit is
   required but we did not find any”.
2. First select the **momentarius (sptm18recon)** exploit in Settings →
   *Exploits* and run. It resolves everything and fails on purpose with
   `sptm_dump.bin` and `sptm_info.txt` in the app’s Documents directory.
   (Selecting the flavor is enough — no rebuild needed.)
3. Inspect `sptm_info.txt`. Expected: `soc=A17`, `iorvbar=0x292050000`, a
   plausible `text_pa` (not 0, inside RAM), `text_size` non-zero and larger
   than `hook_offset`; `method=2`; `ttbr1_load_offset` and `hook_offset` inside
   the scanned range.
4. In `sptm_dump.bin`, at `ttbr1_load_offset` there must be a `movz`/`movk`
   sequence ending in `bfxil ... ; msr TTBR1_EL1, x0`, and at `hook_offset` a
   `cmp x1, #0` inside a loop.
5. Remove the recon override and run for real. Success looks like
   `Bypassing SPTM` followed by `Building Phys R/W Primitive`.

Failures are recoverable: the bypass only writes RAM (GFX firmware is reloaded
from disk on GFX reset), the worst case is a GFX hang or a panic. `gfx_suspend`/
`gfx_resume` retries the resume every second if the PTE never lands.

## Getting the files off the device

The recon run writes three things into the app's `Documents` directory
(`sptm_info.txt`, `sptm_dump.bin`, `dopamine.log`). This build declares
`UIFileSharingEnabled`/`LSSupportsOpeningDocumentsInPlace`, so pick whichever
route is convenient:

* **Files.app (simplest).** *On My iPhone → Dopamine → Documents*, select all
  three, Share → Save to Files / iCloud Drive / AirDrop. If the folder is not
  there yet, force-quit Files and reopen it — the flag is picked up per install.
* **In-app share sheet (log only).** After the failed run the *Log/Error* screen
  has a share button (square-and-arrow-up) that shares the full log via
  Mail/AirDrop. The dumps still need one of the other routes.
* **Mac over USB, no jailbreak needed.**
  `brew install libimobiledevice` then
  `ifuse --documents <bundle-id> /tmp/dop` (bundle id via
  `ideviceinstaller -l | grep -i dopamine`). For dev-signed installs,
  `xcrun devicectl device copy from --device <UDID> --domain-type appDataContainer
  --domain-identifier <bundle-id> --source Documents --destination ~/Desktop/dop`
  works as well.
* **TrollStore.** App row → *Open Container*, or a TrollStore-installed Filza →
  `/var/mobile/Containers/Data/Application/<UUID>/Documents` (`<UUID>` from the
  TrollStore app details).

Send `sptm_info.txt`, `sptm_dump.bin` and `dopamine.log` — the log is truncated
at the start of every run, so the file corresponds to the last attempt.

## Known gaps / likely tuning

* **A18 and M-series** have no descriptor; A18’s IORVBAR is unknown.
* `SPTM_SCAN_LIMIT` is 256 KiB. If the sites sit further into `__TEXT`, raise it
  — the recon dump will show where they actually are. `text_size` itself is
  only sanity-bounded at 4 MiB.
* The shellcode is parked in `__TEXT` at `0x2000` and, if that collides with
  either patch site, at `0x3000` / `0x1000` / `0x4000` / `0x5000`. Verify from
  the dump that the chosen slot is padding (`shc_offset` in `sptm_info.txt`).
* Only the first two instructions of the TTBR1 load are replaced (movz/movk,
  exactly like momentarius on A13); the firmware's own remaining movk, `bfxil`
  and `msr` still run, so ASID bits and the high address half are preserved.
* Titan performs ASC bookkeeping (`asc_impl+8` clear, `ASC_OVRD` write) on
  A14–A17. momentarius does not, because it never hibernates the core. If the
  GFX wedges during resume, that is the first thing to add around the shellcode.
* Only the post-17.4 firmware shape (`method 2`) is implemented; a `method 1`
  fallback for 17.4-era A15 firmware may be needed for narrow builds.
* `kalloc_page()` still uses the pipe/zombie trick, which needs `proc.fd` and
  `filedesc.ofiles_start` from the 18 `struct` set — present today.
* TXM/trustcache handling on 18.7 is untested from here; Dopamine’s
  `txm_trustcache_root` path in XPF already exists.
* `DPSupportedDevices` is a hard list, so a device that is not A15/A16/A17 will
  never pick this exploit even if the descriptor is added later.
