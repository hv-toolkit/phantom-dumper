# Garena Free Fire 1.135.1 — runtime offsets (arm64-v8a)

Captured live from the running game (MEmu x86_64 Android 9, arm64 image via libhoudini),
package `com.dts.freefireth`, pid 7830, 2026-12-20 20:54 CST, by Frida attach
(python frida 16.7.19 → remote frida-server at `/data/local/tmp/.fsrv`, `session.attach(pid)`).
No spawn gating, no Interceptor hooks — reads `/proc/self/maps` and native pointers only.
Installed from `free-fire-1.135.1-an1.com.apk` (one streaming `adb install` failed silently;
pushed to `/data/local/tmp/ffn.apk`, md5-verified, `pm install -r` succeeded).

Files in this folder:

| file | what |
|---|---|
| `runtime_offsets.json` | full structured capture: offsets, live values, static cross-check, 49 modules |
| `raw_live_attach.json` | raw Frida snapshot (maps lines, hexdumps, module table) |
| `RUNTIME_OFFSETS.md` | these notes |

Inputs (sha256): `libil2cpp.so` `e7829e3d…b79ad5b` (181,345,528 B), decoded metadata
`global-metadata.dat` `53a6fd99…c58379f` (45,771,520 B, v29, 44,769 typedefs, 345,320 methods, 49 images).

## Coordinates (all RVAs from the libil2cpp.so load base)

`base` is ASLR per launch. `base` = address whose first dword is ELF magic `0x464c457f`
**and** where `base + 0xA98DF40` falls in a writable mapping.

libil2cpp is mapped twice: a whole-file `r--p` mmap and the real PT_LOAD load. Only the
real load base has the writable `0xA98DF40` slot (this run: full-file mmap `0x7fe27af0a000`,
real base `0x7fe2c5000000`).

### `COW.GameFacade::GetLocalPlayerUserID` chain — RVA `0x73FEC6C` (token `0x0600955C`, rid 38236)

| RVA | what | live value this run |
|---|---|---|
| `0xAD0128B` | guard byte (`ldrb [x19,#0x28B]`, x19=`0xAD01000`); 0 → run one-time init, 1 → skip | `1` (in BSS; `0` during early load) |
| `0xA461E38` | GOT slot → holds pointer to the InitBase global | `0x7fe2cf98df40` = base + `0xA98DF40` |
| `0xA98DF40` | InitBase global. Before init: metadata token `0x2001178F`. After: `Il2CppClass*` **COW.GameFacade** | `0x7fe2c1d88180` (anonymous rw-p heap) |
| `cls+0xE0` | class init flag (u32, `ldr w8,[x0,#0xE0]`) | `1` |
| `cls+0xB8` | `static_fields` pointer | `0x7fe2e6681a80` (anonymous rw-p heap) |
| `sf+0x58` | static field, u64 — **local player user ID** | `0` this run (title screen, no login; see note) |
| `cls+0x10` / `cls+0x18` | name / namespace strings (checked: `GameFacade` / `COW`) | — |

Read path at runtime:

```
got   = *(u64*)(base + 0xA461E38)      // -> base + 0xA98DF40
cls   = *(u64*)(got)                    // Il2CppClass* COW.GameFacade
sf    = *(u64*)(cls + 0xB8)             // static_fields
uid   = *(u64*)(sf  + 0x58)             // GetLocalPlayerUserID
```

Prologue disassembly (file == live bytes at `0x73FEC6C`:
`fe 4f bf a9 13 c8 01 f0 68 2e 4a 39 c8 00 00 37`):

```
0x73FEC70  adrp  x19, #0xAD01000
0x73FEC74  ldrb  w8,[x19,#0x28B]       ; guard byte 0xAD0128B
0x73FEC78  tbnz  w8,#0,#0x73FEC90
0x73FEC7C  adrp  x0, #0xA461000
0x73FEC80  ldr   x0,[x0,#0xE38]        ; GOT 0xA461E38
0x73FEC84  bl    0xA09530C             ; one-time InitBase resolve
0x73FEC88  mov   w8,#1
0x73FEC8C  strb  w8,[x19,#0x28B]
...
0x73FECC0  ldr   x19,[x19,#0xE38]      ; GOT
0x73FECC4  ldr   x0,[x19]              ; InitBase -> Il2CppClass*
0x73FECC8  ldr   w8,[x0,#0xE0]         ; init flag
0x73FECCC  cbnz  w8,#0x73FECD8
0x73FECD0  bl    0xA095484
0x73FECD4  ldr   x0,[x19]
0x73FECD8  ldr   x8,[x0,#0xB8]         ; static_fields
0x73FECDC  ldr   x0,[x8,#0x58]         ; user ID field
0x73FECE0  ldp   x30,x19,[sp],#0x10
0x73FECE4  ret
```

### Registrations (static coordinates verified against live memory)

| structure | RVA | live check |
|---|---|---|
| `Il2CppCodeRegistration` | `0xA184A60` | `+0x78` count = 49, `+0x80` modules = base + `0xA6B1718` |
| `Il2CppMetadataRegistration` | `0xA3005D8` | `+0x30` typesCount 105,005; `+0x38` types base+`0xA3752F8`; `+0x50/+0x60` 44,769; `+0x58` fieldOffsets base+`0xA602908`; `+0x68` sizes base+`0xA65A010` |

All 49 module structs read live match the static model on index, method count and
method-pointers table RVA, e.g. module 0 `Assembly-CSharp-firstpass.dll` 5,321 → `0xA6BA700`;
module 1 `Assembly-CSharp.dll` 308,762 → `0xA6C4DF8`; module 4 `Firebase.App.dll` 785 → `0xA922968`;
module 46 `mscorlib.dll` 12,562 → `0xACA25D8` (full list in `runtime_offsets.json` → `modules`).

Module **names**: 37/49 match. The 12 mismatches are a property of the decoded static
metadata copy (ACE-decoded v29 has garbled/empty image-name strings at those indices); the
live runtime table carries the real names — `Firebase.App.dll`, `Firebase.Crashlytics.dll`,
`IFix.Core.dll`, `System.dll`, `System.Core.dll`, `UnityEngine.dll`,
`UnityEngine.ParticleSystemModule.dll`, `UnityEngine.Physics2DModule.dll`,
`UnityEngine.PhysicsModule.dll`, `UnityEngine.SpriteMaskModule.dll`,
`UnityEngine.UnityWebRequestTextureModule.dll`, `UnityWebSocket.Runtime.dll`. Counts and
`ptbl` RVAs match for every one of the 49.

### Method pointer (runtime-resolved)

`Assembly-CSharp.dll` method table slot for rid 38236: RVA `0xA70F8D0` → live pointer
`0x7fe2cc3fec6c` = base + `0x73FEC6C`; 16 code bytes equal the file bytes.

## Cross-check result

`module count/ptbl 49/49 match` (names 37/49; 12 live names recorded) · `metadata_registration match` ·
`method pointer == base+0x73FEC6C` · `method bytes == file` · `GOT → base+0xA98DF40` ·
`InitBase → Il2CppClass* COW.GameFacade (name/ns/flag)` · `static_fields` on heap ·
`sf+0x58 → 0` (pre-login, expected).

## Notes

- Every RVA above is stable for 1.135.1; `base`, `cls` and `sf` are per-run (ASLR / heap).
- The guard byte at `0xAD0128B` sits in BSS (segment va `0xA600BC8` filesz `0x6E3418`
  memsz `0x92F858`; not in the file); it is 0 on a fresh process and set to 1 by the
  one-time InitBase resolve, same as `cls+0xE0` reading 1.
- `sf+0x58` read `0` on the title/login screen. Tapping Guest was refused server-side with
  "your account is in the India region; this client cannot log in" — no logged-in profile
  was created this run, so the non-zero ID value was not observed for 1.135.1. The field
  address is still the exact `GetLocalPlayerUserID` return path (`ldr x0,[x8,#0x58]`).
- The Frida server stays at `/data/local/tmp/.fsrv` (renamed); the game was stable through
  launch, 30 s+ of load and the attach/detach (pid 7830 alive at 20:56 CST).
- First launch takes ~70 s to the terms dialog (white screen before that); `screencap`
  of Unity surfaces works once rendering starts.
