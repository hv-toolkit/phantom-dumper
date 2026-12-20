# Free Fire MAX 2.136.1 — runtime offsets (arm64-v8a)

Captured live from the running game (MEmu x86_64 Android 9, arm64 image via libhoudini),
package `com.dts.freefiremax`, pid 4284, 2026-12-20 20:48 CST, by Frida attach
(python frida 16.7.19 → remote frida-server at `/data/local/tmp/.fsrv`, `session.attach(pid)`).
No spawn gating, no Interceptor hooks — reads `/proc/self/maps` and native pointers only.

Files in this folder:

| file | what |
|---|---|
| `runtime_offsets.json` | full structured capture: offsets, live values, static cross-check, 49 modules |
| `raw_live_attach.json` | raw Frida snapshot (maps lines, hexdumps, module table) |
| `RUNTIME_OFFSETS.md` | these notes |

Inputs (sha256): `libil2cpp.so` `11e02387…064105` (185,141,488 B), decrypted metadata
`global-metadata.dec.dat` `f6ba4087…1851d8c` (46,232,904 B, v31, 45,098 typedefs, 349,178 methods).

## Coordinates (all RVAs from the libil2cpp.so load base)

`base` is ASLR per launch. `base` = address whose first dword is ELF magic `0x464c457f`
**and** where `base + 0xAACF380` falls in a writable mapping.

libil2cpp is mapped twice: a whole-file `r--p` mmap and the real PT_LOAD load. Only the
real load base has the writable `0xAACF380` slot (this run: full-file mmap `0x7fe274f6f000`,
real base `0x7fe2c4f00000`).

### `COW.GameFacade::GetLocalPlayerUserID` chain — RVA `0x77FBD98` (token `0x0600A2BE`, rid 41662)

| RVA | what | live value this run |
|---|---|---|
| `0xAE481FA` | guard byte (ldrb `[x19,#0x1FA]`, x19=`0xAE48000`); 0 → run one-time init, 1 → skip | `1` (0 during early load) |
| `0xA598298` | GOT slot → holds pointer to the InitBase global | `0x7fe2cf9cf380` = base + `0xAACF380` |
| `0xAACF380` | InitBase global. Before init: metadata token `0x20011A9B`. After: `Il2CppClass*` **COW.GameFacade** | `0x7fe2977b7180` (anonymous rw-p heap) |
| `cls+0xE0` | class init flag (u32, `ldr w8,[x0,#0xE0]`) | `1` |
| `cls+0xB8` | `static_fields` pointer | `0x7fe2ed0c1a80` (anonymous rw-p heap) |
| `sf+0x58` | static field, u64 — **local player user ID** | `19447698107` (`0x4872C52BB`) |
| `cls+0x10` / `cls+0x18` | name / namespace strings (checked: `GameFacade` / `COW`) | — |

Read path at runtime:

```
got   = *(u64*)(base + 0xA598298)      // -> base + 0xAACF380
cls   = *(u64*)(got)                    // Il2CppClass* COW.GameFacade
sf    = *(u64*)(cls + 0xB8)             // static_fields
uid   = *(u64*)(sf  + 0x58)             // GetLocalPlayerUserID
```

Prologue disassembly (file == live bytes at `0x77FBD98`:
`fe 4f bf a9 73 b2 01 b0 68 ea 47 39 c8 00 00 37`):

```
0x77FBDA0  ldrb  w8,[x19,#0x1FA]      ; guard byte 0xAE481FA
0x77FBDA4  tbnz  w8,#0,#0x77FBDBC
0x77FBDAC  ldr   x0,[x0,#0x298]       ; GOT 0xA598298
0x77FBDB0  bl    0xA1A930C            ; one-time InitBase resolve
0x77FBDB8  strb  w8,[x19,#0x1FA]      ; guard = 1
...
0x77FBDEC  ldr   x19,[x19,#0x298]     ; GOT
0x77FBDF0  ldr   x0,[x19]             ; InitBase -> Il2CppClass*
0x77FBDF4  ldr   w8,[x0,#0xE0]        ; init flag
0x77FBDFC  bl    0xA1A9484
0x77FBE04  ldr   x8,[x0,#0xB8]        ; static_fields
0x77FBE08  ldr   x0,[x8,#0x58]        ; user ID field
```

### Registrations (static coordinates verified against live memory)

| structure | RVA | live check |
|---|---|---|
| `Il2CppCodeRegistration` | `0xA2B6170` | `+0x78` count = 49, `+0x80` modules = base + `0xA7EAA10` |
| `Il2CppMetadataRegistration` | `0xA434BF0` | `+0x30` typesCount 105,692; `+0x38` types base+`0xA4AA120`; `+0x50/+0x60` 45,098; `+0x58` fieldOffsets base+`0xA73A770`; `+0x68` sizes base+`0xA7928C0` |

All 49 module structs read live match the static model exactly (name, method count,
method-pointers table RVA), e.g. module 0 `Assembly-CSharp-firstpass.dll` 5,321 →
`0xA7F3AA0`; module 1 `Assembly-CSharp.dll` 312,590 → `0xA7FE198`; module 4 `Firebase.App.dll` 785;
module 46 `mscorlib.dll` 12,567 → `0xADE7AD0` (full list in `runtime_offsets.json` → `modules`).

### Method pointer (runtime-resolved)

`Assembly-CSharp.dll` method table slot for rid 41662: RVA `0xA84F780` → live pointer
`0x7fe2cc6fbd98` = base + `0x77FBD98`; 16 code bytes equal the file bytes.

## Cross-check result

`module_names/counts/ptbl 49/49 match` · `metadata_registration match` · `method pointer == base+0x77FBD98` ·
`method bytes == file` · `GOT → base+0xAACF380` · `InitBase → Il2CppClass* COW.GameFacade (name/ns/flag)` ·
`static_fields + 0x58 → 19447698107`.

## Notes

- Every RVA above is stable for 2.136.1; `base`, `cls` and `sf` are per-run (ASLR / heap).
- The guard byte at `0xAE481FA` sits in BSS (not in the file); it read `0` on a freshly
  spawned process until `GetLocalPlayerUserID` ran its one-time init, then `1` — the same
  as `cls+0xE0` (`cctor` flag) reading `1` on the resolved class.
- The 2.136.1 anti-tamper trap (libthor_utils.so `access("/data/local/tmp/frida-server")`) still
  applies to the device tooling: keep the server at `/data/local/tmp/.fsrv`.
- A spawned-Frida run at 20:38 (pid 3833) crashed at t≈31 s in libhoudini (`fault 0x1959d8`,
  `UnityMain`) before this capture; a plain launch (pid 4284) ran >5 min and survived
  attach/detach, so the crash is not reproduced by this read-only attach path.
