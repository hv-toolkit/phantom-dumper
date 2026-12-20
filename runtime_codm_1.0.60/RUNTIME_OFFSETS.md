# Call of Duty: Mobile 1.0.60 — runtime offsets (arm64-v8a)

Captured live from the running game (MEmu x86_64 Android 9, arm64 image via libhoudini),
package `com.activision.callofduty.shooter`, pid 19547, 2026-12-20 22:32:58 CST, by Frida attach
(python frida 16.7.19 → remote frida-server at `/data/local/tmp/.fsrv`, `session.attach(pid)`).
No spawn gating, no Interceptor hooks — reads `/proc/self/maps` and native pointers only.
Stability: `pidof` returned 19547 before and after the attach/detach.

Files in this folder:

| file | what |
|---|---|
| `runtime_offsets.json` | full structured capture: offsets, live values, static cross-check, 20 metadata images |
| `raw_live_attach.json` | raw Frida snapshot (maps lines, class headers, descriptor chain, hexdumps, registration tables) |
| `RUNTIME_OFFSETS.md` | these notes |

Inputs (sha256): `libunity.so` `7b4a28e5…69ff1d9` (274,610,392 B), `global-metadata.dat`
`4392275d…7d9ce4` (63,951,972 B, v23 packed layout, 53,219 typedefs, 493,116 methods, 364,615 fields).
There is no separate `libil2cpp.so`: the il2cpp runtime and both registration tables sit inside `libunity.so`.

## Coordinates (all RVAs from the libunity.so load base)

`base` = mapping at file offset 0 whose first dword is ELF magic `0x464c457f` (this run `0x7fe2d0500000`).
`libunity.so` is mapped once, linear (19 map lines, no duplicate image). The metadata file is mapped
separately read-only at `7fe2c6b83000-7fe2ca881000`
(`/storage/emulated/0/Android/data/com.activision.callofduty.shooter/files/il2cpp/Metadata/global-metadata.dat`).

### `PushManager.get_LocalPlayerDS` → LocalPlayerDataStore singleton chain — RVA `0x8063100` (methodIndex 201950)

| step | RVA / offset | what | live value this run |
|---|---|---|---|
| method | `0x8063100` | `PushManager.get_LocalPlayerDS` (bytes equal file) | `fe 4f bf a9 33 2d 04 90 …` |
| usage 58376 slot | `0x10495DD0` | `ldr x1,[base+0x10495DD0]` → descriptor | `0x7fe2bf835990` |
| descriptor | 0x48 B object | MethodRef named `get_Instance` (`desc+0x10`) | `0x7fe2bf835990` |
| `desc+0x18` | class pointer | holder class (instance 32, static 64) | `0x7fe2bf1b7808` |
| `cls+0x78` | static_fields | static storage of holder class | `0x7fe2ced66a00` |
| `*(static_fields)` | — | DataStoreManager instance (klass `0x7fe2bf1b7648`, TD 21303) | `0x7fe2ce5a9000` |
| `inst+0x70` | `+0x70` | `DataStoreManager.mLocalPlayerDataStore` (fieldOffsets[21303][10]=112) | `0x7fe2ce5f4a80` |
| `*(inst)` | — | LPDS klass `0x7fe2bf0e8f80` == usage 21528 class | equal ✓ |

Live disassembly of the method (equals file bytes):

```
0x8063124  adrp  x8, #0x10495000
0x8063128  mov   x0, xzr
0x806312C  ldr   x1, [x8, #0xdd0]        ; base+0x10495DD0 = usage 58376 slot
0x8063130  bl    #0x73f2e30              ; resolve descriptor -> DataStoreManager instance
0x8063134  cbz   x0, #0x8063144
0x8063138  mov   x1, xzr
0x806313C  ldp   x30, x19, [sp], #0x10
0x8063140  b     #0x7117d74              ; DataStoreManager.get_LocalPlayerDataStore

0x7117DA4  ldr   x0, [x21, #0x70]!       ; mPlayerDataStore slot
0x7117DA8  cbnz  x0, #0x7117e4c
```

Descriptor qwords: `+0x00` `base+0x73F2E30` (helper), `+0x10` metadata string `"get_Instance"`,
`+0x18` class above, `+0x30` metadata pointer, `+0x40` `0x7fe2bdad9888` (full 0x48 B in `raw_live_attach.json`).
The helper at `0x73F2E30` is runtime-decrypted (file bytes differ); its live code is in `raw_live_attach.json`.

### `LocalPlayerDataStore` — `GameBase.LocalPlayerDataStore` (TD 27215, byval type `0x2BA17`, instance 960 B, static 80 B)

| field | offset | type | getter / evidence | live value this run |
|---|---|---|---|---|
| `m_CountryId` | `0x38` | int32 | fieldOffsets[27215][8]=56 | 0 |
| `m_LocalPlayerGender` | `0x60` | int32 | getter @0x7F2A418 (ldr w0,[x0,#0x60]) | 0 |
| `m_PlayerNickName` | `0x68` | string | fieldOffsets[27215][18]=104 | "1SamiKern1AaKT" |
| `m_PlayerSocialName` | `0x70` | string | fieldOffsets[27215][19]=112 | null |
| `m_PlayerId` | `0x78` | uint64 | 0x7F26E1C | 9044546765181615931 |
| `m_PlayerGuid` | `0x208` | uint64 | 0x7F2AA8C | 7721386650911881167 |
| `<CoreUserID>k__BackingField` | `0x220` | uint64 | 0x7F2AABC | 9044546765181615931 |
| `m_PlayerCountryId` | `0x228` | int32 | fieldOffsets[27215][103]=552 | 356 |
| `m_CurrentLoginCountryId` | `0x22C` | int32 | fieldOffsets[27215][104]=556 | 356 |
| `m_CachedPlayerId` | `0x230` | string | fieldOffsets[27215][105]=560 | "9044546765181615931" |
| `m_CachedCurrentLoginCountryId` | `0x238` | int32 (genericinst static type) | fieldOffsets[27215][106]=568 | 356 |
| `m_GameOpenID` | `0x330` | string | 0x7F3038C | "" |

`m_PlayerId == <CoreUserID>`; `m_CachedPlayerId` string equals the decimal of `m_PlayerId` ✓.

## Runtime `Il2CppClass` layout (custom protected, not stock Unity 2018.4)

`+0x00` low dword magic `0x434F446D` ('CODM') · `+0x78` static_fields pointer ·
`+0x90` qword hi32 = instance_size · `+0xA0` qword hi32 = static_fields_size · `+0xB0` u32 flags.

| class | live class ptr | magic | hdr inst | table inst | hdr static | table static | flags |
|---|---|---|---|---|---|---|---|
| GameBase.LocalPlayerDataStore (TD 27215) | `0x7fe2bf0e8f80` | `0x434f446d` | 960 | 960 | 80 | 80 | `0x100001` |
| GameUI.UIUtil (TD 24229) | `0x7fe2bda59f20` | `0x434f446d` | 224 | 224 | 344 | 344 | `0x100001` |
| GameEngine.SystemManager (TD 23166) | `0x7fe2bda544e8` | `0x434f446d` | 64 | 64 | 16 | 16 | `0x100001` |
| GameEngine.DataStoreManager (TD 21303) | `0x7fe2bf1b7648` | `0x434f446d` | 2624 | 2624 | 0 | 0 | `0x100001` |

## Registrations (live vs static file — all rows match)

`Il2CppMetadataRegistration` RVA `0xFCC19E0` (pairs count/ptr):

| slot | table | count | ptr RVA |
|---|---|---|---|
| `+0x00` | genericClasses | 129977 | `0xFAFE4D8` |
| `+0x10` | genericInsts | 34346 | `0xFABB388` |
| `+0x20` | genericMethodTable | 120293 | `0x89F0F4` |
| `+0x30` | types | 275104 | `0xF2B0348` |
| `+0x40` | methodSpecs | 123897 | `0xA069D8` |
| `+0x50` | fieldOffsets | 53219 | `0x101373B0` |
| `+0x60` | typeDefinitionsSizes | 53219 | `0x1019F2C8` |
| `+0x70` | metadataUsages | 278379 | `0xF87E880` |

`Il2CppCodeRegistration` RVA `0xFCC1938` (pairs count/ptr):

| slot | count | ptr RVA |
|---|---|---|
| `+0x00` | 485895 | `0xF4C9848` |
| `+0x10` | 3466 | `0xFCB3890` |
| `+0x20` | 59785 | `0xFC291C8` |
| `+0x30` | 23013 | `0xFBFC2A0` |
| `+0x40` | 10518 | `0xFC9DE78` |
| `+0x50` | 1856 | `0xFCBA4E0` |
| `+0x60` | 971 | `0x10207FC8` |

`metadataUsage` slot 58376 is `base+0x10495DD0`; the pair `dest 58376 → kind 6, methodSpec 14934` resolves
through the usage array at `0xF87E880` to that BSS slot. Usage 21528 → kind 1, type `0x2BA17` → LPDS class `0x7fe2bf0e8f80`.
Usages 16246 (UIUtil `0x311D8`) and 29186 (SystemManager `0x30703`) resolve their classes live as well;
usage 30360 (kind 1, type `0x2BA47`; live type entry decodes to class data 15360 = `GameBase.PushManager`) is still null this run and is not needed (method pointer 201950 reaches the method).

### Method pointers — table RVA `0xF4C9848` (methodPointers[methodIndex])

| method | methodIndex | slot RVA | code RVA | file bytes |
|---|---|---|---|---|
| `LocalPlayerDataStore..ctor` | 190114 | `0xf63cd58` | `0x7f265a8` | match |
| `LocalPlayerDataStore.InitializeDataStore` | 190116 | `0xf63cd68` | `0x7f26c30` | match |
| `LocalPlayerDataStore.get_PlayerId` | 190311 | `0xf63d380` | `0x7f26e1c` | match |
| `LocalPlayerDataStore.set_PlayerId` | 190312 | `0xf63d388` | `0x7f2a860` | match |
| `LocalPlayerDataStore.get_PlayerGuid` | 190313 | `0xf63d390` | `0x7f2aa8c` | match |
| `LocalPlayerDataStore.get_CoreUserID` | 190319 | `0xf63d3c0` | `0x7f2aabc` | match |
| `LocalPlayerDataStore.get_CachedPlayerId` | 190325 | `0xf63d3f0` | `0x7f2aba8` | match |
| `LocalPlayerDataStore.get_LocalPlayerGender` | 190287 | `0xf63d2c0` | `0x7f2a418` | match |
| `LocalPlayerDataStore.get_GameOpenID` | 190454 | `0xf63d7f8` | `0x7f3038c` | **decrypted at runtime** |
| `LocalPlayerDataStore.set_GameOpenID` | 190455 | `0xf63d800` | `0x7f30394` | **decrypted at runtime** |
| `LocalPlayerDataStore.GetPlayerAreaId` | 190532 | `0xf63da68` | `0x7f36e4c` | match |
| `LocalPlayerDataStore._LBP_InitializeDataStore` | 190542 | `0xf63dab8` | `0x7f37474` | match |
| `DataStoreManager.get_LocalPlayerDataStore` | 230995 | `0xf68cae0` | `0x7117d74` | match |
| `PushManager.get_Instance` | 201949 | `0xf653f30` | `0x806305c` | match |
| `PushManager.get_LocalPlayerDS` | 201950 | `0xf653f38` | `0x8063100` | match |
| `UIUtil.get_LocalPlayerDS` | 318046 | `0xf736b38` | `0x7768c80` | match |

## Modules (metadata images table @ file `0x33CDB4C`, 20 entries, sum of type counts = 53219)

| i | name | type_start | type_count |
|---|---|---|---|
| 0 | `mscorlib.dll` | 0 | 943 |
| 1 | `System.dll` | 943 | 425 |
| 2 | `Mono.Security.dll` | 1368 | 123 |
| 3 | `System.Core.dll` | 1491 | 95 |
| 4 | `UnityEngine.dll` | 1586 | 746 |
| 5 | `System.Xml.dll` | 2332 | 318 |
| 6 | `UnityEngine.UI.dll` | 2650 | 173 |
| 7 | `ICSharpCode.SharpZipLib.dll` | 2823 | 90 |
| 8 | `PandoraLogger.dll` | 2913 | 3 |
| 9 | `System.Runtime.Serialization.dll` | 2916 | 4 |
| 10 | `sharedRuntime.dll` | 2920 | 27 |
| 11 | `KdTreeLib.dll` | 2947 | 17 |
| 12 | `Newtonsoft.Json.dll` | 2964 | 261 |
| 13 | `PlayMaker.dll` | 3225 | 129 |
| 14 | `Poly2Tri.dll` | 3354 | 29 |
| 15 | `usequencerRuntime.dll` | 3383 | 63 |
| 16 | `websocket-sharp.dll` | 3446 | 64 |
| 17 | `zlib.net.dll` | 3510 | 26 |
| 18 | `Assembly-CSharp-firstpass.dll` | 3536 | 5735 |
| 19 | `Assembly-CSharp.dll` | 9271 | 43948 |

## Cross-check result

`MetadataRegistration 8/8 pairs live==file` · `CodeRegistration 8/8 pairs live==file` ·
`class headers vs sizes table 4/4 match` · `sizes table ptr RVAs 4/4 match` · `fieldOffsets ptr RVAs 4/4 match` ·
`types[] ptr RVAs 11/11 match` · `fieldOffsets row indices 12/12 map to verified field offsets` ·
`method bytes file==live 14/16` (the 2 mismatches are runtime-decrypted code; helper `0x73F2E30` also differs) · `descriptor chain → LPDS instance klass == usage 21528 class`.

## Notes

- Every RVA above is stable for 1.0.60; `base` and all heap/class/instance pointers are per-run (ASLR / heap).
- Metadata is v23 packed custom layout (80 B typeDef, 42 B method, 10 B field/param, 12 B property, 16 B event);
  the runtime registration tables live in `libunity.so`, at RVAs listed above.
- Runtime-decrypted code: `0x73F2E30`, `0x7F3038C` (get_GameOpenID), `0x7F30394` (set_GameOpenID) do not match the
  on-disk bytes; every other method checked matches the file byte-for-byte. Use the live bytes, not the file, for these three.
- Runtime-decrypted data: `sizes[15360]`/`fieldOffsets[15360]` at `0x700BF4`/`0x700C04` are obfuscated in the file and
  read as decoded `[16,-1,8,0]` live; type entries `0x2BA47`/`0x2BA49` are also 0x9E-obfuscated in the file and decode
  live to class type data `15360` (`GameBase.PushManager`). `0x55C3` and `0x23F34` are GENERICINST entries whose data
  words hold a runtime pointer (`0x7fe2e0276688`, `0x7fe2e01f2b68`). None of these are part of the chain.
- `libunity.so` class objects use a protected layout (`0x434F446D` magic) — stock Il2CppDumper class offsets do not apply;
  the table-derived field offsets still line up with live getters (see table above).
- `UIUtil.Instance + 0x28` (`m_LocalPlayerDS`, fieldOffsets[24229][10]=0x28) is null in this pre-login state;
  the DataStoreManager path works and resolves the same `LocalPlayerDataStore` instance.
- Captured values are the live guest/login state of pid 19547 at capture time (nick `1SamiKern1AaKT`, player id `9044546765181615931`).
