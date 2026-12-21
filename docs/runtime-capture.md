# Runtime capture packages

Three small evidence packages captured live from running games are tracked in
the repository. They document real runtime coordinates (RVA, GOT slots,
InitBase globals, class layouts and live values) for the builds that were
running on 2026-12-20. Nothing in the tool reads these files at runtime — they
are archival evidence that sits beside the static pipeline.

`tools/derive_runtime.py` uses the three `runtime_offsets.json` files as the
reference for its `cross_check` and writes derived outputs to the gitignored
`outputs_runtime/<slug>/` tree (`runtime_derived.json` + `RUNTIME_OFFSETS.md`,
plus live/reuse `dumps/`). See [`usage.md`](usage.md#runtime-derive) and
[`verification.md`](verification.md#runtime-derive-verification).

| Folder | Target | Package | ABI | PID | Captured (UTC+8) |
|--------|--------|---------|-----|-----|------------------|
| `runtime_codm_1.0.60/` | Call of Duty: Mobile 1.0.60 | `com.activision.callofduty.shooter` | arm64-v8a | 19547 | 2026-12-20T22:32:58+08:00 |
| `runtime_ffmax_2.136.1/` | Free Fire MAX 2.136.1 | `com.dts.freefiremax` | arm64-v8a | 4284 | 2026-12-20T20:48:03+08:00 |
| `runtime_ffn_1.135.1/` | Garena Free Fire 1.135.1 | `com.dts.freefireth` | arm64-v8a | 7830 | 2026-12-20T20:54:30+08:00 |

## Capture method

- **Device**: `MEmu x86_64 Android 9, arm64 image translated by libhoudini`
  (same string in all three `runtime_offsets.json` files).
- **Tool**: Frida 16.7.19 (Python) → remote frida-server at
  `/data/local/tmp/.fsrv` → `session.attach(pid)`.
- **No spawn gating, no Interceptor hooks.** Reads `/proc/self/maps` and
  native pointer values only.
- Base selection rule (all three): base = mapping whose first dword is ELF
  magic `0x464C457F` (and, for the two `libil2cpp.so` packages, whose
  `base + <writable slot>` lands in a writable mapping — libil2cpp is mapped
  twice: a whole-file `r--p` mmap and the real PT_LOAD load; only the real load
  base has the writable slot).
- Every offset in the JSON files is an **RVA relative to the load base**; the
  live addresses (`base_this_run`, class pointers, GOT values) are per-run
  samples and change with ASLR.
- The ad-hoc Frida attach snippets used at capture time were session scratch
  and are not part of the repository; the raw evidence (maps lines, hexdumps,
  class headers, module tables) is preserved in `raw_live_attach.json`.

Each folder contains the same three files:

| File | Content |
|------|---------|
| `runtime_offsets.json` | Structured capture (`schema: "v-runtime-offsets/1"`): target, package, abi, device, captured timestamp, capture method, input hashes, module info, `runtime_offsets`, `runtime_values_this_run`, `static_cross_check`, `modules`, `evidence` |
| `raw_live_attach.json` | Raw snapshot: maps lines, class header hexdumps, descriptor chain, registration tables, module table |
| `RUNTIME_OFFSETS.md` | Human-readable notes: coordinates, chains, field tables, registration tables |

> The `RUNTIME_OFFSETS.md` files contain UTF-8 replacement artifacts (`�?"`,
> `�+'`, `�`) where arrows/em-dashes were emitted through a non-UTF-8 console
> during capture. They are preserved byte-for-byte as captured evidence and
> their hashes are locked in `docs/verification.md`; the JSON files are clean
> UTF-8.

## Call of Duty: Mobile 1.0.60 (`runtime_codm_1.0.60/`)

- **Inputs**: `libunity.so` ELF64 aarch64, 274,610,392 B, SHA-256
  `7b4a28e5f3f8cbfd5773d8ac9fc514fabf64e9bb36ab63cc094aded6169ff1d9`;
  `global-metadata.dat`, 63,951,972 B, SHA-256
  `4392275ddf22686042ca6501d7e190d3175f5d58aad35da93774ec6a567d9ce4`
  (v23 packed layout, 53,219 typedefs, 493,116 methods, 364,615 fields).
- **No separate `libil2cpp.so`**: the IL2CPP runtime and both registration
  tables live inside `libunity.so`; `libunity.so` is mapped once (linear, 19
  map lines this run). Metadata is mapped read-only from
  `/storage/emulated/0/Android/data/com.activision.callofduty.shooter/files/il2cpp/Metadata/global-metadata.dat`.
- **Registrations**: `Il2CppMetadataRegistration` RVA `0xFCC19E0`
  (types 275,104 @ `0xF2B0348`, fieldOffsets 53,219 @ `0x101373B0`,
  typeDefinitionsSizes 53,219 @ `0x1019F2C8`, …);
  `Il2CppCodeRegistration` RVA `0xFCC1938`. Live values matched the static file
  on every checked row.
- **Custom class layout** (`0x434F446D` "CODM" magic at `+0x00`, not stock
  Unity 2018.4): `+0x78` static_fields pointer, `+0x90` qword hi32 =
  instance_size, `+0xA0` qword hi32 = static_fields_size, `+0xB0` u32 flags.
- **Chain**: `PushManager.get_LocalPlayerDS` RVA `0x8063100` (methodIndex
  201950) → usage slot `0x10495DD0` → descriptor named `get_Instance` →
  `DataStoreManager` instance → `inst+0x70` `mLocalPlayerDataStore` →
  `GameBase.LocalPlayerDataStore` (TD 27215, byval type `0x2BA17`, instance
  960 B, static 80 B).
- **Sample fields**: `m_CountryId @ 0x38`, `m_LocalPlayerGender @ 0x60`,
  `m_PlayerNickName @ 0x68` (`"1SamiKern1AaKT"` this run), `m_PlayerId @ 0x78`
  (`9044546765181615931`), `m_PlayerGuid @ 0x208`, `<CoreUserID>k__BackingField
  @ 0x220`, `m_PlayerCountryId @ 0x228`, `m_CurrentLoginCountryId @ 0x22C`,
  `m_CachedPlayerId @ 0x230` (string `"9044546765181615931"`),
  `m_CachedCurrentLoginCountryId @ 0x238`, `m_GameOpenID @ 0x330`.

## Free Fire MAX 2.136.1 (`runtime_ffmax_2.136.1/`)

- **Inputs**: `libil2cpp.so`, 185,141,488 B, SHA-256
  `11e0238786aac03e57c5f47896237e8d0764f37662a4860e5bbd34b413064105`;
  decrypted `global-metadata.dec.dat`, 46,232,904 B, SHA-256
  `f6ba40872204390d49e146c9ef1af5678db79e2d7628ad346b33c61c91851d8c`
  (v31, 45,098 typedefs, 349,178 methods).
- **Mapping**: libil2cpp mapped twice (whole-file `r--p` mmap `0x7fe274f6f000`,
  real base `0x7fe2c4f00000` this run); the real base is the one where
  `base + 0xAACF380` is writable.
- **`COW.GameFacade::GetLocalPlayerUserID`** — RVA `0x77FBD98` (token
  `0x0600A2BE`, rid 41662):

  | RVA / offset | Meaning | Live value this run |
  |--------------|---------|---------------------|
  | `0xAE481FA` | guard byte (`ldrb [x19,#0x1FA]`) | `1` |
  | `0xA598298` | GOT slot → InitBase global | `0x7fe2cf9cf380` = base + `0xAACF380` |
  | `0xAACF380` | InitBase global (metadata token `0x20011A9B` before init → `Il2CppClass*` COW.GameFacade after) | `0x7fe2977b7180` |
  | `cls+0xE0` | class init flag (u32) | `1` |
  | `cls+0xB8` | `static_fields` | `0x7fe2ed0c1a80` |
  | `sf+0x58` | static field, u64 — local player user ID | `19447698107` (`0x4872C52BB`) |

- **Runtime read path**:
  `got = *(u64*)(base + 0xA598298)` → `cls = *(u64*)got` →
  `sf = *(u64*)(cls + 0xB8)` → `uid = *(u64*)(sf + 0x58)`.
- 49 modules in the module table; static cross-checks match.

## Garena Free Fire 1.135.1 (`runtime_ffn_1.135.1/`)

- **Inputs**: `libil2cpp.so`, 181,345,528 B, SHA-256
  `e7829e3d448f46032a910a87f673e85bc1d2e16c88195fc3f66e8ac2cb79ad5b`;
  decoded `global-metadata.dat`, 45,771,520 B, SHA-256
  `53a6fd99dc53ce57bc6a793bc3c8f7cffd587f44747405686ac30093ac58379f`
  (v29, 44,769 typedefs, 345,320 methods, 49 images).
- **Mapping**: libil2cpp mapped twice (whole-file `r--p` mmap `0x7fe27af0a000`,
  real base `0x7fe2c5000000` this run); real base has writable
  `base + 0xA98DF40`.
- **`COW.GameFacade::GetLocalPlayerUserID`** — RVA `0x73FEC6C` (token
  `0x0600955C`, rid 38236):

  | RVA / offset | Meaning | Live value this run |
  |--------------|---------|---------------------|
  | `0xAD0128B` | guard byte (`ldrb [x19,#0x28B]`) | `1` |
  | `0xA461E38` | GOT slot → InitBase global | `0x7fe2cf98df40` = base + `0xA98DF40` |
  | `0xA98DF40` | InitBase global (metadata token `0x2001178F` before init → `Il2CppClass*` COW.GameFacade after) | `0x7fe2c1d88180` |
  | `cls+0xE0` | class init flag (u32) | `1` |
  | `cls+0xB8` | `static_fields` | `0x7fe2e6681a80` |
  | `sf+0x58` | static field, u64 — local player user ID | `0` this run (title screen, no login) |

- **Runtime read path**: `got = *(u64*)(base + 0xA461E38)` →
  `cls = *(u64*)got` → `sf = *(u64*)(cls + 0xB8)` → `uid = *(u64*)(sf + 0x58)`.
- 49 modules; static cross-checks match.

## Package hashes

| File | Bytes | SHA-256 |
|------|------:|---------|
| `runtime_codm_1.0.60/raw_live_attach.json` | 54,114 | `c7916ba68a7ac95d2ecab5492dd128b483186f672746fdd7cd0cdca41cc18e79` |
| `runtime_codm_1.0.60/runtime_offsets.json` | 34,451 | `455e46cd6a4f76217398cb03910a3a236ba54ebacaec687948efee330ea8e7e6` |
| `runtime_codm_1.0.60/RUNTIME_OFFSETS.md` | 11,668 | `d48b47cb851f07d55da44cb8649b5e1edcec08982542e846fde47511be3783de` |
| `runtime_ffmax_2.136.1/raw_live_attach.json` | 11,349 | `f606a0a9ac0ca30d8d7e171ef370b97c6bce1bcf773d1b7d1c435bf216f7071e` |
| `runtime_ffmax_2.136.1/runtime_offsets.json` | 15,154 | `a8c6a06f101c7c7b266483ef11057b6f5ae5846c3cec9a778b39e9024d551154` |
| `runtime_ffmax_2.136.1/RUNTIME_OFFSETS.md` | 5,235 | `4b9d254e38e3beb6859f58cc7261970a83225f609d5e457522a5682bbfe5c9c1` |
| `runtime_ffn_1.135.1/raw_live_attach.json` | 11,012 | `24426c4097bd446736863477201192bc0983aa89288d73697576feb3cbfe5f86` |
| `runtime_ffn_1.135.1/runtime_offsets.json` | 18,251 | `cff3707e3ebe209258a697120155393c23db5b3bcaea4fda752e80e5d61f91a3` |
| `runtime_ffn_1.135.1/RUNTIME_OFFSETS.md` | 6,530 | `1572799734b81c99a5e0d3f69b572c37aed44e07ce7301a1cab0778e3c7c8408` |

## Caveats

- All live addresses are per-run samples. Reuse the RVAs and offsets, never
  the absolute pointers.
- `runtime_ffn_1.135.1` was captured at the title screen, so the user-ID field
  reads `0`; the chain itself (GOT → InitBase → class → static_fields → field)
  is the reusable evidence.
- `runtime_ffn_1.135.1` was installed from `free-fire-1.135.1-an1.com.apk`; one
  streaming `adb install` failed silently, so the APK was pushed to
  `/data/local/tmp/ffn.apk`, md5-verified and installed with `pm install -r`.
- `runtime_codm_1.0.60` has a custom protected `Il2CppClass` layout (magic
  `0x434F446D`), so stock Unity offsets (`+0xB8` static_fields, etc.) do not
  apply to that build.
