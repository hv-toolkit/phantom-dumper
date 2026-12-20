# Reference sources

Read-only C# snapshots vendored from [Perfare/Il2CppDumper](https://github.com/Perfare/Il2CppDumper)
(MIT, see [`LICENSE`](LICENSE)) and used as format references while implementing
the pure-Python engine in `core/`.

Nothing in this folder is compiled or executed by Phantom Dumper. `tree.json`
records the upstream git tree the snapshots were taken from (commit
`4741d46ba9cd6159c5d853eb9d6fc48b4bfa2b1a`).

| File | Reference for |
|------|---------------|
| `Il2Cpp_Il2Cpp.cs`, `Il2Cpp_Il2CppClass.cs` | type / method / field model (`core/il2cpp.py`, `core/layout.py`) |
| `Il2Cpp_Metadata.cs`, `Il2Cpp_MetadataClass.cs` | metadata header + table layout (`core/metadata.py`) |
| `Outputs_ScriptJson.cs`, `Outputs_StructGenerator.cs`, `Outputs_Il2CppDecompiler.cs` | output formats — **not** copied; Phantom Dumper emits its own `dump.cs`, `script.json`, `stringliteral.json`, `il2cpp.h` |
| `Utils_Il2CppExecutor.cs`, `Program.cs` | ELF / registration layout cross-checks |
