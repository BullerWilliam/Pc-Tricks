# Pc Tricks

## EXE to PS1

Run the converter with Windows PowerShell 5.1 or PowerShell 7:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\ExeToPs1.ps1 .\MyApp.exe
```

The converter creates `MyApp_handled.ps1`. The generated PS1 contains the original EXE as an embedded, compressed payload, extracts it to a per-user cache, and runs it with the arguments passed to the PS1. Resources stored inside the EXE stay intact. The converter and generated file are each a single PS1 file and use built-in PowerShell and .NET only.

If the program needs files beside the EXE, include its folder:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\ExeToPs1.ps1 .\MyApp\MyApp.exe -BundleDirectory .\MyApp
```

This bundles every file in that folder and keeps the relative paths. Review the folder first, because the entire folder is embedded.

A PS1 cannot turn every possible native or managed instruction into PowerShell source. The default mode preserves the original executable bytes and runs the original program on Windows, so its behavior depends on Windows compatibility, permissions, drivers, runtimes, services, and any files or system state that were not bundled. This is a self-extracting runner, not a universal decompiler.

The older static translator remains available for supported .NET entry points with `-StaticManagedTranslation`. It supports only a limited instruction and call set and does not bundle or run the source EXE.

The EXE is not started while the converter is packaging it. The generated PS1 does run it when launched.
