# Raw triage archives

Place each archive directly in its collector folder. The folder determines the collection type.

- `kape/` accepts KAPE ZIP archives.
- `uac/` accepts UAC TAR and ZIP archives.
- `velociraptor/` accepts Velociraptor collection ZIP archives with uploaded files.

The service moves each successfully processed archive into `archive/`. Failed inputs stay in their collector folders.
