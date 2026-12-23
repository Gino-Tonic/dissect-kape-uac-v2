# Triage parsing using Dissect to output JSONL

This project watches for triage archives and writes artifact records as JSONL. It is built on [Dissect](https://github.com/fox-it/dissect), the digital forensics toolkit developed by Fox-IT.
Intent is to ingest jsonl into ELK for analysis

## Run

```bash
sudo docker compose up -d --build dissect
```

Place each archive directly in its collector folder.

| Folder | Input | Remarks |
| --- | --- | --- |
| `triage_raw/kape/` | KAPE ZIP, including Deflate64 | |
| `triage_raw/uac/` | UAC TAR or ZIP | |
| `triage_raw/velociraptor/` | Velociraptor ZIP with uploaded files | Export a `windows.triage.target` collection. |

The watcher waits for each upload to settle before processing it. After publishing the result, it moves the original into `triage_raw/archive/`. If that filename is already present, the watcher keeps the new copy in a separate subfolder. Failed archives stay in place and are skipped across restarts. Replace a failed file to submit a corrected copy.

## Results

Each completed result appears in `triage_processed/<archive-name>/` with `jsonl/`, `logs/`, `manifest.json`, and `source.json`. Move an existing result aside before reprocessing its archive.

The image build installs and checks the Python dependencies. 
On startup, the watcher checks the pinned packages, 7-Zip, and `target-query`, then creates any missing collector directories. 

Compose defaults to UID/GID `1000:1000`. If you removed the two bind-mount roots, recreate them as your host user with `mkdir -p triage_raw triage_processed` before starting Compose. See [compose.yaml](compose.yaml) for UID/GID, polling, parser, and extraction settings.

If upgrading from the old layout, stop the old service and move pending inputs from `evidence_raw/` into their collector folders. Move existing results from `evidence_processed/` into `triage_processed/`.

## Logging

Follow live processing with `sudo docker compose logs -f dissect`. 

For completed runs, see `logs/processing.log` and check `failed_functions` in `manifest.json`. 

Archive failures are logged in `triage_processed/_service_errors.jsonl`.
