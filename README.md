# Dissect triage archives to JSONL

This project watches for triage archives and writes artifact records as JSONL. It is built on [Dissect](https://github.com/fox-it/dissect), the digital forensics toolkit developed by Fox-IT.

## Run

```bash
sudo docker compose up -d --build dissect
sudo docker compose logs -f dissect
```

Place each archive directly in its collector folder.

| Folder | Input |
| --- | --- |
| `triage_raw/kape/` | KAPE ZIP, including Deflate64 |
| `triage_raw/uac/` | UAC TAR or ZIP |
| `triage_raw/velociraptor/` | Velociraptor ZIP with uploaded files |

The watcher waits for each upload to settle before processing it. It **removes the input archive after publishing the result**. Keep a separate copy if you need the original. Failed archives stay in place and are skipped across restarts. Replace a failed file to submit a corrected copy.

## Results

Each completed result appears in `triage_processed/<archive-name>/` with `jsonl/`, `logs/`, `manifest.json`, and `source.json`. Check `failed_functions` in the manifest for plugin failures and `triage_processed/_service_errors.jsonl` for failed archives. Move an existing result aside before reprocessing its archive.

The image build installs and checks the Python dependencies. On startup, the watcher checks the pinned packages, 7-Zip, and `target-query`, then creates any missing collector directories. Compose defaults to UID/GID `1000:1000`. If you removed the two bind-mount roots, recreate them as your host user with `mkdir -p triage_raw triage_processed` before starting Compose. See [compose.yaml](compose.yaml) for UID/GID, polling, parser, and extraction settings.

If upgrading from the old layout, stop the old service and move pending inputs from `evidence_raw/` into their collector folders. Move existing results from `evidence_processed/` into `triage_processed/`.
