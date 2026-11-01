# Logstash normalization

`pipeline.conf` reads completed JSONL files from `/evidence_processed/*/jsonl/`, drops record-descriptor lines, parses each record, and maps common fields into ECS. Mount `evidence_processed` read-only at `/evidence_processed` in the Logstash container and persist Logstash's data directory so its file input sincedb survives restarts.

The pipeline retains the original event fields unless it explicitly renames them. Collection-specific record metadata is placed under `dissect.*`. It maps common event, process, user, host, file, registry, and time fields. `@timestamp` uses the original record's `ts`; separate execution intervals, file timestamps, registry last-write times, and parser generation time keep their distinct meanings.

## Important mapping limits

- `process.start` is set only where the record has an explicit execution start (for example, browser download start or SRUM application timeline). A Prefetch record's `ts` is retained as the artifact event time; it is not assumed to be the last execution time. Prefetch `runcount` is retained under `dissect.prefetch.run_count`.
- Amcache `mtime_regf` and `link_date` are evidence timestamps, but they do not mean file creation or execution. They remain in `dissect` unless their precise semantics are validated. Use LNK `lnk_ctime` for `file.created`, and retain the target file times separately as source fields.
- Registry key last-write is available in some plugins (for example `regf_mtime`), not all. A generic registry value name/data is mapped only when the record actually provides those fields.
- Windows EVTX uses `EventID` as `event.code`. Provider, channel, record ID, and execution details are preserved or mapped where the data supports ECS semantics.
- Dissect `_generated` is parser generation time and maps to `event.created`; it is not the evidence event time.
- The source paths emitted by Dissect may be collection-relative or temporary extraction paths. They are retained as provenance and should not be treated as an original host filesystem path unless the record's artifact field says so.

This initial pipeline targets the schemas observed in the current KAPE and UAC outputs. Test it against the matching Logstash version before indexing a full case. For reliable replay, use persistent sincedb, preserve the original JSONL, and choose a stable Elasticsearch document ID based on a case identifier plus record source and record identity when your deployment defines those identifiers.
