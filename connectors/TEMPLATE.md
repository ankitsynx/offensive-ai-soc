# Telemetry Connector Template

Every connector lives under `connectors/<connector_name>/` and converts raw vendor/OS logs into the normalized OCSF-aligned `NormalizedEvent` schema.

## Required Files

```text
connectors/<connector_name>/
├── manifest.yaml       # Connector metadata validated against connectors/schema.json
├── README.md           # Supported formats, sample log, redaction rules
└── sample.jsonl        # Redacted synthetic example events (no real PII/secrets)
```

## Design Requirements

1. **Normalize at the edge:** Map raw fields into standard top-level fields (`event_category`, `event_action`, `outcome`, `severity`, `src_ip`, `dst_ip`, `username`, `hostname`, `resource`, `raw_source`).
2. **Redact secrets & PII:** Pass raw messages through the collector redactor before storage or embedding.
3. **Preserve provenance:** Always attach `source_connector` and `raw_event_ref` / SHA-256 digest so the Supreme Agent and analysts can audit detections back to source data.
4. **Drop known benign noise safely:** Mark/drop high-volume health checks only via explicit, documented filters.
5. **Treat fields as untrusted:** Never interpolate raw log strings into shell commands, SQL, or LLM system instructions.
