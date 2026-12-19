# GameAP API snapshot

[openapi-v4.4.2.yaml](openapi-v4.4.2.yaml) is the [upstream GameAP 4.4.2 schema](https://raw.githubusercontent.com/gameap/gameap/v4.4.2/openapi/openapi.yaml).
The [adapter](../../../crates/kitsunebi-gameap/src/lib.rs) pins its SHA-256
digest as `OFFICIAL_SCHEMA_SHA256`. The process-manager observation endpoint
belongs to the [separate plugin](../../../integrations/gameap-plugin/src/lib.rs).
