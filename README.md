# Kitsunebi

Kitsunebi manages Minecraft services for MCPlayNetwork. Its Rust controller
stores service configuration, access policies, change plans and audit records
in MySQL. GameAP 4.4.2 runs the servers and provides status, console and file
access. Running servers continue operating during a controller outage.

The [web panel](web/src/routes) lists accessible servers and offers power
controls, a console and read-only file browsing. The controller checks each
operation against the selected service. The [CLI](crates/kitsunebi-cli/src/main.rs)
and the [management API](openapi/openapi.json) also expose inventory, change
sessions and operation history.

[Architecture](docs/architecture.md) describes service ownership, authorization
and how the controller verifies changes. The [database schema](migrations)
and [OpenAPI generator](crates/kitsunebi-api/src/openapi.rs) define the
persistence and HTTP contracts.
