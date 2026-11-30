# Product

## Register

product

## Users

Operators and maintainers use the web interface to find a Minecraft server, control its power, use its console, and inspect its files. Administrators and auditors use the controller API and CLI for change sessions, resource inventory, and operational records.

## Product Purpose

Kitsunebi is the MCPlayNetwork management plane. GameAP 4 runs the servers and provides console and file access. The web interface presents the servers each operator can access. The controller owns service intent, permissions, change plans, verification, and audit history.

## Brand Personality

Use short labels, stock components, and a dark gray theme. If a request fails or its outcome is uncertain, tell the operator what happened and where to check.

## Anti-references

Omit decorative branding, subtitles that repeat headings, activity counters, and routine refresh buttons.

## Design Principles

- Open on the server list. Keep power, console, and files together under the selected server.
- Show the observed state and impact when an operator reviews a power action.
- Keep change planning, audit records, and resource inventory in the management API and CLI.
- Read operational state from the controller. Keep server and file selections in the URL.
- Make every mutation explicit, bounded, and reversible where possible.
- Keep the management plane from becoming a dependency for running services.

## Accessibility & Inclusion

Target WCAG 2.2 AA. All workflows must work with keyboard navigation, visible focus, 200% zoom, semantic status text (never color alone), and reduced-motion preferences. Touch targets are at least 44px. Core functions remain available on tablet and mobile layouts.
