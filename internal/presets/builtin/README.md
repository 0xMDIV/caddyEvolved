# Mitgelieferte Presets

Eine Datei pro Preset: `<id>.json`, `id` englisch in kebab-case und beschreibt,
**was** das Preset tut (z. B. `baseline-hardening`, `block-scanner-user-agents`).

```json
{
  "version": 1,
  "id": "example-preset",
  "name": "Anzeigename",
  "description": "Was es tut.",
  "level": "safe | medium | strict",
  "risks": "Was kaputtgehen kann.",
  "recommended": false,
  "plugins": [{ "id": "<Katalog-ID aus internal/plugins>" }],
  "global": { "…": "JSON-Merge-Patch auf die globalen Optionen" },
  "site": { "…": "JSON-Merge-Patch auf jede gewählte Site" },
  "includes": ["andere-preset-id"],
  "requires": ["crowdsec-engine"]
}
```

Eigene Presets im selben Format unter `/etc/caddyevolved/presets/`; gleiche `id`
ersetzt das mitgelieferte. Unbekannte Felder werden abgelehnt, nicht ignoriert.
