# Übersetzen

Die Texte der WebUI, der API-Fehler und der CLI stehen in `i18n/<sprache>.json` (verschachtelt, Englisch `en.json` ist die Quelle).
Fachbegriffe aus `i18n/glossary.json` bleiben in jeder Sprache englisch („Die Site wurde gespeichert“, „Rate Limit pro IP“).

## Werkzeug `i18n-sync`

```sh
go run ./cmd/i18n-sync                    # Stand je Sprache: fehlende, veraltete, verwaiste Keys
go run ./cmd/i18n-sync -check             # Prüfung (CI): Keys, Platzhalter, Glossar, leere Texte; meldet feste UI-Texte
go run ./cmd/i18n-sync -translate ai      # Entwürfe über die KI-Einstellungen (-ai-config, Standard /etc/caddyevolved/ai.json)
DEEPL_API_KEY=… go run ./cmd/i18n-sync -translate deepl
go run ./cmd/i18n-sync -accept            # geprüfte Entwürfe übernehmen
```

- **Veraltet:** `i18n/.source-hashes.json` merkt sich je Sprache und Key, aus welchem englischen Text übersetzt wurde. Ändert sich der englische Text, gilt die Übersetzung als veraltet.
- **Entwürfe** landen nur in `i18n/<sprache>.review.json` (flach: Key → Text). Ein Mensch prüft und korrigiert sie, `-accept` übernimmt nur Entwürfe, die die Prüfung bestehen; die anderen bleiben in der Entwurfsdatei. Nichts geht ungeprüft live.
- **Platzhalter** `{name}` und Plural-Formen `{count, plural, one {…} other {…}}` müssen erhalten bleiben – übersetzt werden nur die Wörter in den Plural-Zweigen.

## Neue Sprache

1. `i18n/fr.json` anlegen (`{}` genügt) – die Sprache erscheint dadurch in der Auswahl, ohne Code-Änderung.
2. `go run ./cmd/i18n-sync -lang fr -translate ai` → `i18n/fr.review.json` prüfen → `-accept`.
3. `go run ./cmd/i18n-sync -check` muss grün sein.

Plural-Regeln: `one` und `other` sind Pflicht; die Kategorie wählt `internal`-seitig die Sprache (siehe `i18n/i18n.go`, `pluralCategory`).
Rechts-nach-links-Sprachen (Arabisch, Hebräisch) sind vorerst nicht vorgesehen.
