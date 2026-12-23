# Übersetzen

Die Texte der WebUI, der API-Fehler und der CLI stehen in `i18n/<sprache>.json` (verschachtelt, Englisch `en.json` ist die Quelle).
Fachbegriffe aus `i18n/glossary.json` bleiben in jeder Sprache englisch („Die Site wurde gespeichert“, „Rate Limit pro IP“).

## Werkzeug `i18n-sync`

```sh
go run ./cmd/i18n-sync                    # Stand je Sprache: fehlende, veraltete, verwaiste Keys
go run ./cmd/i18n-sync -check             # Prüfung (CI): Keys, Platzhalter, Glossar, leere Texte; mit -strict-lint auch feste UI-Texte
go run ./cmd/i18n-sync -translate ai      # Entwürfe über die KI-Einstellungen (-ai-config, Standard /etc/caddyevolved/ai.json)
DEEPL_API_KEY=… go run ./cmd/i18n-sync -translate deepl
go run ./cmd/i18n-sync -accept            # geprüfte Entwürfe übernehmen
```

- **Veraltet:** `i18n/.source-hashes.json` merkt sich je Sprache und Key, aus welchem englischen Text übersetzt wurde. Ändert sich der englische Text, gilt die Übersetzung als veraltet.
- **Entwürfe** landen nur in `i18n/<sprache>.review.json` (flach: Key → Text). Ein Mensch prüft und korrigiert sie, `-accept` übernimmt nur Entwürfe, die die Prüfung bestehen; die anderen bleiben in der Entwurfsdatei. Nichts geht ungeprüft live.
- **Platzhalter** `{name}` und Plural-Formen `{count, plural, one {…} other {…}}` müssen erhalten bleiben – übersetzt werden nur die Wörter in den Plural-Zweigen.

## Stand je Sprache

`go run ./cmd/i18n-sync` zeigt für jede Sprache, wie viel übersetzt und aktuell ist, zum Beispiel
`de: 4100/4100 Keys (100 %), 0 fehlen, 0 veraltet, 0 verwaist`. Fehlt ein Text, erscheint er auf Englisch.

## Neue Sprache

1. `i18n/fr.json` anlegen (`{}` genügt). Der Dateiname ist das Kürzel der Sprache (`fr`, `pt-BR`).
2. `go run ./cmd/i18n-sync -lang fr -translate ai` → `i18n/fr.review.json` prüfen → `go run ./cmd/i18n-sync -lang fr -accept`.
3. `go run ./cmd/i18n-sync -check` muss grün sein.
4. Neu bauen (`npm run build` in `ui/`, dann das Programm) – die Sprache steht danach in der Auswahl, ohne Code-Änderung.

## Glossar

- `i18n/glossary.json` listet die Begriffe, die in jeder Sprache englisch bleiben. Steht ein Begriff im englischen Text, muss er auch in der Übersetzung stehen.
- Hat eine Sprache ein übliches eigenes Wort, trägt man sie beim Begriff ein: `{"term": "Certificate", "translated": ["de"]}`.

## Plural

`{count, plural, one {# Site} other {# Sites}}` – `#` ist die Zahl. `other` ist Pflicht, `=0 {keine}` ist möglich.
Welche Form gilt, entscheidet in der WebUI der Browser (`Intl.PluralRules`), im Server `pluralCategory` in `i18n/i18n.go`.
Der Server kennt bisher `one` und `other`; braucht eine Sprache mehr Formen (Polnisch, Russisch …), dort ergänzen.

## Texte des Servers (`server.…`)

Der Go-Code schreibt seine Meldungen auf Deutsch. Übersetzt wird erst bei der Ausgabe (API-Antwort, Kommandozeile, Benachrichtigung) –
so folgen auch früher gespeicherte Protokolleinträge der gewählten Sprache.

- Jede Meldung steht unter `server.<paket>` in `de.json` genau wie im Code, Werte als `{a}`, `{b}` … in ihrer Reihenfolge:
  `"Backup " + name + " erstellt"` → `Backup {a} erstellt`. In den anderen Sprachen dürfen die Werte anders stehen.
- Ein Test (`internal/i18nsync`, `TestServerTextsAreInTheCatalog`) meldet neue deutsche Texte ohne Eintrag.
- In der API werden nur Felder übersetzt, die Texte des Programms enthalten (`internal/api/lang.go`). Eingaben des Nutzers bleiben unberührt.
- Die Kommandozeile richtet sich nach `CADDYEVOLVED_LANG`, dann `LC_ALL`, `LC_MESSAGES`, `LANG`; sonst Englisch.
- Kommentare in erzeugten Dateien (Caddyfile) bleiben deutsch.

Rechts-nach-links-Sprachen (Arabisch, Hebräisch) sind vorerst nicht vorgesehen.
