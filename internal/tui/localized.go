package tui

import (
	"io"

	"caddyevolved/i18n"
)

// Unwrap returns the writer below a translating one, so that callers can
// still see whether it is a terminal.
func Unwrap(w io.Writer) io.Writer {
	for {
		u, ok := w.(interface{ Unwrap() io.Writer })
		if !ok {
			return w
		}
		w = u.Unwrap()
	}
}

// Localized translates every question before ui shows it. What the user
// types never passes through here.
func Localized(ui UI, lang string) UI {
	if lang == i18n.ServerSource {
		return ui
	}
	if r, ok := ui.(*raw); ok {
		r.lang = lang
	}
	if p, ok := ui.(*plain); ok {
		p.out = i18n.TerminalWriter(lang, p.out)
	}
	return localized{ui, lang}
}

type localized struct {
	ui   UI
	lang string
}

func (l localized) t(s string) string { return i18n.TerminalText(l.lang, s) }

func (l localized) Banner(title, sub string) { l.ui.Banner(l.t(title), l.t(sub)) }
func (l localized) Section(title string)     { l.ui.Section(l.t(title)) }
func (l localized) Warn(text string)         { l.ui.Warn(l.t(text)) }
func (l localized) Close()                   { l.ui.Close() }
func (l localized) Out() io.Writer           { return i18n.TerminalWriter(l.lang, l.ui.Out()) }

func (l localized) Note(title string, lines ...string) {
	out := make([]string, len(lines))
	for i, s := range lines {
		out[i] = l.t(s)
	}
	l.ui.Note(l.t(title), out...)
}

func (l localized) Select(title string, opts []Option, def int) (int, error) {
	out := make([]Option, len(opts))
	for i, o := range opts {
		o.Label, o.Desc, o.Tag, o.Reason = l.t(o.Label), l.t(o.Desc), l.t(o.Tag), l.t(o.Reason)
		out[i] = o
	}
	return l.ui.Select(l.t(title), out, def)
}

func (l localized) Multi(title, help string, items []Item) ([]string, error) {
	out := make([]Item, len(items))
	for i, it := range items {
		it.Label, it.Desc, it.Group, it.Tag = l.t(it.Label), l.t(it.Desc), l.t(it.Group), l.t(it.Tag)
		out[i] = it
	}
	return l.ui.Multi(l.t(title), l.t(help), out)
}

func (l localized) Input(label string, o InputOpts) (string, error) {
	o.Help = l.t(o.Help)
	if check := o.Validate; check != nil {
		o.Validate = func(v string) error {
			if err := check(v); err != nil {
				return translated{err, l.t(err.Error())}
			}
			return nil
		}
	}
	return l.ui.Input(l.t(label), o)
}

func (l localized) Confirm(label string, def bool) (bool, error) {
	return l.ui.Confirm(l.t(label), def)
}

type translated struct {
	error
	text string
}

func (t translated) Error() string { return t.text }
func (t translated) Unwrap() error { return t.error }
