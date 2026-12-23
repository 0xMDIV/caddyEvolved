// Translations for the WebUI. The catalogs are the JSON files in /i18n at the
// repository root, shared with the Go server (package caddyevolved/i18n).
// en.json is complete; a key missing in another language shows English, a
// key missing everywhere shows the key – never an empty text.
// Placeholders: {name}; plurals: {count, plural, one {# file} other {# files}}.
// Terms in i18n/glossary.json stay English in every language.
import { createContext, Fragment, ReactNode, useCallback, useContext, useMemo, useState } from "react";

type Tree = { [k: string]: string | Tree };

const files = import.meta.glob<{ default: Tree }>("../../i18n/*.json", { eager: true });

function flatten(t: Tree, prefix = "", out: Record<string, string> = {}): Record<string, string> {
  for (const [k, v] of Object.entries(t)) {
    const key = prefix ? `${prefix}.${k}` : k;
    if (typeof v === "string") out[key] = v;
    else flatten(v, key, out);
  }
  return out;
}

const catalogs: Record<string, Record<string, string>> = {};
for (const [path, mod] of Object.entries(files)) {
  const lang = path.replace(/^.*\//, "").replace(/\.json$/, "");
  if (/^[a-z]{2,3}(-[A-Z]{2})?$/.test(lang)) catalogs[lang] = flatten(mod.default);
}

export const SOURCE = "en";
/** Languages available, English first. */
export const LANGUAGES = [SOURCE, ...Object.keys(catalogs).filter((l) => l !== SOURCE).sort()];
/** Each language in its own name. */
export const LANGUAGE_NAMES: Record<string, string> = { en: "English", de: "Deutsch", fr: "Français", es: "Español", it: "Italiano", nl: "Nederlands", pl: "Polski", pt: "Português" };

/** Placeholder values; like in JSX, null, undefined and false show nothing. */
export type Params = Record<string, string | number | boolean | null | undefined>;

const shown = (v: Params[string]) => (v === null || v === undefined || typeof v === "boolean" ? "" : String(v));

const plural = /\{(\w+), plural,((?:\s*(?:=\d+|zero|one|two|few|many|other)\s*\{[^{}]*\})+)\s*\}/g;
const pcase = /(=\d+|zero|one|two|few|many|other)\s*\{([^{}]*)\}/g;

function format(lang: string, text: string, p?: Params): string {
  if (!p) return text;
  text = text.replace(plural, (m, name: string, body: string) => {
    const n = p[name];
    if (typeof n !== "number") return m;
    const cases: Record<string, string> = {};
    for (const c of body.matchAll(pcase)) cases[c[1]] = c[2];
    let cat = "other";
    try {
      cat = new Intl.PluralRules(lang).select(n);
    } catch {
      /* unknown locale */
    }
    const form = cases[`=${n}`] ?? cases[cat] ?? cases.other ?? "";
    return form.replace(/#/g, n.toLocaleString(lang));
  });
  return text.replace(/\{(\w+)\}/g, (m, name: string) => (name in p ? shown(p[name]) : m));
}

let current = SOURCE;

/** The language currently shown (for code outside React, e.g. api.ts). */
export function currentLanguage(): string {
  return current;
}

/** Translate outside React components (uses the current language). */
export function tr(key: string, params?: Params): string {
  return translate(current, key, params);
}

/**
 * lazy builds a module-level table of texts when it is used, once per
 * language: at load time the language is not known yet.
 */
export function lazy<T extends object>(build: () => T): T {
  let lang = "";
  let value = build();
  const get = () => {
    if (lang !== current) {
      value = build();
      lang = current;
    }
    return value;
  };
  return new Proxy(value, {
    get: (_, k) => {
      const v = Reflect.get(get(), k);
      return typeof v === "function" ? v.bind(get()) : v;
    },
    has: (_, k) => Reflect.has(get(), k),
    ownKeys: () => Reflect.ownKeys(get()),
    getOwnPropertyDescriptor: (_, k) => Reflect.getOwnPropertyDescriptor(get(), k),
  });
}

type Tag = ReactNode | ((text: string) => ReactNode);

/** Rich shows a text with elements in it: <0>text</0> or <1/> refer to tags. */
export function Rich({ k, p, tags }: { k: string; p?: Params; tags: Tag[] }) {
  const { t } = useT();
  const parts = t(k, p).split(/(<\d+>.*?<\/\d+>|<\d+\/>)/s);
  return (
    <>
      {parts.map((part, i) => {
        const m = part.match(/^<(\d+)(?:\/>|>(.*)<\/\d+>$)/s);
        const tag = m && tags[Number(m[1])];
        return <Fragment key={i}>{!m ? part : typeof tag === "function" ? tag(m[2] ?? "") : tag}</Fragment>;
      })}
    </>
  );
}

/** Whether a key exists (in any language). */
export function hasKey(key: string): boolean {
  return key in (catalogs[SOURCE] ?? {});
}

function translate(lang: string, key: string, params?: Params): string {
  const text = catalogs[lang]?.[key] || catalogs[SOURCE]?.[key];
  if (!text) return key;
  return format(catalogs[lang]?.[key] ? lang : SOURCE, text, params);
}

const STORE = "cev-lang";

function initial(): string {
  try {
    const v = localStorage.getItem(STORE);
    if (v && catalogs[v]) return v;
  } catch {
    /* storage unavailable */
  }
  for (const l of navigator.languages ?? [navigator.language]) {
    if (catalogs[l]) return l;
    const base = l.split("-")[0];
    if (catalogs[base]) return base;
  }
  return SOURCE;
}

interface Ctx {
  lang: string;
  setLang: (l: string) => void;
  t: (key: string, params?: Params) => string;
}

const I18nContext = createContext<Ctx>({ lang: SOURCE, setLang: () => {}, t: (k, p) => translate(SOURCE, k, p) });

export function I18nProvider({ children }: { children: ReactNode }) {
  const [lang, setLangState] = useState(() => (current = initial()));
  const setLang = useCallback((l: string) => {
    if (!catalogs[l]) return;
    current = l;
    document.documentElement.lang = l;
    try {
      localStorage.setItem(STORE, l);
    } catch {
      /* ignore */
    }
    setLangState(l);
  }, []);
  const value = useMemo(() => {
    document.documentElement.lang = lang;
    return { lang, setLang, t: (k: string, p?: Params) => translate(lang, k, p) };
  }, [lang, setLang]);
  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

/** useT gives the translate function and the language. */
export function useT() {
  return useContext(I18nContext);
}
