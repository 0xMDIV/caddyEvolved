import { api } from "../api";
import { LANGUAGE_NAMES, LANGUAGES, useT } from "../i18n";
import { ErrorBox, useLoad, useToast } from "./ui";

interface Prefs {
  language: string;
  defaultLanguage: string;
  languages: string[];
}

/** LanguageCard: the user's UI language and the server default. */
export function LanguageCard() {
  const { t, setLang } = useT();
  const toast = useToast();
  const d = useLoad(() => api.get<Prefs>("/api/ui/prefs"), []);
  const save = async (p: Partial<Prefs>) => {
    const next = await api.put<Prefs>("/api/ui/prefs", { language: d.data?.language ?? "", defaultLanguage: d.data?.defaultLanguage, ...p });
    if (next.language) setLang(next.language);
    d.reload();
    toast("ok", t("settings.language.saved"));
  };
  const opts = (withEmpty: boolean) => (
    <>
      {withEmpty && <option value="">{t("settings.language.serverDefault")}</option>}
      {LANGUAGES.map((l) => (
        <option key={l} value={l}>
          {LANGUAGE_NAMES[l] ?? l}
        </option>
      ))}
    </>
  );
  return (
    <div className="card stack" style={{ marginTop: 16 }}>
      <h2 style={{ margin: 0, fontSize: 15 }}>{t("settings.language.title")}</h2>
      <p className="small muted" style={{ margin: 0 }}>
        {t("settings.language.help")}
      </p>
      <ErrorBox error={d.error} />
      {d.data && (
        <div className="row" style={{ gap: 16 }}>
          <label className="field">
            {t("settings.language.user")}
            <select value={d.data.language} onChange={(e) => save({ language: e.target.value })}>
              {opts(true)}
            </select>
          </label>
          <label className="field">
            {t("settings.language.serverDefault")}
            <select value={d.data.defaultLanguage} onChange={(e) => save({ defaultLanguage: e.target.value })}>
              {opts(false)}
            </select>
          </label>
        </div>
      )}
    </div>
  );
}
