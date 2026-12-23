// ---- i18n: shared by the pages (the server inserts this file).
// Each page defines STRINGS = {en: {...}, de: {...}} before this point.
// A string is text with {name} placeholders, or {one, other} for plurals.
const LANGS = { en: "English", de: "Deutsch" };
const LANG_COOKIE = "fileshare_lang";
const LANG = LANGS[CONF.lang] ? CONF.lang
  : (navigator.languages || []).map((l) => l.slice(0, 2).toLowerCase()).find((l) => LANGS[l]) || "en";
// Number and date formats follow the browser's own variant of the UI
// language (en-GB, de-AT), else the plain language.
const LOCALE = (navigator.languages || []).find((l) => l.toLowerCase().startsWith(LANG)) || LANG;
document.documentElement.lang = LANG;

const COMMON = {
  en: {
    language: "Language",
    navigation: "Main",
    navUpload: "Upload",
    myShares: "My Shares",
    admin: "admin",
    logIn: "Log In",
    logOut: "Log Out",
    http401: "Not authorized. Log in, or check the upload token.",
    http403: "Not allowed.",
    http404: "Not found, or it has expired.",
    http409: "Another upload to this link is still running. Wait for it to finish, then try again.",
    http413: "Too large.",
    http429: "The server is busy. Wait a moment and try again.",
    http500: "Server error.",
    http503: "The server is busy. Wait a moment and try again.",
  },
  de: {
    language: "Sprache",
    navigation: "Hauptnavigation",
    navUpload: "Hochladen",
    myShares: "Meine Freigaben",
    admin: "Admin",
    logIn: "Anmelden",
    logOut: "Abmelden",
    http401: "Nicht berechtigt. Melden Sie sich an oder prüfen Sie das Upload-Token.",
    http403: "Nicht erlaubt.",
    http404: "Nicht gefunden oder abgelaufen.",
    http409: "Ein anderer Upload über diesen Link läuft noch. Warten Sie, bis er fertig ist, und versuchen Sie es dann erneut.",
    http413: "Zu groß.",
    http429: "Der Server ist ausgelastet. Warten Sie kurz und versuchen Sie es erneut.",
    http500: "Serverfehler.",
    http503: "Der Server ist ausgelastet. Warten Sie kurz und versuchen Sie es erneut.",
  },
};

const fmtInt = new Intl.NumberFormat(LOCALE);
const fmtDec = new Intl.NumberFormat(LOCALE, { minimumFractionDigits: 1, maximumFractionDigits: 1 });
const fmtDateTime = new Intl.DateTimeFormat(LOCALE, { dateStyle: "medium", timeStyle: "short" });
const fmtDate = new Intl.DateTimeFormat(LOCALE, { dateStyle: "medium" });
const fmtRel = new Intl.RelativeTimeFormat(LOCALE, { numeric: "auto", style: "short" });
const plurals = new Intl.PluralRules(LOCALE);

// t("key", {n: 3, name: "x"}): {n} is formatted as a number and picks the
// plural form.
function t(key, vars) {
  const v = vars || {};
  let s = [STRINGS[LANG], COMMON[LANG], STRINGS.en, COMMON.en].map((d) => d && d[key]).find((x) => x !== undefined);
  if (s === undefined) return key;
  if (typeof s === "object") s = s[plurals.select(v.n || 0)] || s.other;
  return s.replace(/\{(\w+)\}/g, (m, k) => !(k in v) ? m : k === "n" ? fmtInt.format(v.n) : String(v[k]));
}

// Static text: data-i18n="key" sets the text, data-i18n-attr="attr:key;…"
// sets attributes.
function translatePage() {
  for (const e of document.querySelectorAll("[data-i18n]")) e.textContent = t(e.dataset.i18n);
  for (const e of document.querySelectorAll("[data-i18n-attr]")) {
    for (const pair of e.dataset.i18nAttr.split(";")) {
      const [attr, key] = pair.split(":");
      e.setAttribute(attr.trim(), t(key.trim()));
    }
  }
}

const human = (n) => {
  const u = ["B", "KiB", "MiB", "GiB", "TiB"];
  let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return (i ? fmtDec.format(n) : fmtInt.format(n)) + "\u00a0" + u[i];
};
const when = (secs) => secs ? fmtDateTime.format(new Date(secs * 1000)) : "–";
function rel(secs) {
  const d = secs - Date.now() / 1000, a = Math.abs(d);
  return a < 3600 ? fmtRel.format(Math.round(d / 60), "minute")
    : a < 172800 ? fmtRel.format(Math.round(d / 3600), "hour")
    : fmtRel.format(Math.round(d / 86400), "day");
}

// The API answers in English (scripts read it). In another language, show
// our own text for the common statuses and keep the server's for the rest.
function errText(status, serverText) {
  const own = LANG !== "en" && t("http" + status);
  return own && own !== "http" + status ? own : (serverText || "").trim();
}

// Language switcher: buttons named in their own language. The choice goes
// into a cookie, so the server renders pages (and listings) in it too.
function langSwitcher(container) {
  const nav = document.createElement("div");
  nav.className = "lang";
  nav.setAttribute("role", "group");
  nav.setAttribute("aria-label", t("language"));
  for (const [code, name] of Object.entries(LANGS)) {
    const b = Object.assign(document.createElement("button"), { type: "button", textContent: name, lang: code });
    b.setAttribute("aria-pressed", String(code === LANG));
    b.addEventListener("click", () => {
      if (code === LANG) return;
      document.cookie = LANG_COOKIE + "=" + code + "; Path=/; Max-Age=31536000; SameSite=Lax" + (location.protocol === "https:" ? "; Secure" : "");
      location.reload();
    });
    nav.append(b);
  }
  container.append(nav);
}

translatePage();
// ---- end i18n
