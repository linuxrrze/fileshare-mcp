//! Interface language: English or German.
//!
//! The pages pick their language from the `fileshare_lang` cookie (set by
//! the language switcher on the pages), else from `Accept-Language`. The
//! API's own error texts stay English: scripts and agents read them.

use axum::http::{HeaderMap, header};

/// Cookie the language switcher sets. Not a secret, so no `__Host-` prefix.
pub const COOKIE: &str = "fileshare_lang";

/// The shared scripts (translation, top bar, tabs) the pages include at `/*I18N*/`.
const HELPER: &str = concat!(include_str!("assets/i18n.js"), include_str!("assets/ui.js"));

/// The shared stylesheet the pages include at `/*STYLE*/`.
const STYLE: &str = include_str!("assets/style.css");

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lang {
    En,
    De,
}

impl Lang {
    pub fn code(self) -> &'static str {
        match self {
            Lang::En => "en",
            Lang::De => "de",
        }
    }

    fn parse(tag: &str) -> Option<Lang> {
        let primary = tag.trim().split(['-', '_']).next()?.to_ascii_lowercase();
        match primary.as_str() {
            "en" => Some(Lang::En),
            "de" => Some(Lang::De),
            _ => None,
        }
    }

    /// The language for a request: cookie first, then the best match in
    /// `Accept-Language` (by q-value, earlier wins on a tie), else English.
    pub fn from_headers(h: &HeaderMap) -> Lang {
        let cookie = h
            .get_all(header::COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(';'))
            .filter_map(|kv| kv.trim().split_once('='))
            .find(|(k, _)| *k == COOKIE)
            .and_then(|(_, v)| Lang::parse(v));
        if let Some(l) = cookie {
            return l;
        }
        let mut best: Option<(f32, Lang)> = None;
        for v in h
            .get_all(header::ACCEPT_LANGUAGE)
            .iter()
            .filter_map(|v| v.to_str().ok())
        {
            for item in v.split(',') {
                let mut parts = item.split(';');
                let Some(lang) = parts.next().and_then(Lang::parse) else {
                    continue;
                };
                let q = parts
                    .filter_map(|p| p.trim().strip_prefix("q="))
                    .find_map(|q| q.trim().parse::<f32>().ok())
                    .unwrap_or(1.0);
                if q > 0.0 && best.is_none_or(|(b, _)| q > b) {
                    best = Some((q, lang));
                }
            }
        }
        best.map_or(Lang::En, |(_, l)| l)
    }

    /// Pick the text for this language.
    pub fn pick<'a>(self, en: &'a str, de: &'a str) -> &'a str {
        match self {
            Lang::En => en,
            Lang::De => de,
        }
    }
}

/// Fill in one of the pages: its language, the shared stylesheet, its
/// configuration (already JSON with `<` escaped) and the shared scripts.
pub fn page(html: &str, lang: Lang, conf: &str) -> String {
    html.replacen(
        "<html lang=\"en\">",
        &format!("<html lang=\"{}\">", lang.code()),
        1,
    )
    // Fixed text first: the configuration holds user input (file names)
    // that could contain a marker.
    .replacen("/*STYLE*/", STYLE, 1)
    .replacen("/*I18N*/", HELPER, 1)
    .replacen("/*CONFIG*/{}", conf, 1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append(
                axum::http::HeaderName::from_bytes(k.as_bytes()).unwrap(),
                HeaderValue::from_str(v).unwrap(),
            );
        }
        h
    }

    #[test]
    fn accept_language() {
        assert_eq!(Lang::from_headers(&headers(&[])), Lang::En);
        assert_eq!(
            Lang::from_headers(&headers(&[("accept-language", "de-DE,de;q=0.9,en;q=0.8")])),
            Lang::De
        );
        assert_eq!(
            Lang::from_headers(&headers(&[(
                "accept-language",
                "fr-FR, en;q=0.5, de;q=0.7"
            )])),
            Lang::De
        );
        assert_eq!(
            Lang::from_headers(&headers(&[("accept-language", "en-US,de;q=0.9")])),
            Lang::En
        );
        assert_eq!(
            Lang::from_headers(&headers(&[("accept-language", "fr")])),
            Lang::En
        );
        assert_eq!(
            Lang::from_headers(&headers(&[("accept-language", "de;q=0, en;q=0.1")])),
            Lang::En
        );
    }

    #[test]
    fn cookie_wins() {
        let h = headers(&[
            ("cookie", "a=b; fileshare_lang=en"),
            ("accept-language", "de"),
        ]);
        assert_eq!(Lang::from_headers(&h), Lang::En);
        let h = headers(&[("cookie", "fileshare_lang=de"), ("accept-language", "en")]);
        assert_eq!(Lang::from_headers(&h), Lang::De);
        // an unknown value falls back to the header
        let h = headers(&[("cookie", "fileshare_lang=xx"), ("accept-language", "de")]);
        assert_eq!(Lang::from_headers(&h), Lang::De);
    }

    #[test]
    fn fills_page() {
        let out = page(
            "<html lang=\"en\"><style>/*STYLE*/</style><script>const CONF = /*CONFIG*/{};\n/*I18N*/</script>",
            Lang::De,
            "{\"a\":1}",
        );
        assert!(out.starts_with("<html lang=\"de\">"));
        assert!(out.contains("const CONF = {\"a\":1};"));
        assert!(out.contains("function t(") && out.contains("function topbar("));
        assert!(out.contains(".topbar{") && !out.contains("/*STYLE*/"));
    }
}
