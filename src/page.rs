//! The page a person sees who opens the server's address in a browser.

use axum::extract::State;
use axum::http::{HeaderValue, header};
use axum::response::IntoResponse;
use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use bytes::Bytes;
use sha2::{Digest, Sha256};

const PAGE: &str = include_str!("page/index.html");
const FONT: &[u8] = include_bytes!("page/atkinson-hyperlegible-next.woff2");

#[derive(Clone)]
pub struct Page {
    body: Bytes,
    policy: HeaderValue,
}

impl Page {
    pub fn new(public_url: &str) -> Result<Self, String> {
        let host = public_url
            .split_once("://")
            .map_or(public_url, |(_, host)| host);
        // The page's own style is the only one that may run, by its hash.
        let style = PAGE
            .split_once("<style>")
            .and_then(|(_, rest)| rest.split_once("</style>"))
            .map_or("", |(style, _)| style);
        let hash = BASE64_STANDARD.encode(Sha256::digest(style));
        let policy = format!(
            "default-src 'none'; style-src 'sha256-{hash}'; font-src 'self'; img-src data:; \
             base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
        );
        Ok(Self {
            body: PAGE.replace("{host}", &escape(host)).into(),
            policy: policy
                .parse()
                .map_err(|_| "could not write the page's policy")?,
        })
    }
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

pub async fn page(State(page): State<Page>) -> impl IntoResponse {
    let headers = [
        (
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        ),
        (
            header::CACHE_CONTROL,
            HeaderValue::from_static("public, max-age=300"),
        ),
        (header::CONTENT_SECURITY_POLICY, page.policy),
    ];
    (headers, page.body)
}

pub async fn font() -> impl IntoResponse {
    let headers = [
        (header::CONTENT_TYPE, "font/woff2"),
        (header::CACHE_CONTROL, "public, max-age=2592000"),
    ];
    (headers, FONT)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn the_address_is_only_text() {
        let page = Page::new("https://a.example/<script>").unwrap();
        let body = std::str::from_utf8(&page.body).unwrap();
        assert!(body.contains("a.example/&lt;script&gt;"));
        assert!(!body.contains("<script") && !body.contains("{host}"));
    }
}
