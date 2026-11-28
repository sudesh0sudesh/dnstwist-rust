mod css;

pub(crate) use css::follow_css_imports;

use crate::{Result, input::bounded};
use base64::{Engine, engine::general_purpose::STANDARD};
use lol_html::{RewriteStrSettings, element, rewrite_str};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
};
use url::Url;

pub(crate) const MAX_ASSETS: usize = 8;
const ASSET_LIMIT: usize = 512 * 1024;
const PACKAGED_HTML_LIMIT: usize = 8 * 1024 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Style,
    Script,
    Image,
}

pub(crate) struct Asset {
    kind: Kind,
    content_type: String,
    body: Vec<u8>,
}

impl Asset {
    pub(crate) fn read(content_type: &str, body: impl Read) -> Result<Self> {
        let content_type = content_type.to_ascii_lowercase();
        let kind = match content_type.as_str() {
            "text/css" => Kind::Style,
            "text/javascript" | "application/javascript" => Kind::Script,
            "image/png" | "image/jpeg" | "image/webp" | "image/gif" => Kind::Image,
            _ => return Err("unsupported snapshot asset media type".into()),
        };
        let bytes = bounded(body, ASSET_LIMIT, "snapshot asset")?;
        if kind != Kind::Image {
            std::str::from_utf8(&bytes)
                .map_err(|_| "snapshot stylesheet or script must be UTF-8")?;
        }
        Ok(Self {
            kind,
            content_type,
            body: bytes,
        })
    }

    fn data_url(&self) -> String {
        let charset = if self.kind == Kind::Image {
            ""
        } else {
            ";charset=utf-8"
        };
        format!(
            "data:{}{charset};base64,{}",
            self.content_type,
            STANDARD.encode(&self.body)
        )
    }
}

pub(crate) fn embed(html: &[u8], page: &Url, assets: &BTreeMap<Url, Asset>) -> Result<Vec<u8>> {
    if assets.is_empty() {
        return Ok(html.to_vec());
    }
    let html =
        std::str::from_utf8(html).map_err(|_| "snapshot HTML must be UTF-8 to embed assets")?;
    let mut remaining = PACKAGED_HTML_LIMIT
        .checked_sub(html.len())
        .ok_or("packaged snapshot HTML exceeds the size limit")?;
    let mut matched = BTreeSet::new();
    let data_urls: BTreeMap<_, _> = assets
        .iter()
        .map(|(url, asset)| (url, (asset.kind, asset.data_url())))
        .collect();
    let handler = element!("link[href],script[src],img[src]", |element| {
        let (attribute, kind) = match element.tag_name().as_str() {
            "script" => ("src", Kind::Script),
            "img" => ("src", Kind::Image),
            "link"
                if element.get_attribute("rel").is_some_and(|rel| {
                    html_escape::decode_html_entities(&rel)
                        .split_ascii_whitespace()
                        .any(|part| part.eq_ignore_ascii_case("stylesheet"))
                }) =>
            {
                ("href", Kind::Style)
            }
            _ => return Ok(()),
        };
        let Some(mut url) = element
            .get_attribute(attribute)
            .and_then(|value| page.join(&html_escape::decode_html_entities(&value)).ok())
        else {
            return Ok(());
        };
        url.set_fragment(None);
        if let Some((_, data_url)) = data_urls
            .get(&url)
            .filter(|(asset_kind, _)| *asset_kind == kind)
        {
            remaining = remaining
                .checked_sub(data_url.len())
                .ok_or("packaged snapshot HTML exceeds the size limit")?;
            element.set_attribute(attribute, data_url)?;
            matched.insert(url);
        }
        Ok(())
    });
    let settings = RewriteStrSettings {
        element_content_handlers: vec![handler],
        ..RewriteStrSettings::new()
    };
    let packaged = rewrite_str(html, settings)?;
    if matched.len() != assets.len() {
        return Err("a supplied snapshot asset has no matching supported HTML reference".into());
    }
    Ok(packaged.into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embeds_only_listed_assets_in_matching_elements() {
        let page = Url::parse("https://example.com/docs/index.html").unwrap();
        let files = BTreeMap::from([
            (
                page.join("theme.css?version=2&theme=dark").unwrap(),
                Asset::read("text/css", &b"body{color:red}"[..]).unwrap(),
            ),
            (
                page.join("/plot.png").unwrap(),
                Asset::read("image/png", &b"fixture"[..]).unwrap(),
            ),
            (
                page.join("/ui.js").unwrap(),
                Asset::read("application/javascript", &b"window.ready=true"[..]).unwrap(),
            ),
        ]);
        let html = br#"<link rel="StyleSheet" href="theme.css?version=2&amp;theme=dark"><img src="/plot.png">
            <script src="https://example.com/ui.js"></script><script src="/plot.png"></script>
            <img src="https://assets.example.net/plot.png"><link rel="preload" href="theme.css?version=2">"#;
        let html = String::from_utf8(embed(html, &page, &files).unwrap()).unwrap();
        for asset in files.values() {
            assert_eq!(html.matches(&asset.data_url()).count(), 1);
        }
        assert!(html.contains(r#"<script src="/plot.png">"#));
        assert!(html.contains("https://assets.example.net/plot.png"));
        assert!(html.contains(r#"<link rel="preload" href="theme.css?version=2">"#));
        assert!(embed(b"<p>No asset references</p>", &page, &files).is_err());
        assert!(Asset::read("text/html", &b"<html>"[..]).is_err());
        assert!(Asset::read("text/css", &b"\xff"[..]).is_err());
        assert!(
            Asset::read(
                "image/png",
                std::io::repeat(0).take((ASSET_LIMIT + 1) as u64)
            )
            .is_err()
        );
    }

    #[test]
    fn repeated_references_cannot_expand_past_the_packaging_limit() {
        let page = Url::parse("https://example.com/").unwrap();
        let binary = vec![0; ASSET_LIMIT];
        let files = BTreeMap::from([(
            page.join("/plot.png").unwrap(),
            Asset::read("image/png", binary.as_slice()).unwrap(),
        )]);
        let html = r#"<img src="/plot.png">"#.repeat(16);
        assert!(embed(html.as_bytes(), &page, &files).is_err());
    }
}
