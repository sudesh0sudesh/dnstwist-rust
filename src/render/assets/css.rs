use super::{Asset, Kind};
use crate::Result;
use cssparser::{Parser, ParserInput, Token};
use std::collections::BTreeMap;
use url::Url;

const MAX_IMPORTS: usize = 8;
const MAX_DEPTH: usize = 4;
const PACKAGED_LIMIT: usize = 2 * 1024 * 1024;

pub(crate) fn follow_css_imports(
    assets: &mut BTreeMap<Url, Asset>,
    mut fetch: impl FnMut(&Url) -> Result<Asset>,
) -> Result<()> {
    let mut remaining = MAX_IMPORTS;
    for (url, asset) in assets
        .iter_mut()
        .filter(|(_, asset)| asset.kind == Kind::Style)
    {
        asset.body = expand(asset, &mut vec![url.clone()], &mut remaining, &mut fetch)?;
    }
    Ok(())
}

fn expand(
    asset: &Asset,
    chain: &mut Vec<Url>,
    remaining: &mut usize,
    fetch: &mut impl FnMut(&Url) -> Result<Asset>,
) -> Result<Vec<u8>> {
    if asset.kind != Kind::Style {
        return Err("CSS import requires a text/css response".into());
    }
    let source = std::str::from_utf8(&asset.body)?;
    rewrite_imports(source, |reference| {
        let current = chain
            .last()
            .expect("stylesheet expansion starts at the listed URL");
        let Some(target) = import_url(current, reference) else {
            return Ok(None);
        };
        if chain.contains(&target) {
            return Err("snapshot CSS imports contain a cycle".into());
        }
        if chain.len() > MAX_DEPTH {
            return Err("snapshot CSS import depth exceeds four".into());
        }
        *remaining = remaining
            .checked_sub(1)
            .ok_or("snapshot exceeds eight CSS imports")?;
        let mut imported = fetch(&target)?;
        chain.push(target);
        let expanded = expand(&imported, chain, remaining, fetch);
        chain.pop();
        imported.body = expanded?;
        Ok(Some(imported.data_url()))
    })
}

fn import_url(current: &Url, reference: &str) -> Option<Url> {
    if reference.trim().is_empty()
        || reference.starts_with('#')
        || reference.contains('\\')
        || reference.contains(char::is_control)
    {
        return None;
    }
    let mut url = current.join(reference).ok()?;
    url.set_fragment(None);
    (url.scheme() == "https"
        && url.origin() == current.origin()
        && url.username().is_empty()
        && url.password().is_none()
        && url.as_str().len() <= 4096)
        .then_some(url)
}

fn rewrite_imports(
    source: &str,
    mut data_url: impl FnMut(&str) -> Result<Option<String>>,
) -> Result<Vec<u8>> {
    let source = source.strip_prefix('\u{feff}').unwrap_or(source);
    let mut input = ParserInput::new(source);
    let mut tokens = Parser::new(&mut input);
    let mut output = String::with_capacity(source.len());
    let mut copied = 0;
    let mut remaining = PACKAGED_LIMIT.saturating_sub(source.len());
    while let Ok(token) = tokens.next() {
        match token {
            Token::CDO | Token::CDC => continue,
            Token::AtKeyword(name) if name.eq_ignore_ascii_case("import") => {}
            Token::AtKeyword(name)
                if name.eq_ignore_ascii_case("layer") || name.eq_ignore_ascii_case("charset") =>
            {
                if finish_statement(&mut tokens) {
                    continue;
                }
                break;
            }
            _ => break,
        }
        tokens.skip_whitespace();
        let start = tokens.position().byte_index();
        let Ok(reference) = tokens.expect_url_or_string() else {
            break;
        };
        let end = tokens.position().byte_index();
        if !finish_statement(&mut tokens) {
            break;
        }
        if let Some(encoded) = data_url(&reference)? {
            remaining = remaining
                .checked_sub(encoded.len() + 7)
                .ok_or("packaged snapshot stylesheet exceeds the size limit")?;
            output.push_str(&source[copied..start]);
            output.push_str("url(\"");
            output.push_str(&encoded);
            output.push_str("\")");
            copied = end;
        }
    }
    output.push_str(&source[copied..]);
    Ok(output.into_bytes())
}

fn finish_statement(tokens: &mut Parser<'_, '_>) -> bool {
    while let Ok(token) = tokens.next() {
        match token {
            Token::Semicolon => return true,
            Token::CurlyBracketBlock
            | Token::AtKeyword(_)
            | Token::BadString(_)
            | Token::BadUrl(_) => return false,
            _ => {}
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stylesheet(body: &str) -> Asset {
        Asset::read("text/css", body.as_bytes()).unwrap()
    }

    #[test]
    fn packages_nested_same_origin_imports_and_preserves_their_conditions() {
        let root = Url::parse("https://example.com/site/main.css").unwrap();
        let css = r#"
            @charset "utf-8";
            @layer reset, appearance;
            /* @import '/comment.css'; */
            @IMPORT url("nested/base.css?v=1") layer(appearance) screen;
            @import "https://elsewhere.example.net/third-party.css";
            @import "https://user@example.com/auth.css";
            @import "https://example.com:444/alternate-port.css";
            @import "http://example.com/downgraded.css";
            @media screen { @import "nested-in-rule.css"; }
            @import "late.css";
        "#;
        let mut assets = BTreeMap::from([(root.clone(), stylesheet(css))]);
        let mut requests = Vec::new();
        follow_css_imports(&mut assets, |url| {
            requests.push(url.as_str().to_owned());
            Ok(stylesheet(match url.path() {
                "/site/nested/base.css" => {
                    "\u{feff}@import url(/colors.css); body {color: var(--text)}"
                }
                "/colors.css" => ":root{--text: red}",
                _ => panic!("unexpected request"),
            }))
        })
        .unwrap();
        assert_eq!(
            requests,
            [
                "https://example.com/site/nested/base.css?v=1",
                "https://example.com/colors.css"
            ]
        );
        let css = std::str::from_utf8(&assets[&root].body).unwrap();
        assert!(css.contains("\") layer(appearance) screen;"));
        assert!(css.contains("data:text/css;charset=utf-8;base64,"));
        assert!(css.contains("https://elsewhere.example.net/third-party.css"));
    }

    #[test]
    fn rejects_cycles_and_stops_before_the_import_limit() {
        let root = Url::parse("https://example.com/main.css").unwrap();
        let mut assets = BTreeMap::from([(root.clone(), stylesheet("@import 'other.css';"))]);
        let error =
            follow_css_imports(&mut assets, |_| Ok(stylesheet("@import 'main.css';"))).unwrap_err();
        assert!(error.to_string().contains("cycle"));

        let many: String = (0..9)
            .map(|index| format!("@import '{index}.css';\n"))
            .collect();
        let mut assets = BTreeMap::from([(root, stylesheet(&many))]);
        let mut count = 0;
        let error = follow_css_imports(&mut assets, |_| {
            count += 1;
            Ok(stylesheet("body{}"))
        })
        .unwrap_err();
        assert_eq!(count, 8);
        assert!(error.to_string().contains("eight CSS imports"));
    }
}
