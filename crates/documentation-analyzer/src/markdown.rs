//! Markdown parsing built on pulldown-cmark (never bare regex).
//!
//! Code blocks and HTML comments never contribute headings, sections, links,
//! or IDs. Front matter is parsed with a safe YAML subset via serde_yaml;
//! duplicate keys are resolved last-wins by serde_yaml and then flagged by
//! the structure rules when ambiguous input is detected textually.

use std::collections::BTreeMap;

use pulldown_cmark::{CodeBlockKind, Event, HeadingLevel, Options, Parser, Tag, TagEnd};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ParsedMarkdown {
    pub front_matter: BTreeMap<String, String>,
    pub has_front_matter: bool,
    pub front_matter_raw: Option<String>,
    pub sections: Vec<Section>,
    pub links: Vec<DocLink>,
    pub code_spans: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Section {
    pub level: u8,
    pub title: String,
    pub line: u32,
    pub body: String,
    pub body_is_blank: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DocLink {
    pub target: String,
    pub line: u32,
}

/// Normalize a heading for contract matching: trim, collapse inner
/// whitespace, and compare case-insensitively by the caller.
pub fn normalize_heading(title: &str) -> String {
    title
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

/// Split `---` YAML front matter from the body. Returns (front matter,
/// body, had_delimiters). CRLF and BOM are tolerated.
pub fn split_front_matter(text: &str) -> (Option<String>, &str, bool) {
    // Caller passes CRLF-normalized, BOM-stripped text.
    let first_end = text.find('\n').unwrap_or(text.len());
    if text[..first_end].trim() != "---" {
        return (None, text, false);
    }
    // Skip the opening line.
    let mut offset = if first_end < text.len() {
        first_end + 1
    } else {
        return (None, text, false);
    };
    let mut raw = String::new();
    loop {
        let rest = &text[offset..];
        let (line, next) = match rest.find('\n') {
            Some(i) => (&rest[..i + 1], offset + i + 1),
            None => (rest, text.len()),
        };
        let trimmed = line.trim();
        if trimmed == "---" || trimmed == "..." {
            return (Some(raw), &text[next..], true);
        }
        raw.push_str(line);
        if next >= text.len() {
            return (None, text, false);
        }
        offset = next;
    }
}

/// Parse markdown into sections/links/metadata. Headings inside fenced code
/// blocks are ignored because pulldown-cmark emits them as code events.
pub fn parse_markdown(text: &str) -> ParsedMarkdown {
    // Normalize CRLF/BOM once into an owned buffer; all parsing below uses it.
    let owned = text
        .strip_prefix('\u{feff}')
        .unwrap_or(text)
        .replace("\r\n", "\n");
    let text: &str = &owned;
    let (fm_raw, body, has_fm) = split_front_matter(text);
    let mut front_matter = BTreeMap::new();
    if let Some(raw) = &fm_raw {
        if let Ok(map) = serde_yaml::from_str::<serde_yaml::Value>(raw) {
            if let Some(obj) = map.as_mapping() {
                for (k, v) in obj {
                    let key = match k {
                        serde_yaml::Value::String(s) => s.clone(),
                        other => serde_yaml::to_string(&other).unwrap_or_default(),
                    };
                    let val = match v {
                        serde_yaml::Value::String(s) => s.clone(),
                        serde_yaml::Value::Null => String::new(),
                        other => serde_yaml::to_string(other)
                            .unwrap_or_default()
                            .trim()
                            .to_string(),
                    };
                    front_matter.insert(key.trim().to_string(), val.trim().to_string());
                }
            }
        }
    }

    let mut options = Options::empty();
    options.insert(Options::ENABLE_TABLES);
    options.insert(Options::ENABLE_FOOTNOTES);
    options.insert(Options::ENABLE_STRIKETHROUGH);

    // Line tracking: pulldown-cmark offset_iter gives byte offsets; convert to
    // 1-based line numbers in the body.
    let mut sections: Vec<Section> = Vec::new();
    let mut links: Vec<DocLink> = Vec::new();
    let mut code_spans: Vec<String> = Vec::new();
    let mut current_title: Option<String> = None;
    let mut current_level: u8 = 0;
    let mut current_body = String::new();
    let mut in_heading = false;
    let mut heading_text = String::new();
    let mut heading_level: u8 = 1;
    let mut in_code_block = false;

    let line_of = |offset: usize, src: &str| -> u32 {
        src[..offset.min(src.len())]
            .chars()
            .filter(|c| *c == '\n')
            .count() as u32
            + 1
    };

    let flush = |sections: &mut Vec<Section>,
                 title: &mut Option<String>,
                 level: &mut u8,
                 body_acc: &mut String,
                 line: u32| {
        if let Some(t) = title.take() {
            let blank = body_acc.trim().is_empty();
            // Strip HTML comments from body for emptiness test.
            let no_comments = strip_html_comments(body_acc);
            let blank = blank || no_comments.trim().is_empty();
            sections.push(Section {
                level: *level,
                title: t,
                line,
                body: std::mem::take(body_acc),
                body_is_blank: blank,
            });
        } else {
            body_acc.clear();
        }
    };

    let mut section_start_line: u32 = 1;
    let offset_parser = Parser::new_ext(body, options).into_offset_iter();
    for (event, range) in offset_parser {
        match event {
            Event::Start(Tag::Heading { level, .. }) => {
                flush(
                    &mut sections,
                    &mut current_title,
                    &mut current_level,
                    &mut current_body,
                    section_start_line,
                );
                in_heading = true;
                heading_text.clear();
                heading_level = match level {
                    HeadingLevel::H1 => 1,
                    HeadingLevel::H2 => 2,
                    HeadingLevel::H3 => 3,
                    HeadingLevel::H4 => 4,
                    HeadingLevel::H5 => 5,
                    HeadingLevel::H6 => 6,
                };
                section_start_line = line_of(range.start, body);
            }
            Event::End(TagEnd::Heading(_)) => {
                in_heading = false;
                // H1 is the document title, never a checkable section.
                if heading_level == 1 {
                    current_title = None;
                    current_body.clear();
                } else {
                    current_title = Some(heading_text.trim().to_string());
                    current_level = heading_level;
                    current_body.clear();
                }
            }
            Event::Start(Tag::CodeBlock(_kind @ CodeBlockKind::Fenced(_))) => {
                in_code_block = true;
            }
            Event::Start(Tag::CodeBlock(_)) => {
                in_code_block = true;
            }
            Event::End(TagEnd::CodeBlock) => {
                in_code_block = false;
            }
            Event::Start(Tag::Link { dest_url, .. }) => {
                if !in_code_block {
                    links.push(DocLink {
                        target: dest_url.to_string(),
                        line: line_of(range.start, body),
                    });
                }
            }
            Event::Text(t) | Event::Code(t) => {
                if in_heading {
                    heading_text.push_str(&t);
                } else if in_code_block {
                    code_spans.push(t.to_string());
                } else {
                    current_body.push_str(&t);
                    current_body.push(' ');
                }
            }
            Event::Html(h) | Event::InlineHtml(h) => {
                let _ = h;
            }
            _ => {}
        }
    }
    flush(
        &mut sections,
        &mut current_title,
        &mut current_level,
        &mut current_body,
        section_start_line,
    );

    ParsedMarkdown {
        front_matter,
        has_front_matter: has_fm,
        front_matter_raw: fm_raw,
        sections,
        links,
        code_spans,
    }
}

/// Remove `<!-- ... -->` spans for blank-content detection.
pub fn strip_html_comments(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(start) = rest.find("<!--") {
        out.push_str(&rest[..start]);
        match rest[start..].find("-->") {
            Some(end) => rest = &rest[start + end + 3..],
            None => break,
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_block_headings_are_ignored() {
        // H1 is the document title; H2+ are sections. Fake headings inside
        // fenced code must not appear in either role.
        let md =
            "# Doc\n\n## Real\n\nbody\n\n```md\n# Fake\n## Also Fake\n```\n\n## Second\n\ntext\n";
        let parsed = parse_markdown(md);
        let titles: Vec<_> = parsed.sections.iter().map(|s| s.title.as_str()).collect();
        assert_eq!(titles, vec!["Real", "Second"]);
    }

    #[test]
    fn html_comment_sections_are_blank() {
        let md = "# Doc\n\n## Context\n\n<!-- only a comment -->\n";
        let parsed = parse_markdown(md);
        assert_eq!(parsed.sections.len(), 1);
        assert!(parsed.sections[0].body_is_blank);
    }

    #[test]
    fn front_matter_is_parsed() {
        let md = "---\nid: ADR-1\nstatus: proposed\n---\n\n# Context\n\nx\n";
        let parsed = parse_markdown(md);
        assert!(parsed.has_front_matter);
        assert_eq!(
            parsed.front_matter.get("status").map(String::as_str),
            Some("proposed")
        );
    }

    #[test]
    fn crlf_is_tolerated() {
        let md = "# Doc\r\n\r\n## Context\r\n\r\nbody\r\n";
        let parsed = parse_markdown(md);
        assert_eq!(parsed.sections.len(), 1);
    }
}
