//! Markdown parsing built on pulldown-cmark (never bare regex).
//!
//! Code blocks and HTML comments never contribute headings, sections, links,
//! or IDs. Front matter is parsed with a safe YAML subset via serde_yaml
//! (which rejects duplicate keys, leaving the map empty); duplicate
//! top-level keys are detected by a textual scan and exposed via
//! `ParsedMarkdown::duplicate_keys`.

use std::collections::BTreeMap;

use pulldown_cmark::{CodeBlockKind, Event, HeadingLevel, Options, Parser, Tag, TagEnd};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ParsedMarkdown {
    pub front_matter: BTreeMap<String, String>,
    pub has_front_matter: bool,
    pub front_matter_raw: Option<String>,
    /// Top-level YAML front-matter keys that appear more than once,
    /// detected by a textual scan of the raw front matter (sorted,
    /// deduplicated). Note serde_yaml rejects duplicate keys, so the
    /// `front_matter` map may be empty when this is non-empty.
    pub duplicate_keys: Vec<String>,
    /// Set when the raw front-matter block was refused by the YAML
    /// resource budget before parsing. The map is then empty and the
    /// document must fail closed, never silently pass.
    pub front_matter_refused: Option<String>,
    pub sections: Vec<Section>,
    pub links: Vec<DocLink>,
    /// Image destinations (`![alt](target)`), kept separate from `links`
    /// so traceability can report them with image-specific wording.
    /// Code-block exclusion applies exactly as for links.
    pub images: Vec<DocLink>,
    /// Body text before the first heading (document preamble). Section
    /// rules ignore it, but value-claim scanning must not miss claims
    /// stated before any heading (e.g. title + lead paragraph docs).
    pub preamble: String,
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

/// Raw-YAML resource budget (D-3 follow-through, Issue #11).
///
/// `serde_yaml` has no depth/alias limits and expands anchors per reference,
/// so a small input can cost seconds and hundreds of MB (demonstrated:
/// 1.4 MB alias front matter -> 5.9 s / 613 MB RSS; 500 KB 100K-deep
/// nesting -> 60.9 s). The 2 MiB document cap bounds input bytes but not
/// parse cost. This textual pre-scan rejects absurd inputs before parsing:
/// front matter is metadata and legitimately tiny.
///
/// Limits: raw block <= 64 KiB, alias references <= 1000, nesting depth
/// (flow brackets outside quotes, or block indent/2) <= 200. Conservative:
/// ordinary metadata never approaches these; over-cap input is an explicit
/// error, never a silent skip.
pub const MAX_YAML_BLOCK_BYTES: usize = 64 * 1024;
pub const MAX_YAML_ALIASES: usize = 1000;
pub const MAX_YAML_DEPTH: usize = 200;

/// Returns `None` when `raw` fits the YAML resource budget, or a static
/// reason string when it must be refused before parsing.
pub(crate) fn yaml_budget_exceeded(raw: &str) -> Option<&'static str> {
    if raw.len() > MAX_YAML_BLOCK_BYTES {
        return Some("yaml block exceeds 64 KiB");
    }
    let mut aliases = 0usize;
    let mut flow_depth = 0usize;
    let mut max_depth = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    for line in raw.split('\n') {
        // Block-style depth estimate: leading indent of two spaces per level.
        let indent = line.chars().take_while(|c| *c == ' ' || *c == '\t').count();
        let block_depth = indent / 2;
        if block_depth > max_depth {
            max_depth = block_depth;
        }
        let mut chars = line.chars().peekable();
        // Alias references look like `: *name`, `- *name`, `[*name` or start
        // the scalar; a `*` elsewhere is ordinary content.
        let mut prev = '\n';
        while let Some(c) = chars.next() {
            if in_single {
                if c == '\'' {
                    in_single = false;
                }
            } else if in_double {
                if c == '\\' {
                    chars.next();
                } else if c == '"' {
                    in_double = false;
                }
            } else {
                match c {
                    '\'' => in_single = true,
                    '"' => in_double = true,
                    '{' | '[' => {
                        flow_depth += 1;
                        if flow_depth > max_depth {
                            max_depth = flow_depth;
                        }
                    }
                    '}' | ']' => {
                        flow_depth = flow_depth.saturating_sub(1);
                    }
                    '*' if matches!(prev, ':' | '-' | '[' | ',' | ' ' | '\t' | '\n') => {
                        // Alias definition `&name` does not expand; only
                        // references multiply nodes. Count references.
                        aliases += 1;
                        if aliases > MAX_YAML_ALIASES {
                            return Some("yaml alias budget exceeded");
                        }
                    }
                    _ => {}
                }
            }
            prev = c;
        }
        if max_depth > MAX_YAML_DEPTH {
            return Some("yaml nesting depth exceeded");
        }
    }
    None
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

/// Detect duplicate top-level YAML front-matter keys by a textual scan of
/// the raw front-matter block (no YAML interpretation beyond line layout).
///
/// Only lines with no leading indent are considered; blank lines, comments,
/// sequence items, and nested (indented) keys are ignored. The key is the
/// text before the first `:` outside quotes, with surrounding quotes
/// stripped. A key appearing more than once is reported once; the result is
/// sorted for determinism.
pub fn duplicate_top_level_keys(raw: &str) -> Vec<String> {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    for line in raw.split('\n') {
        // Nested (indented) content never declares a top-level key.
        if line.starts_with(' ') || line.starts_with('\t') {
            continue;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // Comments, directives, and document markers carry no keys.
        if trimmed.starts_with('#') || trimmed.starts_with("%...") {
            continue;
        }
        if trimmed == "---" || trimmed == "..." || trimmed.starts_with('%') {
            continue;
        }
        // Top-level sequence items (`- item`) are not mapping keys.
        if trimmed == "-" || trimmed.starts_with("- ") || trimmed.starts_with("-\t") {
            continue;
        }
        if let Some(key) = top_level_key(trimmed) {
            *counts.entry(key).or_insert(0) += 1;
        }
    }
    counts
        .into_iter()
        .filter_map(|(k, n)| if n > 1 { Some(k) } else { None })
        .collect()
}

/// Extract the mapping key from a single non-indented front-matter line.
/// Returns `None` when the line is not a `key:` mapping entry.
fn top_level_key(line: &str) -> Option<String> {
    let bytes = line.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b':' if !in_single && !in_double => {
                let key = line[..i].trim();
                if key.is_empty() {
                    return None;
                }
                let after = &line[i + 1..];
                // YAML mappings require whitespace or end-of-line after the
                // colon; anything else (e.g. `http://x`) is not a key.
                if !(after.is_empty()
                    || after.starts_with(' ')
                    || after.starts_with('\t')
                    || after.starts_with('#'))
                {
                    i += 1;
                    continue;
                }
                let mut key = key.to_string();
                // Strip one pair of surrounding quotes, if present.
                if key.len() >= 2
                    && ((key.starts_with('\'') && key.ends_with('\''))
                        || (key.starts_with('"') && key.ends_with('"')))
                {
                    key = key[1..key.len() - 1].trim().to_string();
                    if key.is_empty() {
                        return None;
                    }
                    return Some(key);
                }
                // Unquoted keys starting with YAML indicator characters are
                // not plain mapping keys; ignore them.
                if let Some(first) = key.chars().next() {
                    if matches!(
                        first,
                        '-' | '?'
                            | ':'
                            | '{'
                            | '}'
                            | '['
                            | ']'
                            | ','
                            | '&'
                            | '*'
                            | '#'
                            | '!'
                            | '|'
                            | '>'
                            | '@'
                            | '`'
                    ) {
                        return None;
                    }
                }
                return Some(key);
            }
            _ => {}
        }
        i += 1;
    }
    None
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
    let mut front_matter_refused: Option<String> = None;
    if let Some(raw) = &fm_raw {
        if let Some(reason) = yaml_budget_exceeded(raw) {
            // Refuse before parsing: alias/nesting bombs can cost
            // seconds and hundreds of MB inside the document size cap.
            front_matter_refused = Some(reason.to_string());
        } else if let Ok(map) = serde_yaml::from_str::<serde_yaml::Value>(raw) {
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
    let mut images: Vec<DocLink> = Vec::new();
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
                 preamble_acc: &mut Option<String>,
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
        } else if !body_acc.trim().is_empty() {
            // Pre-first-heading body (including text following the H1
            // title, whose flush carries an empty body): accumulate as the
            // preamble instead of discarding it (value-claim scanning
            // needs it). The first H1 flush contributes nothing.
            match preamble_acc {
                Some(existing) => {
                    existing.push('\n');
                    existing.push_str(body_acc);
                    body_acc.clear();
                }
                None => {
                    *preamble_acc = Some(std::mem::take(body_acc));
                }
            }
        } else {
            body_acc.clear();
        }
    };

    let mut section_start_line: u32 = 1;
    let mut preamble: Option<String> = None;
    let offset_parser = Parser::new_ext(body, options).into_offset_iter();
    for (event, range) in offset_parser {
        match event {
            Event::Start(Tag::Heading { level, .. }) => {
                flush(
                    &mut sections,
                    &mut current_title,
                    &mut current_level,
                    &mut current_body,
                    &mut preamble,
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
            Event::Start(Tag::Image { dest_url, .. }) => {
                // Images are references too, but live in their own vec so
                // traceability can word DOC009 diagnostics accordingly.
                // Code-block exclusion applies exactly as for links.
                if !in_code_block {
                    images.push(DocLink {
                        target: dest_url.to_string(),
                        line: line_of(range.start, body),
                    });
                }
            }
            Event::Text(t) => {
                if in_heading {
                    heading_text.push_str(&t);
                } else if in_code_block {
                    code_spans.push(t.to_string());
                } else {
                    current_body.push_str(&t);
                    current_body.push(' ');
                }
            }
            // Inline code: wrap in \0 sentinels so downstream checks can
            // exempt literal code spans (e.g. `TODO`) from placeholder
            // scans. Backticks are already stripped by the parser, so a
            // backtick scan could never work here (see DOC011 history).
            Event::Code(t) => {
                if in_heading {
                    heading_text.push_str(&t);
                } else if in_code_block {
                    code_spans.push(t.to_string());
                } else {
                    code_spans.push(t.to_string());
                    current_body.push('\0');
                    current_body.push_str(&t);
                    current_body.push_str("\0 ");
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
        &mut preamble,
        section_start_line,
    );

    let duplicate_keys = fm_raw
        .as_deref()
        .map(duplicate_top_level_keys)
        .unwrap_or_default();

    ParsedMarkdown {
        front_matter,
        has_front_matter: has_fm,
        front_matter_raw: fm_raw,
        duplicate_keys,
        front_matter_refused,
        sections,
        links,
        images,
        preamble: preamble.unwrap_or_default(),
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
    fn preamble_before_first_heading_is_kept() {
        // Title + lead paragraph: no H2 sections, but the lead text must
        // survive as preamble (value-claim scanning depends on it).
        let md = "# Title\n\nLead paragraph here.\n\nBody continues.\n";
        let parsed = parse_markdown(md);
        assert!(parsed.sections.is_empty());
        assert!(parsed.preamble.contains("Lead paragraph here."));
        // Empty preamble stays empty when the doc starts with a section.
        let md2 = "## First\n\nText.\n";
        assert!(parse_markdown(md2).preamble.trim().is_empty());
    }

    #[test]
    fn yaml_budget_rejects_bombs_and_accepts_normal() {
        assert!(yaml_budget_exceeded("id: 1\n").is_none());
        let mut bomb = String::from("a: &a [0]\n");
        for i in 0..1100 {
            bomb.push_str(&format!("k{i}: *a\n"));
        }
        assert!(yaml_budget_exceeded(&bomb).is_some());
        let deep = "[\n".repeat(300).replace("[\n", "[");
        assert!(yaml_budget_exceeded(&deep).is_some());
        let over = "k: ".to_string() + &"x".repeat(70 * 1024);
        assert!(yaml_budget_exceeded(&over).is_some());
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

    #[test]
    fn duplicate_front_matter_keys_are_detected_textually() {
        let md = "---\nid: a\nstatus: proposed\nstatus: accepted\n---\n\n# Doc\n";
        let parsed = parse_markdown(md);
        assert!(parsed.has_front_matter);
        assert_eq!(parsed.duplicate_keys, vec!["status".to_string()]);
    }

    #[test]
    fn nested_front_matter_keys_do_not_count_as_duplicates() {
        let md = "---\nstatus: proposed\nnested:\n  status: accepted\n---\n\n# Doc\n";
        let parsed = parse_markdown(md);
        assert!(parsed.duplicate_keys.is_empty());
    }

    #[test]
    fn unclosed_fence_swallows_rest_of_input() {
        // pulldown-cmark treats an unclosed fenced block as running to the
        // end of input, so trailing headings/links must not leak out.
        let md = "# Doc\n\n## Real\n\nbody\n\n```rust\n## Fake\n[leak](https://example.com)\n";
        let parsed = parse_markdown(md);
        let titles: Vec<_> = parsed.sections.iter().map(|s| s.title.as_str()).collect();
        assert_eq!(titles, vec!["Real"]);
        assert!(parsed.links.is_empty());
    }

    #[test]
    fn h4_h5_h6_are_tracked_with_levels() {
        let md = "# Doc\n\n#### H4\n\ntext\n\n##### H5\n\ntext\n\n###### H6\n\ntext\n";
        let parsed = parse_markdown(md);
        let levels: Vec<(String, u8)> = parsed
            .sections
            .iter()
            .map(|s| (s.title.clone(), s.level))
            .collect();
        assert_eq!(
            levels,
            vec![
                ("H4".to_string(), 4),
                ("H5".to_string(), 5),
                ("H6".to_string(), 6),
            ]
        );
    }

    #[test]
    fn setext_headings_produce_sections() {
        // `---` underlines an H2 section; `===` underlines the H1 title.
        let md = "# Doc\n\nMy Section\n---\n\nbody\n";
        let parsed = parse_markdown(md);
        assert_eq!(parsed.sections.len(), 1);
        assert_eq!(parsed.sections[0].title, "My Section");
        assert_eq!(parsed.sections[0].level, 2);

        let md_title = "Doc Title\n===\n\nbody\n";
        let parsed_title = parse_markdown(md_title);
        assert!(parsed_title.sections.is_empty());
    }

    #[test]
    fn unicode_headings_parse() {
        let md = "# Doc\n\n## \u{80cc}\u{666f}\n\ntext \u{6df7}\u{5408} content\n";
        let parsed = parse_markdown(md);
        assert_eq!(parsed.sections.len(), 1);
        assert_eq!(parsed.sections[0].title, "\u{80cc}\u{666f}");
    }

    #[test]
    fn reference_definition_alone_emits_no_links() {
        let md = "# Doc\n\n[foo]: /url\n";
        let parsed = parse_markdown(md);
        assert!(parsed.links.is_empty());

        // Control: an actual reference use still emits a link.
        let md_used = "# Doc\n\n[a][foo]\n\n[foo]: /url\n";
        let parsed_used = parse_markdown(md_used);
        assert_eq!(parsed_used.links.len(), 1);
        assert_eq!(parsed_used.links[0].target, "/url");
    }

    #[test]
    fn images_are_captured_as_links() {
        // Image destinations land in their own vec (DOC009 existence
        // applies to them via trace.rs): inline and external alike.
        let md = "# Doc\n\n![logo](assets/logo.png)\n\n![remote](https://example.com/a.png)\n";
        let parsed = parse_markdown(md);
        assert!(
            parsed.links.is_empty(),
            "images must not reuse the links vec"
        );
        let targets: Vec<_> = parsed.images.iter().map(|l| l.target.as_str()).collect();
        assert_eq!(targets, ["assets/logo.png", "https://example.com/a.png"]);
    }

    #[test]
    fn reference_style_images_are_captured() {
        let md = "# Doc\n\n![logo][ref]\n\n[ref]: assets/logo.png\n";
        let parsed = parse_markdown(md);
        assert!(
            parsed.links.is_empty(),
            "images must not reuse the links vec"
        );
        assert_eq!(parsed.images.len(), 1);
        assert_eq!(parsed.images[0].target, "assets/logo.png");
    }

    #[test]
    fn images_in_code_blocks_are_ignored() {
        // Code-block exclusion applies to images exactly as to links.
        let md = "# Doc\n\n```md\n![fake](missing.png)\n```\n";
        let parsed = parse_markdown(md);
        assert!(parsed.images.is_empty());

        // Unclosed fences swallow images exactly like links.
        let unclosed = "# Doc\n\n```md\n![fake](missing.png)\n";
        assert!(parse_markdown(unclosed).images.is_empty());
    }
}
