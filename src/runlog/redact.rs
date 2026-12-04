//! Removes passwords from command lines, URIs and SQL text.

use std::ops::Range;

use percent_encoding::percent_decode_str;

use super::REDACTED_SECRET;

const MAX_REDACT_DEPTH: usize = 4;

const REDACTED_LITERAL: &str = "'[REDACTED]'";

/// Redacts a command-line argument: URI passwords, then everything after the first
/// case-insensitive `password` or `connection`. Returns whether the keyword stood at the end
/// of `arg` (such as `--password`), meaning the next argv element should also be redacted.
/// An argument whose continued literals or `E'…'`/`U&'…'` escapes would spell a password is
/// replaced whole.
pub(super) fn redact_command_argument(arg: &str) -> (String, bool) {
    let (redacted, redact_next) = redact_after_visible_keyword(&redact_uri_passwords(arg));
    if decoding_could_reveal_a_secret(arg, &redacted) {
        return (REDACTED_SECRET.to_owned(), redact_next);
    }
    (redacted, redact_next)
}

/// Whether a way PostgreSQL could read `arg` (its newline-continued literals joined, or its
/// backslash escapes decoded as an `E'…'` or a `U&'…'` body) finds a password that `redacted`
/// doesn't hide: each reading of `redacted` must be the redaction of the same reading of `arg`.
/// Command arguments aren't parsed as SQL, so the whole text is read each way, and an escape in
/// one literal can spoil the reading of another. So an argument holding an opening that fails
/// to decode the way that opening reads it, or a `U&'` literal with a `UESCAPE` clause, fails
/// closed.
fn decoding_could_reveal_a_secret(arg: &str, redacted: &str) -> bool {
    let lower = arg.to_ascii_lowercase();
    let has_unicode_opening = has_literal_opening(&lower, "u&'");
    if has_unicode_opening && lower.contains("uescape") {
        return true;
    }
    let pieces = continued_literal_pieces_of_text(arg);
    if pieces.len() == 1 && !arg.contains('\\') {
        return false;
    }
    let read = |pieces: &[&str]| {
        let joined = pieces.concat();
        [
            decode_escape_pieces(pieces),
            decode_unicode_string(&joined),
            Some(joined),
        ]
    };
    let must_decode = [
        has_literal_opening(&lower, "e'") || has_unicode_opening,
        has_unicode_opening,
        true,
    ];
    let logged_readings = read(&continued_literal_pieces_of_text(redacted));
    read(&pieces)
        .into_iter()
        .zip(logged_readings)
        .zip(must_decode)
        .any(|((value, logged), must_decode)| match (value, logged) {
            (Some(value), Some(logged)) => {
                redact_after_visible_keyword(&redact_uri_passwords(&value)).0 != logged
            }
            (Some(_), None) => true,
            (None, _) => must_decode,
        })
}

/// Whether `opening` (such as `e'`) appears in lowercased text where a token can start, so a
/// word ending in `e` before a closing quote isn't taken for an `E'…'` literal.
fn has_literal_opening(lower: &str, opening: &str) -> bool {
    lower
        .match_indices(opening)
        .any(|(pos, _)| pos == 0 || !is_ident_continue(lower.as_bytes()[pos - 1]))
}

/// Splits text at every closing quote, line-break gap and opening quote that PostgreSQL would
/// join, keeping each piece's escapes apart from its neighbour's.
fn continued_literal_pieces_of_text(text: &str) -> Vec<&str> {
    let bytes = text.as_bytes();
    let mut pieces = Vec::new();
    let mut piece_start = 0;
    let mut pos = 0;
    while let Some(offset) = text[pos..].find('\'') {
        let quote = pos + offset;
        let (next, saw_newline) = skip_whitespace_and_comments(bytes, quote + 1);
        if saw_newline && bytes.get(next) == Some(&b'\'') {
            pieces.push(&text[piece_start..quote]);
            piece_start = next + 1;
            pos = next + 1;
        } else {
            pos = quote + 1;
        }
    }
    pieces.push(&text[piece_start..]);
    pieces
}

fn redact_after_visible_keyword(arg: &str) -> (String, bool) {
    let lower = arg.to_ascii_lowercase();
    let earliest = ["password", "connection"]
        .into_iter()
        .filter_map(|kw| lower.find(kw).map(|pos| (pos, kw.len())))
        .min_by_key(|&(pos, _)| pos);
    let Some((pos, kw_len)) = earliest else {
        if !arg.contains("://") && arg.contains('%') {
            let decoded = percent_decode_str(arg)
                .decode_utf8_lossy()
                .to_ascii_lowercase();
            if decoded.contains("password") || decoded.contains("connection") {
                return (REDACTED_SECRET.to_owned(), false);
            }
        }
        return (arg.to_owned(), false);
    };
    let after = pos + kw_len;
    let rest = &arg[after..];
    if rest.is_empty() {
        return (arg.to_owned(), true);
    }
    if rest.starts_with('=') || rest.starts_with(':') {
        return (format!("{}{}", &arg[..after + 1], REDACTED_SECRET), false);
    }
    (format!("{} {}", &arg[..after], REDACTED_SECRET), false)
}

/// Replaces `scheme://user:SECRET@` userinfo passwords and query parameters whose
/// percent-decoded key ends in `password` (or has malformed `%` escapes) with `[REDACTED]`.
pub(super) fn redact_uri_passwords(text: &str) -> String {
    // Both passes read the original text, so an authority such as `u@h:5432?password=a@b`
    // is redacted under both of its readings: userinfo up to the last `@`, and query value.
    let mut spans = uri_userinfo_password_spans(text);
    spans.extend(uri_query_password_spans(text));
    spans.sort_by_key(|span| span.start);
    spans.dedup();
    let mut out = String::with_capacity(text.len());
    let mut copied = 0;
    for span in spans {
        if span.start < copied {
            copied = copied.max(span.end);
            continue;
        }
        out.push_str(&text[copied..span.start]);
        out.push_str(REDACTED_SECRET);
        copied = span.end;
    }
    out.push_str(&text[copied..]);
    out
}

fn uri_userinfo_password_spans(text: &str) -> Vec<Range<usize>> {
    let mut spans = Vec::new();
    let mut cursor = 0;
    while let Some(rel_sep) = text[cursor..].find("://") {
        let authority_start = cursor + rel_sep + 3;
        let rest = &text[authority_start..];
        // Stop before any following `://` as well as `/` or whitespace so a pathless URI
        // never swallows the scheme separator of a second URI in the same argument or string.
        let authority_end = [
            rest.find(|c: char| c.is_whitespace() || c == '\x0b' || c == '/'),
            rest.find("://"),
        ]
        .into_iter()
        .flatten()
        .min()
        .map_or(text.len(), |offset| authority_start + offset);
        let authority = &text[authority_start..authority_end];
        if let Some(at) = authority.rfind('@')
            && let Some(colon) = authority[..at].find(':')
        {
            spans.push(widen_past_a_secret_field(
                text,
                authority_start + colon + 1..authority_start + at,
            ));
        }
        // libpq reads userinfo up to the first `@` before a `/`, so a password may hold whitespace.
        let libpq_userinfo_end = [rest.find('/'), rest.find("://")]
            .into_iter()
            .flatten()
            .min()
            .map_or(text.len(), |offset| authority_start + offset);
        let libpq_userinfo = &text[authority_start..libpq_userinfo_end];
        if let Some(at) = libpq_userinfo.find('@')
            && let Some(colon) = libpq_userinfo[..at].find(':')
        {
            spans.push(widen_past_a_secret_field(
                text,
                authority_start + colon + 1..authority_start + at,
            ));
        }
        cursor = authority_start;
    }
    spans
}

/// A userinfo password span that crosses whitespace or a quote into text holding a secret cue
/// may have swallowed another field's key, such as a conninfo `password=` after a quoted value,
/// and left that field's tail. It then runs to the end of the text, which covers every field.
fn widen_past_a_secret_field(text: &str, password: Range<usize>) -> Range<usize> {
    let crosses_into_a_secret_field = text[password.clone()]
        .split_once(|c: char| c.is_whitespace() || c == '\'' || c == '"')
        .is_some_and(|(_, after)| contains_potential_secret_cue(after));
    if crosses_into_a_secret_field {
        password.start..text.len()
    } else {
        password
    }
}

/// Finds the value of every `?key=` or `&key=` after the first `://` whose key is secret.
/// Like libpq, only `&` ends a value, so it runs to the next `&` or the end of `text`.
fn uri_query_password_spans(text: &str) -> Vec<Range<usize>> {
    let mut spans = Vec::new();
    let Some(first_uri) = text.find("://") else {
        return spans;
    };
    let mut pos = first_uri;
    while let Some(rel_sep) = text[pos..].find(['?', '&']) {
        let key_start = pos + rel_sep + 1;
        pos = key_start;
        let rest = &text[key_start..];
        let Some(key_len) = rest.find(['=', '&', '?']) else {
            break;
        };
        // libpq accepts spaces around a key, as in `?pass%77ord =secret`.
        if rest[key_len..].starts_with('=') && uri_query_key_is_secret(rest[..key_len].trim()) {
            let value_start = key_start + key_len + 1;
            let value_end = text[value_start..]
                .find('&')
                .map_or(text.len(), |offset| value_start + offset);
            spans.push(value_start..value_end);
            pos = value_end;
        }
    }
    spans
}

fn uri_query_key_is_secret(key: &str) -> bool {
    // Malformed percent-encoding in a query key fails closed.
    let malformed = key.split('%').skip(1).any(|escape| {
        !escape
            .get(..2)
            .is_some_and(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()))
    });
    let lower: Vec<u8> = percent_decode_str(key)
        .map(|b| b.to_ascii_lowercase())
        .collect();
    malformed || lower.ends_with(b"password") || lower == b"connection"
}

/// Best-effort lexical redaction of password and connection-string literals in PostgreSQL SQL.
pub(super) fn redact_sql(sql: &str) -> String {
    redact_sql_inner(sql, 0)
}

#[derive(Default)]
struct TemplateCues {
    has_ddl: bool,
    has_target: bool,
    has_secret_word: bool,
}

impl TemplateCues {
    fn record(&mut self, text: &str) {
        let lower = text.to_ascii_lowercase();
        if contains_ascii_word(&lower, "alter") || contains_ascii_word(&lower, "create") {
            self.has_ddl = true;
        }
        if contains_ascii_word(&lower, "role")
            || contains_ascii_word(&lower, "user")
            || contains_ascii_word(&lower, "group")
            || contains_ascii_word(&lower, "server")
            || contains_ascii_word(&lower, "mapping")
            || contains_ascii_word(&lower, "subscription")
        {
            self.has_target = true;
        }
        if contains_secret_word(&lower) {
            self.has_secret_word = true;
        }
    }

    fn is_complete(&self) -> bool {
        self.has_ddl && self.has_target && self.has_secret_word
    }
}

fn redact_sql_inner(sql: &str, depth: usize) -> String {
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut expect_secret_literal = false;
    let mut redact_statement_literals = false;
    let mut template_cues = TemplateCues::default();
    let mut pos = 0;

    while pos < len {
        let byte = bytes[pos];

        if is_pg_whitespace(byte) {
            let start = pos;
            while pos < len && is_pg_whitespace(bytes[pos]) {
                pos += 1;
            }
            out.push_str(&sql[start..pos]);
            continue;
        }

        if byte == b'-' && bytes.get(pos + 1) == Some(&b'-') {
            let start = pos;
            pos = scan_line_comment(bytes, pos);
            out.push_str(&sql[start..pos]);
            continue;
        }

        if byte == b'/' && bytes.get(pos + 1) == Some(&b'*') {
            let start = pos;
            pos = scan_block_comment(bytes, pos);
            out.push_str(&sql[start..pos]);
            continue;
        }

        if let Some((prefix_len, is_escape_string)) = quoted_string_prefix(bytes, pos) {
            let redacting = expect_secret_literal || redact_statement_literals;
            let body_start = pos + prefix_len;
            let end = if is_escape_string {
                scan_quoted_string(sql, body_start, true)
            } else {
                // Scan under both `standard_conforming_strings = on` and `off`. If they disagree,
                // a backslash before a quote makes the boundary ambiguous; redact the rest of the
                // input whenever credentials could follow so neither server setting can leak.
                let end_std = scan_quoted_string(sql, body_start, false);
                let end_esc = scan_quoted_string(sql, body_start, true);
                if end_std != end_esc && (redacting || contains_potential_secret_cue(&sql[pos..])) {
                    out.push_str(REDACTED_LITERAL);
                    break;
                }
                end_std
            };
            if redacting {
                out.push_str(REDACTED_LITERAL);
                pos = if expect_secret_literal {
                    skip_continued_quoted_literals(sql, end)
                } else {
                    end
                };
                expect_secret_literal = false;
            } else {
                if depth < MAX_REDACT_DEPTH {
                    let Some((logged, run_end)) =
                        redact_literal_run(sql, pos, body_start, end, depth, &mut template_cues)
                    else {
                        // A continuation whose end depends on the server setting fails closed.
                        out.push_str(REDACTED_LITERAL);
                        break;
                    };
                    if template_cues.is_complete() {
                        redact_statement_literals = true;
                    }
                    out.push_str(&logged);
                    pos = run_end;
                } else {
                    // Fail closed past the recursion limit so deeply nested SQL cannot hide secrets.
                    out.push_str(REDACTED_LITERAL);
                    pos = end;
                }
            }
            continue;
        }

        if byte == b'$'
            && let Some(delimiter_len) = dollar_quote_delimiter_len(bytes, pos)
        {
            let (end, closed) = scan_dollar_string(bytes, pos, delimiter_len);
            if expect_secret_literal || redact_statement_literals {
                out.push_str(REDACTED_LITERAL);
                expect_secret_literal = false;
            } else if depth < MAX_REDACT_DEPTH {
                let delimiter = &sql[pos..pos + delimiter_len];
                let body_end = if closed { end - delimiter_len } else { end };
                let body = &sql[pos + delimiter_len..body_end];
                template_cues.record(body);
                if template_cues.is_complete() {
                    redact_statement_literals = true;
                }
                let body = redact_sql_inner(body, depth + 1);
                let body = redact_embedded_credentials(&body);
                out.push_str(delimiter);
                out.push_str(&body);
                if closed {
                    out.push_str(delimiter);
                }
            } else {
                // Fail closed past the recursion limit so deeply nested SQL cannot hide secrets.
                out.push_str(REDACTED_LITERAL);
            }
            pos = end;
            continue;
        }

        if byte == b'"' {
            let start = pos;
            pos = scan_double_quoted_ident(bytes, pos);
            let slice = &sql[start..pos];
            out.push_str(slice);
            expect_secret_literal = unquoted_ident_is_secret_key(slice);
            continue;
        }

        if is_ident_start(byte) {
            let start = pos;
            pos += 1;
            while pos < len && is_ident_continue(bytes[pos]) {
                pos += 1;
            }
            let word = &sql[start..pos];
            out.push_str(word);
            expect_secret_literal = word_is_secret_key(word);
            continue;
        }

        if byte == b';' {
            expect_secret_literal = false;
            redact_statement_literals = false;
            template_cues = TemplateCues::default();
            out.push(';');
            pos += 1;
            continue;
        }

        expect_secret_literal = false;
        let ch_len = sql[pos..].chars().next().map_or(1, char::len_utf8);
        out.push_str(&sql[pos..pos + ch_len]);
        pos += ch_len;
    }

    out
}

fn contains_potential_secret_cue(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("password") || lower.contains("connection") || text.contains("://")
}

fn word_is_secret_key(word: &str) -> bool {
    let lower = word.to_ascii_lowercase();
    lower.ends_with("password") || lower == "connection"
}

fn unquoted_ident_is_secret_key(quoted: &str) -> bool {
    let Some(inner) = quoted.strip_prefix('"').and_then(|s| s.strip_suffix('"')) else {
        return false;
    };
    word_is_secret_key(&inner.replace("\"\"", "\""))
}

/// How PostgreSQL turns a quoted literal's body into its value.
#[derive(Clone, Copy, PartialEq)]
enum LiteralKind {
    /// `'…'` or `N'…'`, which `standard_conforming_strings = off` reads with backslash escapes.
    Plain,
    /// `E'…'`, read with backslash escapes.
    Escape,
    /// `U&'…'` with this escape character: `\` unless a `UESCAPE` clause names another.
    Unicode(char),
    /// `U&'…'` whose `UESCAPE` character never appears, so its body is its value.
    Verbatim,
}

impl LiteralKind {
    fn of(opening: &str) -> Self {
        match opening.as_bytes()[0].to_ascii_lowercase() {
            b'e' => Self::Escape,
            b'u' => Self::Unicode('\\'),
            _ => Self::Plain,
        }
    }

    /// Every value PostgreSQL could read from a literal's pieces, `None` where the server
    /// rejects it, each paired with whether that rejection must fail closed. It need not when
    /// another reading stands, as the plain reading does beside `standard_conforming_strings`.
    fn readings(self, pieces: &[&str]) -> Vec<(Option<String>, bool)> {
        let as_written = || Some(pieces.concat().replace("''", "'"));
        match self {
            Self::Plain => vec![(as_written(), true), (decode_escape_pieces(pieces), false)],
            Self::Escape => vec![(decode_escape_pieces(pieces), true)],
            Self::Unicode(escape) => vec![(
                decode_unicode_string_with_escape(&pieces.concat(), escape),
                true,
            )],
            Self::Verbatim => vec![(as_written(), true)],
        }
    }
}

/// Logs a literal and its newline continuations, which PostgreSQL reads as one value, and
/// records their template cues. A run of several pieces is masked whole when a reading of its
/// value holds a secret or would be rejected, and otherwise logs as written; a lone literal is
/// redacted by [`redact_single_quoted_content`]. Returns the logged text and where the run
/// ends, or `None` when a continuation's end depends on `standard_conforming_strings`.
fn redact_literal_run(
    sql: &str,
    pos: usize,
    body_start: usize,
    end: usize,
    depth: usize,
    template_cues: &mut TemplateCues,
) -> Option<(String, usize)> {
    let opening = &sql[pos..body_start];
    let masked = format!("{opening}{REDACTED_SECRET}'");
    let mut kind = LiteralKind::of(opening);
    let (pieces, run_end) = continued_literal_pieces(sql, body_start, end, kind)?;
    // A cue counts whether it appears as written or once decoded.
    template_cues.record(&pieces.concat().replace("''", "'"));
    // A `UESCAPE` character the body uses is masked whole, after its decoded cues count.
    let mut masked_by_uescape = false;
    if kind == LiteralKind::Unicode('\\')
        && let Some(escape) = uescape_character(sql, run_end)
    {
        match escape {
            Some(escape) if !pieces.iter().any(|piece| piece.contains(escape)) => {
                kind = LiteralKind::Verbatim;
            }
            Some(escape) => {
                kind = LiteralKind::Unicode(escape);
                masked_by_uescape = true;
            }
            None => return Some((masked, run_end)),
        }
    }
    let readings = kind.readings(&pieces);
    for (value, _) in &readings {
        if let Some(value) = value {
            template_cues.record(value);
        }
    }
    if masked_by_uescape {
        return Some((masked, run_end));
    }
    if pieces.len() == 1 {
        return Some((
            redact_single_quoted_content(&sql[pos..end], kind, depth + 1),
            end,
        ));
    }
    let holds_secret = readings.iter().any(|(value, must_decode)| {
        value
            .as_ref()
            .map_or(*must_decode, |value| value_holds_secret(value, depth + 1))
    });
    let logged = if holds_secret {
        masked
    } else {
        sql[pos..run_end].to_owned()
    };
    Some((logged, run_end))
}

/// Redacts embedded credentials (conninfo `password=...`, URI userinfo/query passwords, or
/// nested SQL `PASSWORD` clauses) inside a single-quoted string literal. A literal whose
/// escapes make the redacted text decode to anything but the redacted value is masked whole.
fn redact_single_quoted_content(slice: &str, kind: LiteralKind, depth: usize) -> String {
    let written = redact_literal_as_written(slice, depth);
    let opening_len = quoted_string_prefix(slice.as_bytes(), 0).map_or(1, |(len, _)| len);
    let original = without_closing_quote(&slice[opening_len..]);
    let decodes_escapes = match kind {
        LiteralKind::Plain => original.contains('\\'),
        LiteralKind::Escape | LiteralKind::Unicode(_) => true,
        LiteralKind::Verbatim => false,
    };
    let logged = without_closing_quote(&written[opening_len..]);
    if !decodes_escapes || logged_body_decodes_redacted(kind, original, logged, depth) {
        written
    } else {
        format!("{}{REDACTED_SECRET}'", &slice[..opening_len])
    }
}

/// An unterminated literal has no closing quote and runs to the end of the text.
fn without_closing_quote(quoted_rest: &str) -> &str {
    quoted_rest.strip_suffix('\'').unwrap_or(quoted_rest)
}

/// Whether every reading of the logged body is exactly the redacted value of the same reading
/// of the original body, so no decoded fragment of a secret survives redacting the text as
/// written.
fn logged_body_decodes_redacted(
    kind: LiteralKind,
    original: &str,
    logged: &str,
    depth: usize,
) -> bool {
    kind.readings(&[original])
        .into_iter()
        .zip(kind.readings(&[logged]))
        .all(
            |((value, must_decode), (logged_value, _))| match (value, logged_value) {
                (Some(value), Some(logged_value)) => redact_value(&value, depth) == logged_value,
                (Some(_), None) => false,
                (None, _) => !must_decode,
            },
        )
}

fn redact_literal_as_written(slice: &str, depth: usize) -> String {
    let (opening_len, is_escape_string) =
        quoted_string_prefix(slice.as_bytes(), 0).unwrap_or((1, false));
    let Some(inner) = slice.get(opening_len..).and_then(|s| s.strip_suffix('\'')) else {
        return redact_embedded_credentials(slice);
    };
    if is_escape_string {
        // Re-quoting would double the `'` in a backslash escape such as `\'`, so the body
        // is redacted as written and keeps its escapes.
        let redacted = redact_embedded_credentials(inner);
        if redacted == inner {
            return slice.to_owned();
        }
        return format!("{}{redacted}'", &slice[..opening_len]);
    }
    let lower = inner.to_ascii_lowercase();
    let has_keyword = lower.contains("password") || lower.contains("connection");
    let has_uri = inner.contains("://");
    if !has_keyword && !has_uri {
        return slice.to_owned();
    }
    let unescaped = inner.replace("''", "'");
    let mut redacted = if has_keyword {
        redact_sql_inner(&unescaped, depth)
    } else {
        unescaped.clone()
    };
    redacted = redact_embedded_credentials(&redacted);
    if redacted == unescaped {
        return slice.to_owned();
    }
    format!("{}{}'", &slice[..opening_len], redacted.replace('\'', "''"))
}

/// Whether a literal's logical value holds anything the plain-literal check would redact.
fn value_holds_secret(value: &str, depth: usize) -> bool {
    redact_value(value, depth) != value
}

/// Redacts a literal's logical value the way a plain literal's value is redacted.
fn redact_value(value: &str, depth: usize) -> String {
    let lower = value.to_ascii_lowercase();
    if lower.contains("password") || lower.contains("connection") {
        redact_embedded_credentials(&redact_sql_inner(value, depth))
    } else {
        redact_embedded_credentials(value)
    }
}

/// Decodes the bodies of an `E'…'` literal and its continuations the way PostgreSQL does:
/// each piece's escapes on their own, then the joined bytes as UTF-8. `None` where the server
/// rejects it: a NUL, a malformed `\u` or `\U`, an unpaired surrogate, or bytes that aren't
/// UTF-8.
fn decode_escape_pieces(pieces: &[&str]) -> Option<String> {
    let mut out = Vec::new();
    for piece in pieces {
        decode_escape_bytes(piece, &mut out)?;
    }
    utf8_without_nul(out)
}

fn decode_escape_bytes(body: &str, out: &mut Vec<u8>) -> Option<()> {
    let src = body.as_bytes();
    let mut high_surrogate = None;
    let mut pos = 0;
    while pos < src.len() {
        let starts_unicode_escape =
            src[pos] == b'\\' && matches!(src.get(pos + 1), Some(b'u' | b'U'));
        if high_surrogate.is_some() && !starts_unicode_escape {
            return None;
        }
        match src[pos] {
            b'\'' => {
                out.push(b'\'');
                pos += if src.get(pos + 1) == Some(&b'\'') {
                    2
                } else {
                    1
                };
            }
            b'\\' => {
                let escaped = *src.get(pos + 1)?;
                pos += 2;
                match escaped {
                    b'b' => out.push(0x08),
                    b'f' => out.push(0x0c),
                    b'n' => out.push(b'\n'),
                    b'r' => out.push(b'\r'),
                    b't' => out.push(b'\t'),
                    b'0'..=b'7' => {
                        let (value, len) = leading_number(&src[pos - 1..], 3, 8);
                        // PostgreSQL keeps only the low byte, so `\777` is 0xFF.
                        out.push(value as u8);
                        pos += len - 1;
                    }
                    b'x' => match leading_number(&src[pos..], 2, 16) {
                        (_, 0) => out.push(b'x'),
                        (value, len) => {
                            out.push(value as u8);
                            pos += len;
                        }
                    },
                    b'u' | b'U' => {
                        let digits = if escaped == b'u' { 4 } else { 8 };
                        let (code, len) = leading_number(&src[pos..], digits, 16);
                        if len != digits {
                            return None;
                        }
                        push_unicode_escape(out, &mut high_surrogate, code)?;
                        pos += len;
                    }
                    other => out.push(other),
                }
            }
            byte => {
                out.push(byte);
                pos += 1;
            }
        }
    }
    high_surrogate.is_none().then_some(())
}

/// Decodes a `U&'…'` body with the default `\` escape (`\XXXX`, `\+XXXXXX`, `\\`) the way
/// PostgreSQL does, or returns `None` where the server rejects it.
fn decode_unicode_string(body: &str) -> Option<String> {
    decode_unicode_string_with_escape(body, '\\')
}

/// Decodes a `U&'…'` body whose escape character is `escape`, as a `UESCAPE` clause names it.
fn decode_unicode_string_with_escape(body: &str, escape: char) -> Option<String> {
    let mut escape_buf = [0; 4];
    let escape = escape.encode_utf8(&mut escape_buf).as_bytes();
    let src = body.as_bytes();
    let mut out = Vec::with_capacity(src.len());
    let mut high_surrogate = None;
    let mut pos = 0;
    while pos < src.len() {
        let at_escape = src[pos..].starts_with(escape);
        let doubled_escape = at_escape && src[pos + escape.len()..].starts_with(escape);
        if high_surrogate.is_some() && !(at_escape && !doubled_escape) {
            return None;
        }
        match src[pos] {
            _ if doubled_escape => {
                out.extend_from_slice(escape);
                pos += 2 * escape.len();
            }
            _ if at_escape => {
                let after_escape = pos + escape.len();
                let (digits_start, digits) = if src.get(after_escape) == Some(&b'+') {
                    (after_escape + 1, 6)
                } else {
                    (after_escape, 4)
                };
                let (code, len) = leading_number(&src[digits_start..], digits, 16);
                if len != digits {
                    return None;
                }
                push_unicode_escape(&mut out, &mut high_surrogate, code)?;
                pos = digits_start + len;
            }
            b'\'' => {
                out.push(b'\'');
                pos += if src.get(pos + 1) == Some(&b'\'') {
                    2
                } else {
                    1
                };
            }
            byte => {
                out.push(byte);
                pos += 1;
            }
        }
    }
    if high_surrogate.is_some() {
        return None;
    }
    utf8_without_nul(out)
}

/// Reads up to `max_digits` leading digits in `radix`, returning their value and count.
fn leading_number(src: &[u8], max_digits: usize, radix: u32) -> (u32, usize) {
    let mut value = 0;
    let mut len = 0;
    while len < max_digits
        && let Some(digit) = src.get(len).and_then(|&b| char::from(b).to_digit(radix))
    {
        value = value * radix + digit;
        len += 1;
    }
    (value, len)
}

/// Appends a Unicode escape's character, pairing UTF-16 surrogates as PostgreSQL does.
fn push_unicode_escape(
    out: &mut Vec<u8>,
    high_surrogate: &mut Option<u32>,
    code: u32,
) -> Option<()> {
    let code = match (high_surrogate.take(), code) {
        (Some(high), 0xDC00..=0xDFFF) => 0x10000 + ((high - 0xD800) << 10) + (code - 0xDC00),
        (Some(_), _) => return None,
        (None, 0xD800..=0xDBFF) => {
            *high_surrogate = Some(code);
            return Some(());
        }
        (None, _) => code,
    };
    let ch = char::from_u32(code).filter(|&ch| ch != '\0')?;
    out.extend_from_slice(ch.encode_utf8(&mut [0; 4]).as_bytes());
    Some(())
}

fn utf8_without_nul(out: Vec<u8>) -> Option<String> {
    String::from_utf8(out)
        .ok()
        .filter(|value| !value.contains('\0'))
}

fn contains_secret_word(lower: &str) -> bool {
    contains_ascii_word(lower, "connection") || contains_word_ending_with(lower, "password")
}

fn contains_word_ending_with(haystack: &str, suffix: &str) -> bool {
    let bytes = haystack.as_bytes();
    let mut start = 0;
    while let Some(offset) = haystack[start..].find(suffix) {
        let pos = start + offset;
        let end = pos + suffix.len();
        let after_ok = end == bytes.len() || !is_ident_continue(bytes[end]);
        if after_ok {
            return true;
        }
        start = end;
    }
    false
}

fn contains_ascii_word(haystack: &str, word: &str) -> bool {
    let bytes = haystack.as_bytes();
    let mut start = 0;
    while let Some(offset) = haystack[start..].find(word) {
        let pos = start + offset;
        let end = pos + word.len();
        let before_ok = pos == 0 || !is_ident_continue(bytes[pos - 1]);
        let after_ok = end == bytes.len() || !is_ident_continue(bytes[end]);
        if before_ok && after_ok {
            return true;
        }
        start = end;
    }
    false
}

/// Redacts URI userinfo/query passwords and libpq conninfo `password=` / `*password=` values.
fn redact_embedded_credentials(text: &str) -> String {
    let with_uris = if text.contains("://") {
        redact_uri_passwords(text)
    } else {
        text.to_owned()
    };
    if with_uris.to_ascii_lowercase().contains("password") {
        redact_conninfo_passwords(&with_uris)
    } else {
        with_uris
    }
}

/// Replaces `password=<val>` and `*password=<val>` (bare or single-quoted) in libpq conninfo
/// strings such as those passed to `dblink` or `dblink_connect`.
fn redact_conninfo_passwords(text: &str) -> String {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut pos = 0;

    while pos < len {
        // libpq conninfo parameter names are strictly ASCII; non-ASCII text falls through
        // to the UTF-8 character step below so slicing never splits a multi-byte character.
        if bytes[pos].is_ascii_alphabetic() || bytes[pos] == b'_' {
            let start = pos;
            pos += 1;
            while pos < len && (bytes[pos].is_ascii_alphanumeric() || bytes[pos] == b'_') {
                pos += 1;
            }
            let word = &text[start..pos];
            out.push_str(word);
            if word.to_ascii_lowercase().ends_with("password") {
                let mut cursor = pos;
                while cursor < len && is_pg_whitespace(bytes[cursor]) {
                    cursor += 1;
                }
                if cursor < len && bytes[cursor] == b'=' {
                    cursor += 1;
                    while cursor < len && is_pg_whitespace(bytes[cursor]) {
                        cursor += 1;
                    }
                    out.push_str(&text[pos..cursor]);
                    if cursor < len {
                        if bytes[cursor] == b'\'' {
                            pos = scan_quoted_string(text, cursor + 1, true);
                        } else {
                            let mut val_end = cursor;
                            while val_end < len {
                                if bytes[val_end] == b'\\' {
                                    val_end += 1;
                                    if val_end < len {
                                        val_end += text[val_end..]
                                            .chars()
                                            .next()
                                            .map_or(1, char::len_utf8);
                                    }
                                    continue;
                                }
                                if is_pg_whitespace(bytes[val_end]) {
                                    break;
                                }
                                val_end += text[val_end..].chars().next().map_or(1, char::len_utf8);
                            }
                            pos = val_end;
                        }
                        out.push_str(REDACTED_SECRET);
                    } else {
                        pos = cursor;
                    }
                }
            }
            continue;
        }
        let ch_len = text[pos..].chars().next().map_or(1, char::len_utf8);
        out.push_str(&text[pos..pos + ch_len]);
        pos += ch_len;
    }

    out
}

fn quoted_string_prefix(bytes: &[u8], pos: usize) -> Option<(usize, bool)> {
    match *bytes.get(pos)? {
        b'\'' => Some((1, false)),
        b'E' | b'e' if bytes.get(pos + 1) == Some(&b'\'') => Some((2, true)),
        b'N' | b'n' if bytes.get(pos + 1) == Some(&b'\'') => Some((2, false)),
        b'U' | b'u' if bytes.get(pos + 1) == Some(&b'&') && bytes.get(pos + 2) == Some(&b'\'') => {
            Some((3, false))
        }
        _ => None,
    }
}

/// Skips PostgreSQL newline-separated string literal continuations after a redacted literal.
fn skip_continued_quoted_literals(sql: &str, mut pos: usize) -> usize {
    while let Some((body_start, is_escape_string)) = next_continued_literal(sql, pos) {
        let Some(end) = quoted_literal_end(sql, body_start, is_escape_string) else {
            return sql.len();
        };
        pos = end;
    }
    pos
}

/// The raw bodies of the literal ending at `end` and of the literals continuing it, which
/// PostgreSQL reads in the first literal's escape mode, and where the run ends. `None` when a
/// continuation's end depends on the server setting.
fn continued_literal_pieces(
    sql: &str,
    body_start: usize,
    end: usize,
    kind: LiteralKind,
) -> Option<(Vec<&str>, usize)> {
    let mut pieces = vec![without_closing_quote(&sql[body_start..end])];
    let mut run_end = end;
    while let Some((piece_body_start, piece_is_escape)) = next_continued_literal(sql, run_end) {
        let backslash_escapes = kind == LiteralKind::Escape || piece_is_escape;
        let piece_end = quoted_literal_end(sql, piece_body_start, backslash_escapes)?;
        pieces.push(without_closing_quote(&sql[piece_body_start..piece_end]));
        run_end = piece_end;
    }
    Some((pieces, run_end))
}

/// Finds the literal continuing one that ends at `pos`: PostgreSQL joins two literals when the
/// whitespace between them holds a line break. Returns its body start and whether it's `E'…'`.
fn next_continued_literal(sql: &str, pos: usize) -> Option<(usize, bool)> {
    let bytes = sql.as_bytes();
    let (start, saw_newline) = skip_whitespace_and_comments(bytes, pos);
    if !saw_newline || start >= bytes.len() {
        return None;
    }
    let (prefix_len, is_escape_string) = quoted_string_prefix(bytes, start)?;
    Some((start + prefix_len, is_escape_string))
}

/// Where the literal whose body starts at `body_start` ends, or `None` when a backslash before
/// a quote makes that depend on `standard_conforming_strings`.
fn quoted_literal_end(sql: &str, body_start: usize, is_escape_string: bool) -> Option<usize> {
    if is_escape_string {
        return Some(scan_quoted_string(sql, body_start, true));
    }
    let end_std = scan_quoted_string(sql, body_start, false);
    let end_esc = scan_quoted_string(sql, body_start, true);
    (end_std == end_esc).then_some(end_std)
}

/// The escape character named by a `UESCAPE` clause at `pos`: `None` without the clause, and
/// `Some(None)` when its argument isn't a one-character literal.
fn uescape_character(sql: &str, pos: usize) -> Option<Option<char>> {
    let bytes = sql.as_bytes();
    let (keyword_start, _) = skip_whitespace_and_comments(bytes, pos);
    let keyword_end = keyword_start + "uescape".len();
    if !sql
        .get(keyword_start..keyword_end)?
        .eq_ignore_ascii_case("uescape")
        || bytes
            .get(keyword_end)
            .is_some_and(|&b| is_ident_continue(b))
    {
        return None;
    }
    let (argument_start, _) = skip_whitespace_and_comments(bytes, keyword_end);
    Some(one_character_literal(sql, argument_start))
}

/// The value of the literal at `pos` when it's exactly one character.
fn one_character_literal(sql: &str, pos: usize) -> Option<char> {
    let (prefix_len, is_escape_string) = quoted_string_prefix(sql.as_bytes(), pos)?;
    let body_start = pos + prefix_len;
    let end = quoted_literal_end(sql, body_start, is_escape_string)?;
    let body = sql[body_start..end].strip_suffix('\'')?;
    let (Some(value), _) = LiteralKind::of(&sql[pos..body_start])
        .readings(&[body])
        .into_iter()
        .next()?
    else {
        return None;
    };
    let mut chars = value.chars();
    let escape = chars.next()?;
    chars.next().is_none().then_some(escape)
}

/// Skips whitespace and comments from `pos`, returning where they end and whether they hold a
/// line break.
fn skip_whitespace_and_comments(bytes: &[u8], mut pos: usize) -> (usize, bool) {
    let start = pos;
    while pos < bytes.len() {
        pos = if is_pg_whitespace(bytes[pos]) {
            pos + 1
        } else if bytes[pos] == b'-' && bytes.get(pos + 1) == Some(&b'-') {
            scan_line_comment(bytes, pos)
        } else if bytes[pos] == b'/' && bytes.get(pos + 1) == Some(&b'*') {
            scan_block_comment(bytes, pos)
        } else {
            break;
        };
    }
    let saw_newline = bytes[start..pos]
        .iter()
        .any(|&b| matches!(b, b'\n' | b'\r'));
    (pos, saw_newline)
}

fn scan_line_comment(bytes: &[u8], mut pos: usize) -> usize {
    let len = bytes.len();
    pos += 2;
    while pos < len {
        // PostgreSQL ends `--` comments at either LF or lone CR (`scan.l`).
        if matches!(bytes[pos], b'\n' | b'\r') {
            return pos + 1;
        }
        pos += 1;
    }
    pos
}

fn scan_block_comment(bytes: &[u8], mut pos: usize) -> usize {
    let len = bytes.len();
    pos += 2;
    let mut depth = 1usize;
    while pos < len && depth > 0 {
        if bytes[pos] == b'/' && bytes.get(pos + 1) == Some(&b'*') {
            depth += 1;
            pos += 2;
        } else if bytes[pos] == b'*' && bytes.get(pos + 1) == Some(&b'/') {
            depth -= 1;
            pos += 2;
        } else {
            pos += 1;
        }
    }
    pos
}

fn scan_double_quoted_ident(bytes: &[u8], mut pos: usize) -> usize {
    let len = bytes.len();
    pos += 1;
    while pos < len {
        if bytes[pos] == b'"' {
            pos += 1;
            if bytes.get(pos) == Some(&b'"') {
                pos += 1;
                continue;
            }
            break;
        }
        pos += 1;
    }
    pos
}

fn scan_dollar_string(bytes: &[u8], pos: usize, delimiter_len: usize) -> (usize, bool) {
    let len = bytes.len();
    let delimiter = &bytes[pos..pos + delimiter_len];
    let mut cursor = pos + delimiter_len;
    while cursor + delimiter_len <= len {
        if &bytes[cursor..cursor + delimiter_len] == delimiter {
            return (cursor + delimiter_len, true);
        }
        cursor += 1;
    }
    (len, false)
}

fn scan_quoted_string(sql: &str, mut pos: usize, backslash_escapes: bool) -> usize {
    let bytes = sql.as_bytes();
    let len = bytes.len();
    while pos < len {
        let byte = bytes[pos];
        if backslash_escapes && byte == b'\\' {
            pos += 1;
            if pos < len {
                pos += sql[pos..].chars().next().map_or(1, char::len_utf8);
            }
            continue;
        }
        if byte == b'\'' {
            pos += 1;
            if bytes.get(pos) == Some(&b'\'') {
                pos += 1;
                continue;
            }
            break;
        }
        pos += sql[pos..].chars().next().map_or(1, char::len_utf8);
    }
    pos
}

/// PostgreSQL (`scan.l`) and libpq (`isspace`) treat vertical tab `0x0B` as whitespace,
/// unlike Rust's `u8::is_ascii_whitespace`.
fn is_pg_whitespace(byte: u8) -> bool {
    byte.is_ascii_whitespace() || byte == 0x0B
}

/// Returns the byte length of a PostgreSQL `$tag$` delimiter at `pos`, or `None` for
/// positional parameters like `$1` or a stray `$`.
fn dollar_quote_delimiter_len(bytes: &[u8], pos: usize) -> Option<usize> {
    let len = bytes.len();
    let next = *bytes.get(pos + 1)?;
    if next == b'$' {
        return Some(2);
    }
    if !is_ident_start(next) {
        return None;
    }
    let mut cursor = pos + 2;
    while cursor < len {
        let byte = bytes[cursor];
        if byte == b'$' {
            return Some(cursor - pos + 1);
        }
        if !(byte.is_ascii_alphanumeric() || byte == b'_' || byte >= 0x80) {
            return None;
        }
        cursor += 1;
    }
    None
}

fn is_ident_start(byte: u8) -> bool {
    byte.is_ascii_alphabetic() || byte == b'_' || byte >= 0x80
}

fn is_ident_continue(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'$' || byte >= 0x80
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alter_and_create_role_passwords_are_redacted_across_literal_styles() {
        assert_eq!(
            redact_sql("ALTER ROLE alice PASSWORD 'hunter2'"),
            "ALTER ROLE alice PASSWORD '[REDACTED]'"
        );
        assert_eq!(
            redact_sql(
                "CREATE ROLE bob WITH ENCRYPTED PASSWORD 'it''s secret' VALID UNTIL '2026-12-01'"
            ),
            "CREATE ROLE bob WITH ENCRYPTED PASSWORD '[REDACTED]' VALID UNTIL '2026-12-01'"
        );
        assert_eq!(
            redact_sql("ALTER USER carol PASSWORD $$dollar'secret$$"),
            "ALTER USER carol PASSWORD '[REDACTED]'"
        );
        assert_eq!(
            redact_sql("ALTER USER carol PASSWORD $tag$tagged secret$tag$"),
            "ALTER USER carol PASSWORD '[REDACTED]'"
        );
        assert_eq!(
            redact_sql("ALTER ROLE dave PASSWORD E'esc\\'aped\\\\pw'"),
            "ALTER ROLE dave PASSWORD '[REDACTED]'"
        );
        assert_eq!(
            redact_sql("ALTER ROLE eve PASSWORD U&'sec\\0072et'"),
            "ALTER ROLE eve PASSWORD '[REDACTED]'"
        );
    }

    #[test]
    fn passwords_with_comments_line_continuations_or_unterminated_quotes_are_redacted() {
        assert_eq!(
            redact_sql(
                "ALTER /* c1 /* nested */ */ ROLE alice -- c2\nPASSWORD /* c3 */ 'part1'\n'part2'"
            ),
            "ALTER /* c1 /* nested */ */ ROLE alice -- c2\nPASSWORD /* c3 */ '[REDACTED]'"
        );
        assert_eq!(
            redact_sql("ALTER ROLE alice PASSWORD 'unterminated-secret"),
            "ALTER ROLE alice PASSWORD '[REDACTED]'"
        );
    }

    #[test]
    fn user_mapping_subscription_connection_and_do_block_passwords_are_redacted() {
        assert_eq!(
            redact_sql(
                "CREATE USER MAPPING FOR alice SERVER s OPTIONS (user 'u', password 'fdw-pw')"
            ),
            "CREATE USER MAPPING FOR alice SERVER s OPTIONS (user 'u', password '[REDACTED]')"
        );
        assert_eq!(
            redact_sql(
                "CREATE SERVER s FOREIGN DATA WRAPPER postgres_fdw OPTIONS (password 'srv-pw', sslpassword 'srv-ssl-pw')"
            ),
            "CREATE SERVER s FOREIGN DATA WRAPPER postgres_fdw OPTIONS (password '[REDACTED]', sslpassword '[REDACTED]')"
        );
        assert_eq!(
            redact_sql(
                "CREATE SUBSCRIPTION sub CONNECTION 'host=db password=rep-pw' PUBLICATION pub"
            ),
            "CREATE SUBSCRIPTION sub CONNECTION '[REDACTED]' PUBLICATION pub"
        );
        assert_eq!(
            redact_sql("ALTER SUBSCRIPTION sub CONNECTION 'host=db password=rep-pw-2'"),
            "ALTER SUBSCRIPTION sub CONNECTION '[REDACTED]'"
        );
        assert_eq!(
            redact_sql("DO $$ BEGIN ALTER ROLE alice PASSWORD 'do-block-pw'; END $$;"),
            "DO $$ BEGIN ALTER ROLE alice PASSWORD '[REDACTED]'; END $$;"
        );
        assert_eq!(
            redact_sql("DO $$ BEGIN EXECUTE 'ALTER ROLE alice PASSWORD ''exec-pw'''; END $$;"),
            "DO $$ BEGIN EXECUTE 'ALTER ROLE alice PASSWORD ''[REDACTED]'''; END $$;"
        );
        assert_eq!(
            redact_sql("SELECT 'forgot my password'"),
            "SELECT 'forgot my password'"
        );
    }

    #[test]
    fn format_quote_literal_dblink_sslpassword_and_nonstandard_escapes_are_redacted() {
        let cases = [
            (
                "DO $$ BEGIN EXECUTE format('ALTER ROLE a PASSWORD %L', 'pw-format-03'); END $$",
                "pw-format-03",
            ),
            (
                "DO $$ BEGIN EXECUTE 'ALTER ROLE a PASSWORD ' || quote_literal('pw-concat-04'); END $$",
                "pw-concat-04",
            ),
            (
                "SELECT dblink_connect('c', 'host=h user=u password=pw-dblink-05')",
                "pw-dblink-05",
            ),
            (
                "SELECT dblink('postgresql://u:pw-uri-07@host/db', 'SELECT 1')",
                "pw-uri-07",
            ),
            (
                "SET standard_conforming_strings = off; ALTER ROLE a PASSWORD 'ab\\'pw-scs-02'",
                "pw-scs-02",
            ),
            (
                "CREATE USER MAPPING FOR a SERVER s OPTIONS (sslpassword 'pw-ssl-06')",
                "pw-ssl-06",
            ),
        ];
        for (sql, leaked) in cases {
            let redacted = redact_sql(sql);
            assert!(
                !redacted.contains(leaked),
                "input: {sql}\nredacted: {redacted}"
            );
            assert!(
                redacted.contains("[REDACTED]"),
                "input: {sql}\nredacted: {redacted}"
            );
        }
    }

    #[test]
    fn non_password_sql_and_password_null_are_preserved() {
        assert_eq!(redact_sql("SELECT 1"), "SELECT 1");
        assert_eq!(
            redact_sql("SELECT password FROM users WHERE name = 'alice'"),
            "SELECT password FROM users WHERE name = 'alice'"
        );
        assert_eq!(
            redact_sql("ALTER ROLE alice PASSWORD NULL"),
            "ALTER ROLE alice PASSWORD NULL"
        );
        assert_eq!(
            redact_sql("SELECT 1; ALTER ROLE a PASSWORD 's1'; SELECT 2"),
            "SELECT 1; ALTER ROLE a PASSWORD '[REDACTED]'; SELECT 2"
        );
    }

    #[test]
    fn backslash_passwords_are_redacted_under_both_standard_and_nonstandard_strings() {
        let cases = [
            ("ALTER ROLE a PASSWORD 'ab\\''pw-tail-71'", "pw-tail-71"),
            (
                "ALTER ROLE a PASSWORD 'pw-1\\'; ALTER ROLE b PASSWORD 'pw-second-47'",
                "pw-second-47",
            ),
            (
                "CREATE ROLE a LOGIN PASSWORD 'x\\' VALID UNTIL 'infinity'; ALTER ROLE b PASSWORD 'pw-72'",
                "pw-72",
            ),
            ("SELECT '\\''; ALTER ROLE a PASSWORD 'pw-48'; -- '", "pw-48"),
        ];
        for (sql, leaked) in cases {
            let redacted = redact_sql(sql);
            assert!(
                !redacted.contains(leaked),
                "input: {sql}\nredacted: {redacted}"
            );
            assert!(
                redacted.contains("[REDACTED]"),
                "input: {sql}\nredacted: {redacted}"
            );
        }
        assert_eq!(redact_sql("SELECT 'C:\\'"), "SELECT 'C:\\'");
    }

    #[test]
    fn dollar_quoted_format_uri_delimiters_and_escaped_conninfo_spaces_are_redacted() {
        let cases = [
            (
                "DO $f$ BEGIN EXECUTE format($q$ALTER ROLE a PASSWORD %L$q$, 'pw-41'); END $f$",
                "pw-41",
            ),
            (
                "SELECT dblink('postgresql://u:pw?q#r''s@h/db', 'SELECT 1')",
                "pw?q",
            ),
            (
                "SELECT dblink_connect('c', 'host=h password=ab\\ pw-53 dbname=d')",
                "pw-53",
            ),
        ];
        for (sql, leaked) in cases {
            let redacted = redact_sql(sql);
            assert!(
                !redacted.contains(leaked),
                "input: {sql}\nredacted: {redacted}"
            );
            assert!(
                redacted.contains("[REDACTED]"),
                "input: {sql}\nredacted: {redacted}"
            );
        }
    }

    #[test]
    fn a_second_uri_without_whitespace_in_a_sql_literal_is_redacted() {
        assert_eq!(
            redact_sql("SELECT 'postgresql://a,postgresql://u:pw-r2-11@h/db'"),
            "SELECT 'postgresql://a,postgresql://u:[REDACTED]@h/db'"
        );
        assert_eq!(
            redact_sql("SELECT 'postgresql://u1:pw1@h1,postgresql://u2:pw2@h2/db'"),
            "SELECT 'postgresql://u1:[REDACTED]@h1,postgresql://u2:[REDACTED]@h2/db'"
        );
    }

    #[test]
    fn a_uri_password_value_is_redacted_through_characters_libpq_keeps_in_it() {
        let cases = [
            (
                "postgresql://u@h/db?password=abc,synthetic-tail",
                "postgresql://u@h/db?password=[REDACTED]",
            ),
            (
                "postgresql://u@h/db?password=abc;synthetic-tail",
                "postgresql://u@h/db?password=[REDACTED]",
            ),
            (
                "postgresql://u@h/db?password=abc)synthetic-tail",
                "postgresql://u@h/db?password=[REDACTED]",
            ),
            (
                "postgresql://u@h/db?password=abc\"synthetic-tail",
                "postgresql://u@h/db?password=[REDACTED]",
            ),
            (
                "postgresql://u@h/db?password=abc'synthetic-tail",
                "postgresql://u@h/db?password=[REDACTED]",
            ),
            (
                "postgresql://u@h/db?password=abc#synthetic-tail",
                "postgresql://u@h/db?password=[REDACTED]",
            ),
            (
                "postgresql://u@h/db?password=abc synthetic-tail",
                "postgresql://u@h/db?password=[REDACTED]",
            ),
            (
                "postgresql://h?password=abc/synthetic-tail",
                "postgresql://h?password=[REDACTED]",
            ),
            (
                "postgresql://u@h/db?pass%77ord=abc,synthetic-tail",
                "postgresql://u@h/db?pass%77ord=[REDACTED]",
            ),
            (
                "postgresql://u@h/db?pass%77ord=abc;synthetic-tail",
                "postgresql://u@h/db?pass%77ord=[REDACTED]",
            ),
            (
                "postgresql://u@h/db?pass%77ord=abc)synthetic-tail",
                "postgresql://u@h/db?pass%77ord=[REDACTED]",
            ),
            (
                "postgresql://u@h/db?pass%77ord=abc\"synthetic-tail",
                "postgresql://u@h/db?pass%77ord=[REDACTED]",
            ),
            (
                "postgresql://u@h/db?pass%77ord=abc'synthetic-tail",
                "postgresql://u@h/db?pass%77ord=[REDACTED]",
            ),
            (
                "postgresql://u@h/db?pass%77ord=abc#synthetic-tail",
                "postgresql://u@h/db?pass%77ord=[REDACTED]",
            ),
            (
                "postgresql://u@h/db?pass%77ord=abc synthetic-tail",
                "postgresql://u@h/db?pass%77ord=[REDACTED]",
            ),
            (
                "postgresql://h?pass%77ord=abc/synthetic-tail",
                "postgresql://h?pass%77ord=[REDACTED]",
            ),
            (
                "postgresql://h/db?application_name=x,y&pass%77ord=abc,def",
                "postgresql://h/db?application_name=x,y&pass%77ord=[REDACTED]",
            ),
            (
                "postgresql://h/db?application_name=x,y&sslmode=require",
                "postgresql://h/db?application_name=x,y&sslmode=require",
            ),
        ];
        for (uri, expected) in cases {
            assert_eq!(redact_uri_passwords(uri), expected, "input: {uri}");
        }
    }

    #[test]
    fn a_uri_password_after_a_non_secret_value_or_inside_a_later_uri_is_redacted() {
        let cases = [
            (
                "postgresql://h/db?application_name=a b&pass%77ord=synthetic-tail",
                "postgresql://h/db?application_name=a b&pass%77ord=[REDACTED]",
            ),
            (
                "postgresql://h/db?application_name=x://y&pass%77ord=synthetic-tail",
                "postgresql://h/db?application_name=x://y&pass%77ord=[REDACTED]",
            ),
            (
                "postgresql://h/db?application_name=a,postgresql://u:synthetic-pw@h2/db&sslmode=require",
                "postgresql://h/db?application_name=a,postgresql://u:[REDACTED]@h2/db&sslmode=require",
            ),
            (
                "postgresql://h/db?a=1 postgresql://u:synthetic-pw&synthetic-tail@h2/db",
                "postgresql://h/db?a=1 postgresql://u:[REDACTED]@h2/db",
            ),
            (
                "postgresql://u@h?pass%77ord=abc@synthetic-tail",
                "postgresql://u@h?pass%77ord=[REDACTED]",
            ),
            (
                "postgresql://u@h/db?application_name=https://example.com&pass%77ord=synthetic-tail",
                "postgresql://u@h/db?application_name=https://example.com&pass%77ord=[REDACTED]",
            ),
        ];
        for (uri, expected) in cases {
            assert_eq!(redact_uri_passwords(uri), expected, "input: {uri}");
        }
    }

    #[test]
    fn an_ambiguous_uri_authority_hides_the_password_under_both_readings() {
        let uris = [
            (
                "postgresql://u@h:5432?pass%77ord=abc@synthetic-tail",
                "postgresql://u@h:[REDACTED]",
            ),
            (
                "postgresql://u@h:5432?password=abc@synthetic-tail",
                "postgresql://u@h:[REDACTED]",
            ),
            (
                "postgresql://u:p@synthetic-tail?x@h/db",
                "postgresql://u:[REDACTED]@h/db",
            ),
            (
                "postgresql://u:pw?pass%77ord=x@synthetic-tail/db",
                "postgresql://u:[REDACTED]",
            ),
        ];
        for (uri, expected) in uris {
            assert_eq!(redact_uri_passwords(uri), expected, "input: {uri}");
        }
        let statements = [
            (
                "SELECT dblink('postgresql://u@h:5432?pass%77ord=abc@synthetic-tail', 'SELECT 1')",
                "SELECT dblink('postgresql://u@h:[REDACTED]', 'SELECT 1')",
            ),
            (
                "SELECT dblink('postgresql://u@h:5432?password=abc@synthetic-tail', 'SELECT 1')",
                "SELECT dblink('postgresql://u@h:[REDACTED]', 'SELECT 1')",
            ),
            (
                "SELECT dblink('postgresql://u:p@synthetic-tail?x@h/db', 'SELECT 1')",
                "SELECT dblink('postgresql://u:[REDACTED]@h/db', 'SELECT 1')",
            ),
            (
                "SELECT dblink('postgresql://u:pw?pass%77ord=x@synthetic-tail/db', 'SELECT 1')",
                "SELECT dblink('postgresql://u:[REDACTED]', 'SELECT 1')",
            ),
        ];
        for (sql, expected) in statements {
            assert_eq!(redact_sql(sql), expected, "input: {sql}");
        }
    }

    #[test]
    fn a_space_around_an_encoded_query_key_still_hides_the_password() {
        let uris = [
            (
                "postgresql://u@h/db?pass%77ord =abc,synthetic-tail&sslmode=require",
                "postgresql://u@h/db?pass%77ord =[REDACTED]&sslmode=require",
            ),
            (
                "postgresql://u@h/db? pass%77ord=abc,synthetic-tail",
                "postgresql://u@h/db? pass%77ord=[REDACTED]",
            ),
        ];
        for (uri, expected) in uris {
            assert_eq!(redact_uri_passwords(uri), expected, "input: {uri}");
        }
        let statements = [
            (
                "SELECT dblink('postgresql://u@h/db?pass%77ord =abc,synthetic-tail&sslmode=require', 'SELECT 1')",
                "SELECT dblink('postgresql://u@h/db?pass%77ord =[REDACTED]&sslmode=require', 'SELECT 1')",
            ),
            (
                "SELECT dblink('postgresql://u@h/db? pass%77ord=abc,synthetic-tail', 'SELECT 1')",
                "SELECT dblink('postgresql://u@h/db? pass%77ord=[REDACTED]', 'SELECT 1')",
            ),
        ];
        for (sql, expected) in statements {
            assert_eq!(redact_sql(sql), expected, "input: {sql}");
        }
    }

    #[test]
    fn a_backslash_escape_outside_the_password_in_an_e_literal_is_kept() {
        assert_eq!(
            redact_sql(
                "SELECT dblink(E'postgresql://u@h/db?pass%77ord=abc&application_name=O\\'Brien', 'SELECT 1')"
            ),
            "SELECT dblink(E'postgresql://u@h/db?pass%77ord=[REDACTED]&application_name=O\\'Brien', 'SELECT 1')"
        );
    }

    #[test]
    fn a_role_password_in_nested_sql_inside_an_e_literal_is_redacted() {
        assert_eq!(
            redact_sql("SELECT dblink_exec('c', E'ALTER ROLE r PASSWORD ''synthetic-pw''')"),
            "SELECT dblink_exec('c', E'[REDACTED]')"
        );
    }

    #[test]
    fn a_backslash_escaped_role_password_in_an_e_literal_is_redacted() {
        assert_eq!(
            redact_sql("SELECT dblink_exec('c', E'ALTER ROLE r PASSWORD \\'synthetic-pw\\'')"),
            "SELECT dblink_exec('c', E'[REDACTED]')"
        );
    }

    #[test]
    fn a_uri_password_with_a_space_in_a_dollar_quoted_string_is_redacted_whole() {
        let cases = [
            (
                "SELECT dblink($$postgresql://u@h/db?pass%77ord=ab synthetic-tail$$, 'SELECT 1')",
                "SELECT dblink($$postgresql://u@h/db?pass%77ord=[REDACTED]$$, 'SELECT 1')",
            ),
            (
                "SELECT dblink($tag$postgresql://u@h/db?pass%77ord=ab\u{a0}synthetic-tail$tag$, 'SELECT 1')",
                "SELECT dblink($tag$postgresql://u@h/db?pass%77ord=[REDACTED]$tag$, 'SELECT 1')",
            ),
        ];
        for (sql, expected) in cases {
            assert_eq!(redact_sql(sql), expected, "input: {sql}");
        }
    }

    #[test]
    fn a_uri_password_in_a_prefixed_sql_literal_is_redacted_and_the_closing_quote_kept() {
        let cases = [
            (
                "SELECT dblink(N'postgresql://u@h/db?pass%77ord=abc,synthetic-tail', 'SELECT 1'); SELECT 2",
                "SELECT dblink(N'postgresql://u@h/db?pass%77ord=[REDACTED]', 'SELECT 1'); SELECT 2",
            ),
            (
                "SELECT dblink(E'postgresql://u@h/db?pass%77ord=abc,synthetic-tail', 'SELECT 1'); SELECT 2",
                "SELECT dblink(E'postgresql://u@h/db?pass%77ord=[REDACTED]', 'SELECT 1'); SELECT 2",
            ),
        ];
        for (sql, expected) in cases {
            assert_eq!(redact_sql(sql), expected, "input: {sql}");
        }
    }

    #[test]
    fn a_uri_password_inside_a_sql_literal_is_redacted_whole_and_the_statement_kept() {
        let cases = [
            (
                "SELECT dblink('postgresql://u@h/db?password=abc,synthetic-tail', 'SELECT 1') AS x; SELECT 2",
                "SELECT dblink('postgresql://u@h/db?password=[REDACTED]', 'SELECT 1') AS x; SELECT 2",
            ),
            (
                "SELECT dblink('postgresql://u@h/db?password=abc;synthetic-tail', 'SELECT 1') AS x; SELECT 2",
                "SELECT dblink('postgresql://u@h/db?password=[REDACTED]', 'SELECT 1') AS x; SELECT 2",
            ),
            (
                "SELECT dblink('postgresql://u@h/db?password=abc)synthetic-tail', 'SELECT 1') AS x; SELECT 2",
                "SELECT dblink('postgresql://u@h/db?password=[REDACTED]', 'SELECT 1') AS x; SELECT 2",
            ),
            (
                "SELECT dblink('postgresql://u@h/db?password=abc\"synthetic-tail', 'SELECT 1') AS x; SELECT 2",
                "SELECT dblink('postgresql://u@h/db?password=[REDACTED]', 'SELECT 1') AS x; SELECT 2",
            ),
            (
                "SELECT dblink('postgresql://u@h/db?password=abc''synthetic-tail', 'SELECT 1') AS x; SELECT 2",
                "SELECT dblink('postgresql://u@h/db?password=[REDACTED]', 'SELECT 1') AS x; SELECT 2",
            ),
            (
                "SELECT dblink('postgresql://u@h/db?password=abc#synthetic-tail', 'SELECT 1') AS x; SELECT 2",
                "SELECT dblink('postgresql://u@h/db?password=[REDACTED]', 'SELECT 1') AS x; SELECT 2",
            ),
            (
                "SELECT dblink('postgresql://u@h/db?password=abc synthetic-tail', 'SELECT 1') AS x; SELECT 2",
                "SELECT dblink('postgresql://u@h/db?password=[REDACTED]', 'SELECT 1') AS x; SELECT 2",
            ),
            (
                "SELECT dblink('postgresql://u@h/db?pass%77ord=abc,synthetic-tail', 'SELECT 1') AS x; SELECT 2",
                "SELECT dblink('postgresql://u@h/db?pass%77ord=[REDACTED]', 'SELECT 1') AS x; SELECT 2",
            ),
            (
                "SELECT dblink('postgresql://u@h/db?pass%77ord=abc;synthetic-tail', 'SELECT 1') AS x; SELECT 2",
                "SELECT dblink('postgresql://u@h/db?pass%77ord=[REDACTED]', 'SELECT 1') AS x; SELECT 2",
            ),
            (
                "SELECT dblink('postgresql://u@h/db?pass%77ord=abc)synthetic-tail', 'SELECT 1') AS x; SELECT 2",
                "SELECT dblink('postgresql://u@h/db?pass%77ord=[REDACTED]', 'SELECT 1') AS x; SELECT 2",
            ),
            (
                "SELECT dblink('postgresql://u@h/db?pass%77ord=abc\"synthetic-tail', 'SELECT 1') AS x; SELECT 2",
                "SELECT dblink('postgresql://u@h/db?pass%77ord=[REDACTED]', 'SELECT 1') AS x; SELECT 2",
            ),
            (
                "SELECT dblink('postgresql://u@h/db?pass%77ord=abc''synthetic-tail', 'SELECT 1') AS x; SELECT 2",
                "SELECT dblink('postgresql://u@h/db?pass%77ord=[REDACTED]', 'SELECT 1') AS x; SELECT 2",
            ),
            (
                "SELECT dblink('postgresql://u@h/db?pass%77ord=abc#synthetic-tail', 'SELECT 1') AS x; SELECT 2",
                "SELECT dblink('postgresql://u@h/db?pass%77ord=[REDACTED]', 'SELECT 1') AS x; SELECT 2",
            ),
            (
                "SELECT dblink('postgresql://u@h/db?pass%77ord=abc synthetic-tail', 'SELECT 1') AS x; SELECT 2",
                "SELECT dblink('postgresql://u@h/db?pass%77ord=[REDACTED]', 'SELECT 1') AS x; SELECT 2",
            ),
        ];
        for (sql, expected) in cases {
            assert_eq!(redact_sql(sql), expected, "input: {sql}");
        }
    }

    #[test]
    fn a_non_ascii_character_after_password_in_a_literal_does_not_panic() {
        assert_eq!(
            redact_sql("SELECT 'Forgot your password? Réinitialisez-le'"),
            "SELECT 'Forgot your password? Réinitialisez-le'"
        );
        assert_eq!(
            redact_sql("SELECT 'password — em dash'"),
            "SELECT 'password — em dash'"
        );
        assert_eq!(
            redact_sql("ALTER ROLE alice PASSWORD E'a\\é'"),
            "ALTER ROLE alice PASSWORD '[REDACTED]'"
        );
        assert_eq!(
            redact_sql("SELECT dblink_connect('c', 'host=h password=a\\é dbname=d')"),
            "SELECT dblink_connect('c', 'host=h password=[REDACTED] dbname=d')"
        );
    }

    #[test]
    fn a_line_comment_ended_by_a_carriage_return_still_redacts_the_following_password() {
        let redacted = redact_sql("ALTER ROLE CURRENT_USER PASSWORD -- note\r'synthetic-pw-cr'");
        assert!(!redacted.contains("synthetic-pw-cr"), "{redacted}");
        assert!(redacted.contains("[REDACTED]"), "{redacted}");
    }

    #[test]
    fn a_vertical_tab_between_password_and_the_literal_is_redacted() {
        let redacted = redact_sql("ALTER ROLE CURRENT_USER PASSWORD\x0b'synthetic-pw-vt'");
        assert!(!redacted.contains("synthetic-pw-vt"), "{redacted}");
        assert!(redacted.contains("[REDACTED]"), "{redacted}");
    }

    #[test]
    fn deeply_nested_dollar_quoted_blocks_fail_closed() {
        let sql = "DO $a$ BEGIN EXECUTE $b$ DO $c$ BEGIN EXECUTE $d$ \
                   DO $e$ BEGIN ALTER ROLE CURRENT_USER PASSWORD 'synthetic-pw-deep'; END $e$ \
                   $d$; END $c$ $b$; END $a$";
        let redacted = redact_sql(sql);
        assert!(!redacted.contains("synthetic-pw-deep"), "{redacted}");
        assert!(redacted.contains("[REDACTED]"), "{redacted}");
    }

    #[test]
    fn conninfo_passwords_with_newlines_around_equals_are_redacted() {
        let after_eq = redact_sql(
            "SELECT dblink_connect('c', 'host=localhost user=u password=\n  synthetic-pw-nl1')",
        );
        assert!(!after_eq.contains("synthetic-pw-nl1"), "{after_eq}");
        assert!(after_eq.contains("[REDACTED]"), "{after_eq}");

        let before_eq = redact_sql(
            "SELECT dblink_connect('c', 'host=localhost user=u password\n = synthetic-pw-nl2')",
        );
        assert!(!before_eq.contains("synthetic-pw-nl2"), "{before_eq}");
        assert!(before_eq.contains("[REDACTED]"), "{before_eq}");
    }

    #[test]
    fn a_role_password_template_split_across_concatenated_literals_is_redacted() {
        let sql = "DO $$ BEGIN EXECUTE 'ALTER ROLE ' || quote_ident(current_user) \
                   || ' PASSWORD ' || quote_literal('synthetic-pw-split'); END $$";
        let redacted = redact_sql(sql);
        assert!(!redacted.contains("synthetic-pw-split"), "{redacted}");
        assert!(redacted.contains("[REDACTED]"), "{redacted}");
    }

    #[test]
    fn a_password_key_or_uri_spelled_with_e_literal_escapes_masks_the_literal() {
        let cases = [
            (
                "SELECT dblink(E'postgresql://u@h/db?pass\\x77ord=synthetic-pw', 'SELECT 1')",
                "SELECT dblink(E'[REDACTED]', 'SELECT 1')",
            ),
            (
                "SELECT dblink(E'host=h pass\\x77ord=synthetic-pw', 'SELECT 1')",
                "SELECT dblink(E'[REDACTED]', 'SELECT 1')",
            ),
            (
                "SELECT dblink(E'postgresql\\x3a//u:synthetic-pw@h', 'SELECT 1')",
                "SELECT dblink(E'[REDACTED]', 'SELECT 1')",
            ),
            (
                "SELECT dblink(E'host=h pass\\167ord=synthetic-pw', 'SELECT 1')",
                "SELECT dblink(E'[REDACTED]', 'SELECT 1')",
            ),
            (
                "SELECT dblink(e'host=h pass\\u0077ord=synthetic-pw', 'SELECT 1')",
                "SELECT dblink(e'[REDACTED]', 'SELECT 1')",
            ),
            (
                "SELECT dblink(E'host=h pass\\U00000077ord=synthetic-pw', 'SELECT 1')",
                "SELECT dblink(E'[REDACTED]', 'SELECT 1')",
            ),
            (
                "SELECT dblink(E'host=h p\\assword=synthetic-pw', 'SELECT 1')",
                "SELECT dblink(E'[REDACTED]', 'SELECT 1')",
            ),
        ];
        for (sql, expected) in cases {
            assert_eq!(redact_sql(sql), expected, "input: {sql}");
        }
    }

    #[test]
    fn a_password_key_or_uri_spelled_with_unicode_escapes_masks_the_literal() {
        let cases = [
            (
                "SELECT dblink(U&'host=h pass\\0077ord=synthetic-pw', 'SELECT 1')",
                "SELECT dblink(U&'[REDACTED]', 'SELECT 1')",
            ),
            (
                "SELECT dblink(u&'postgresql\\003A//u:synthetic-pw@h', 'SELECT 1')",
                "SELECT dblink(u&'[REDACTED]', 'SELECT 1')",
            ),
            (
                "SELECT dblink(U&'postgresql://u@h/db?pass\\+000077ord=synthetic-pw', 'SELECT 1')",
                "SELECT dblink(U&'[REDACTED]', 'SELECT 1')",
            ),
            (
                "SELECT dblink(U&'host=h pass!0077ord=synthetic-pw' UESCAPE '!', 'SELECT 1')",
                "SELECT dblink(U&'[REDACTED]' UESCAPE '!', 'SELECT 1')",
            ),
            (
                "SELECT dblink(U&'host=h pass!0077ord=synthetic-pw' /* c */ uescape\n'!', 'SELECT 1')",
                "SELECT dblink(U&'[REDACTED]' /* c */ uescape\n'!', 'SELECT 1')",
            ),
        ];
        for (sql, expected) in cases {
            assert_eq!(redact_sql(sql), expected, "input: {sql}");
        }
    }

    #[test]
    fn a_unicode_literal_without_a_secret_logs_exactly_as_written() {
        let sql = "SELECT U&'d\\0061t\\+000061 \\\\ it''s', U&'plain' UESCAPE '!'";
        assert_eq!(redact_sql(sql), sql);
    }

    #[test]
    fn a_plain_literal_read_with_backslash_escapes_masks_a_hidden_password_key() {
        assert_eq!(
            redact_sql("SELECT dblink('host=h pass\\x77ord=synthetic-pw', 'SELECT 1')"),
            "SELECT dblink('[REDACTED]', 'SELECT 1')"
        );
    }

    #[test]
    fn a_role_password_template_with_an_escaped_password_word_is_redacted() {
        let sql = "DO $$ BEGIN EXECUTE 'ALTER ROLE ' || quote_ident(current_user) \
                   || E' PASS\\x57ORD ' || quote_literal('synthetic-pw-split'); END $$";
        let redacted = redact_sql(sql);
        assert!(!redacted.contains("synthetic-pw-split"), "{redacted}");
    }

    #[test]
    fn e_literal_bodies_decode_to_what_postgresql_17_returns() {
        // Each expected value is PostgreSQL 17.12's result for `SELECT E'<body>'`; `None` is an error.
        let cases: [(&str, Option<&str>); 28] = [
            ("\\b\\f\\n\\r\\t", Some("\u{8}\u{c}\n\r\t")),
            ("\\101", Some("A")),
            ("\\18", Some("\u{1}8")),
            ("\\777", None),
            ("\\x41", Some("A")),
            ("\\x4g", Some("\u{4}g")),
            ("\\xg", Some("xg")),
            ("\\u00e9", Some("é")),
            ("\\U0001F600", Some("\u{1F600}")),
            ("\\uD83D\\uDE00", Some("\u{1F600}")),
            ("\\uD83Dx", None),
            ("\\uDE00", None),
            ("\\u12x", None),
            ("a\\0b", None),
            ("a\\x00b", None),
            ("\\303\\251", Some("é")),
            ("\\xc3\\xa9", Some("é")),
            ("\\xff", None),
            ("\\q", Some("q")),
            ("\\\\\\'''", Some("\\''")),
            ("\\é", Some("é")),
            ("\\u0000", None),
            ("\\U00110000", None),
            ("pass\\x77ord", Some("password")),
            ("\\1234", Some("S4")),
            ("\\uD83D\\u0041", None),
            ("\\uD83D\\101", None),
            ("plain", Some("plain")),
        ];
        for (body, expected) in cases {
            assert_eq!(
                decode_escape_pieces(&[body]).as_deref(),
                expected,
                "body: {body}"
            );
        }
    }

    #[test]
    fn unicode_literal_bodies_decode_to_what_postgresql_17_returns() {
        // Each expected value is PostgreSQL 17.12's result for `SELECT U&'<body>'`; `None` is an error.
        let cases: [(&str, Option<&str>); 10] = [
            ("\\0041", Some("A")),
            ("\\+01F600", Some("\u{1F600}")),
            ("\\D83D\\DE00", Some("\u{1F600}")),
            ("\\\\''", Some("\\'")),
            ("\\x41", None),
            ("\\004x", None),
            ("\\D83Dx", None),
            ("\\0000", None),
            ("pass\\0077ord", Some("password")),
            ("\\+110000", None),
        ];
        for (body, expected) in cases {
            assert_eq!(
                decode_unicode_string(body).as_deref(),
                expected,
                "body: {body}"
            );
        }
    }

    #[test]
    fn a_password_whose_escaped_space_only_decoding_reveals_masks_the_literal() {
        let cases = [
            (
                "SELECT dblink(E'host=h password=ab\\\\ synthetic-tail', 'SELECT 1')",
                "SELECT dblink(E'[REDACTED]', 'SELECT 1')",
            ),
            (
                "SELECT dblink('host=h password=ab\\\\ synthetic-tail', 'SELECT 1')",
                "SELECT dblink('[REDACTED]', 'SELECT 1')",
            ),
            (
                "SELECT dblink(E'host=h password=synthetic-head\\x5c synthetic-tail', 'SELECT 1')",
                "SELECT dblink(E'[REDACTED]', 'SELECT 1')",
            ),
            (
                "SELECT dblink(E'host=h password=\\x27synthetic-head synthetic-tail\\x27', 'SELECT 1')",
                "SELECT dblink(E'[REDACTED]', 'SELECT 1')",
            ),
            (
                "SELECT dblink(U&'host=h password=synthetic-head\\005c synthetic-tail', 'SELECT 1')",
                "SELECT dblink(U&'[REDACTED]', 'SELECT 1')",
            ),
            (
                "SELECT E'host=h password=synthetic-head\\xff'",
                "SELECT E'[REDACTED]'",
            ),
        ];
        for (sql, expected) in cases {
            assert_eq!(redact_sql(sql), expected, "input: {sql}");
        }
    }

    #[test]
    fn an_e_literal_that_postgresql_would_reject_is_masked_whole() {
        let cases = [
            "SELECT E'\\xff synthetic-bad-utf8'",
            "SELECT E'\\0 synthetic-nul'",
            "SELECT E'\\uD800 synthetic-lone-surrogate'",
            "SELECT E'\\u00 synthetic-short-unicode'",
        ];
        for sql in cases {
            assert_eq!(redact_sql(sql), "SELECT E'[REDACTED]'", "input: {sql}");
        }
    }

    #[test]
    fn an_e_literal_without_a_secret_logs_exactly_as_written() {
        let sql = "SELECT E'tab\\there O\\'Brien \\x41\\101\\u00e9 caf\\303\\251'";
        assert_eq!(redact_sql(sql), sql);
    }

    #[test]
    fn a_password_split_across_newline_continued_literals_masks_every_piece() {
        let cases = [
            (
                "SELECT dblink('postgresql://u@h/db?pass%77ord=abc,'\n'synthetic-tail', 'SELECT 1')",
                "SELECT dblink('[REDACTED]', 'SELECT 1')",
            ),
            (
                "SELECT dblink('host=h pass'\n  'word=synthetic-pw', 'SELECT 1')",
                "SELECT dblink('[REDACTED]', 'SELECT 1')",
            ),
            (
                "SELECT dblink('postgresql://u:'  -- note\n'synthetic-pw@h/db', 'SELECT 1')",
                "SELECT dblink('[REDACTED]', 'SELECT 1')",
            ),
            (
                "SELECT dblink(E'host=h pass'\n'\\x77ord=synthetic-pw', 'SELECT 1')",
                "SELECT dblink(E'[REDACTED]', 'SELECT 1')",
            ),
            (
                "SELECT dblink(U&'host=h pass'\n'\\0077ord=synthetic-pw', 'SELECT 1')",
                "SELECT dblink(U&'[REDACTED]', 'SELECT 1')",
            ),
        ];
        for (sql, expected) in cases {
            assert_eq!(redact_sql(sql), expected, "input: {sql}");
        }
    }

    #[test]
    fn continued_literals_without_a_secret_or_without_a_newline_log_as_written() {
        let cases = ["SELECT 'abc'\n'def', 'x'", "SELECT 'host=h pass' 'word'"];
        for sql in cases {
            assert_eq!(redact_sql(sql), sql, "input: {sql}");
        }
    }

    #[test]
    fn a_userinfo_password_with_whitespace_is_redacted_up_to_the_at_sign() {
        let cases = [
            (
                "postgresql://u:abc synthetic-tail@h/db",
                "postgresql://u:[REDACTED]@h/db",
            ),
            (
                "postgresql://u:abc\u{a0}synthetic-tail@h/db",
                "postgresql://u:[REDACTED]@h/db",
            ),
            (
                "postgresql://u:abc\tsynthetic-tail?x@h/db?sslmode=require",
                "postgresql://u:[REDACTED]@h/db?sslmode=require",
            ),
        ];
        for (uri, expected) in cases {
            assert_eq!(redact_uri_passwords(uri), expected, "input: {uri}");
        }
    }

    #[test]
    fn a_userinfo_password_with_whitespace_in_a_sql_literal_is_redacted() {
        let cases = [
            (
                "SELECT dblink('postgresql://u:abc synthetic-tail@h/db', 'SELECT 1')",
                "SELECT dblink('postgresql://u:[REDACTED]@h/db', 'SELECT 1')",
            ),
            (
                "SELECT dblink('postgresql://u:abc\u{a0}synthetic-tail@h/db', 'SELECT 1')",
                "SELECT dblink('postgresql://u:[REDACTED]@h/db', 'SELECT 1')",
            ),
        ];
        for (sql, expected) in cases {
            assert_eq!(redact_sql(sql), expected, "input: {sql}");
        }
    }

    #[test]
    fn text_after_a_pathless_uri_with_a_port_is_redacted_up_to_a_later_at_sign() {
        assert_eq!(
            redact_uri_passwords("see postgresql://h:5432 then mail a@b.example"),
            "see postgresql://h:[REDACTED]@b.example"
        );
    }

    #[test]
    fn an_escape_is_decoded_within_its_own_continued_piece() {
        assert_eq!(
            redact_sql("SELECT dblink(E'postgresql:/\\57'\n'0user:synthetic-pw@h/db', 'SELECT 1')"),
            "SELECT dblink(E'[REDACTED]', 'SELECT 1')"
        );
    }

    #[test]
    fn continued_e_literals_spelling_one_character_log_as_written() {
        let sql = "SELECT E'\\xc3'\n'\\xa9', 'x'";
        assert_eq!(redact_sql(sql), sql);
    }

    #[test]
    fn a_surrogate_pair_split_across_continued_e_literals_is_masked() {
        assert_eq!(
            redact_sql("SELECT E'\\uD83D'\n'\\uDE00 synthetic-split'"),
            "SELECT E'[REDACTED]'"
        );
    }

    #[test]
    fn a_unicode_literal_whose_uescape_character_is_absent_logs_as_written() {
        let cases = [
            "SELECT U&'C:\\notes' UESCAPE '!'",
            "SELECT U&'plain' UESCAPE E'\\x21'",
        ];
        for sql in cases {
            assert_eq!(redact_sql(sql), sql, "input: {sql}");
        }
    }

    #[test]
    fn a_uescape_character_given_as_an_e_literal_still_masks_an_escaped_password() {
        assert_eq!(
            redact_sql("SELECT dblink(U&'host=h pass!0077ord=synthetic-pw' UESCAPE E'\\x21', 'x')"),
            "SELECT dblink(U&'[REDACTED]' UESCAPE E'\\x21', 'x')"
        );
    }

    #[test]
    fn a_uescape_clause_cut_off_at_the_end_of_the_text_masks_the_literal() {
        let cases = [
            (
                "SELECT U&'d!0061t' UESCAPE",
                "SELECT U&'[REDACTED]' UESCAPE",
            ),
            (
                "SELECT U&'d!0061t' UESCAPE ",
                "SELECT U&'[REDACTED]' UESCAPE ",
            ),
        ];
        for (sql, expected) in cases {
            assert_eq!(redact_sql(sql), expected, "input: {sql}");
        }
    }

    #[test]
    fn a_userinfo_reading_that_crosses_into_a_password_field_redacts_to_the_end() {
        let cases = [
            (
                "application_name=x://u:a password=synthetic-head@synthetic-tail",
                "application_name=x://u:[REDACTED]",
            ),
            (
                "postgresql://u:a b --password synthetic-head@synthetic-tail/db",
                "postgresql://u:[REDACTED]",
            ),
        ];
        for (text, expected) in cases {
            assert_eq!(redact_uri_passwords(text), expected, "input: {text}");
        }
        assert_eq!(
            redact_sql(
                "SELECT dblink('application_name=x://u:a password=synthetic-head@synthetic-tail', 'SELECT 1')"
            ),
            "SELECT dblink('application_name=x://u:[REDACTED]', 'SELECT 1')"
        );
    }

    #[test]
    fn a_userinfo_reading_that_crosses_a_closing_quote_into_a_password_field_redacts_to_the_end() {
        let cases = [
            (
                "application_name='x://u:a'password=synthetic-head@synthetic-tail",
                "application_name='x://u:[REDACTED]",
            ),
            (
                "application_name='x://u:a' password=synthetic-head@synthetic-tail",
                "application_name='x://u:[REDACTED]",
            ),
        ];
        for (text, expected) in cases {
            assert_eq!(redact_uri_passwords(text), expected, "input: {text}");
        }
        let sql_cases = [
            (
                "SELECT dblink('application_name=''x://u:a''password=synthetic-head@synthetic-tail', 'SELECT 1')",
                "SELECT dblink('application_name=''x://u:[REDACTED]', 'SELECT 1')",
            ),
            (
                "SELECT dblink('application_name=''x://u:a'' password=synthetic-head@synthetic-tail', 'SELECT 1')",
                "SELECT dblink('application_name=''x://u:[REDACTED]', 'SELECT 1')",
            ),
        ];
        for (sql, expected) in sql_cases {
            assert_eq!(redact_sql(sql), expected, "input: {sql}");
        }
    }

    #[test]
    fn a_role_password_template_spelled_with_a_uescape_character_is_redacted() {
        let cases = [
            "DO $$ BEGIN EXECUTE U&'ALTER ROLE x PASS!0057ORD ' UESCAPE '!' \
             || quote_literal('synthetic-template'); END $$",
            "DO $$ BEGIN EXECUTE U&'!0041LTER ROLE x PASSWORD ' UESCAPE '!' \
             || quote_literal('synthetic-template'); END $$",
        ];
        for sql in cases {
            let redacted = redact_sql(sql);
            assert!(!redacted.contains("synthetic-template"), "{redacted}");
        }
    }

    #[test]
    fn an_escaped_space_before_a_password_field_in_a_uri_masks_the_literal() {
        assert_eq!(
            redact_sql(
                "SELECT dblink(E'application_name=x://u:a\\x20pass\\x77ord=synthetic-head@synthetic-tail', 'SELECT 1')"
            ),
            "SELECT dblink(E'[REDACTED]', 'SELECT 1')"
        );
    }

    #[test]
    fn an_explicit_backslash_uescape_named_in_the_body_masks_the_literal() {
        assert_eq!(
            redact_sql("SELECT U&'d\\0061ta' UESCAPE '\\'"),
            "SELECT U&'[REDACTED]' UESCAPE '\\'"
        );
    }

    #[test]
    fn an_unterminated_e_literal_spelling_a_password_key_is_masked() {
        assert_eq!(
            redact_sql("SELECT E'host=h pass\\x77ord=synthetic-tail"),
            "SELECT E'[REDACTED]'"
        );
    }
}
