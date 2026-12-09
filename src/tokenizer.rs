//! Borrowed lexical primitives for adblock filter rules.
//!
//! Tokens and source lines retain slices of the original input. All spans use
//! half-open UTF-8 byte offsets.

use std::iter::FusedIterator;

use crate::nodes::SourceSpan;

/// The lexical category assigned to a [`Token`].
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum TokenKind {
    /// End of input.
    Eof,
    /// One or more spaces or horizontal tabs.
    Whitespace,
    /// A CRLF, LF, CR, or formfeed token.
    LineBreak,
    /// A backslash and the UTF-8 character following it.
    Escaped,
    /// ASCII letters, digits, hyphens, and underscores.
    Ident,
    /// A blocking cosmetic-rule separator.
    CosmeticSeparator,
    /// An allowlist cosmetic-rule separator.
    AllowlistCosmeticSeparator,
    /// Untokenized content after a cosmetic-rule separator.
    RawContent,
    /// `=`.
    EqualsSign,
    /// `/`.
    Slash,
    /// `$`.
    DollarSign,
    /// `,`.
    Comma,
    /// `(`.
    OpenParen,
    /// `)`.
    CloseParen,
    /// `{`.
    OpenBrace,
    /// `}`.
    CloseBrace,
    /// `[`.
    OpenSquare,
    /// `]`.
    CloseSquare,
    /// `|`.
    Pipe,
    /// `@`.
    AtSign,
    /// `*`.
    Asterisk,
    /// `'`.
    Apostrophe,
    /// `"`.
    Quote,
    /// `` ` ``.
    Backtick,
    /// `!`.
    ExclamationMark,
    /// `#`.
    HashMark,
    /// `+`.
    PlusSign,
    /// `&`.
    AndSign,
    /// `~`.
    Tilde,
    /// `^`.
    Caret,
    /// `.`.
    Dot,
    /// `;`.
    Semicolon,
    /// Any otherwise unrecognized UTF-8 character.
    Symbol,
}

/// A borrowed token and its half-open byte span in the tokenizer input.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct Token<'a> {
    /// The lexical category.
    pub kind: TokenKind,
    /// The exact slice represented by this token.
    pub lexeme: &'a str,
    /// The token's range in UTF-8 bytes.
    pub span: SourceSpan,
}

/// A borrowed tokenizer with AGTree-compatible cosmetic separator behavior.
#[derive(Clone, Debug)]
pub struct Tokenizer<'a> {
    input: &'a str,
    offset: usize,
    cosmetic_rule: bool,
    pending_raw_content: bool,
    eof_emitted: bool,
}

impl<'a> Tokenizer<'a> {
    fn token(&self, kind: TokenKind, start: usize, end: usize) -> Token<'a> {
        Token {
            kind,
            lexeme: &self.input[start..end],
            span: SourceSpan::new(start, end).expect("tokenizer offsets are ordered"),
        }
    }

    fn next_char(&self) -> char {
        self.input[self.offset..]
            .chars()
            .next()
            .expect("tokenization only reads before end of input")
    }

    fn emit_raw_content(&mut self) -> Token<'a> {
        let start = self.offset;
        let rest = &self.input[start..];
        let length = rest
            .bytes()
            .position(is_token_line_break)
            .unwrap_or(rest.len());
        self.offset += length;
        self.pending_raw_content = false;
        self.token(TokenKind::RawContent, start, self.offset)
    }

    fn separator_at(&self) -> Option<(TokenKind, usize, bool)> {
        let rest = &self.input.as_bytes()[self.offset..];
        let preceded_by_space = self
            .offset
            .checked_sub(1)
            .is_some_and(|index| self.input.as_bytes()[index] == b' ');
        const SEPARATORS: &[(&[u8], TokenKind)] = &[
            (b"#@$?#", TokenKind::AllowlistCosmeticSeparator),
            (b"#@$#", TokenKind::AllowlistCosmeticSeparator),
            (b"#@?#", TokenKind::AllowlistCosmeticSeparator),
            (b"#@%#", TokenKind::AllowlistCosmeticSeparator),
            (b"#$?#", TokenKind::CosmeticSeparator),
            (b"#@#", TokenKind::AllowlistCosmeticSeparator),
            (b"#?#", TokenKind::CosmeticSeparator),
            (b"#%#", TokenKind::CosmeticSeparator),
            (b"#$#", TokenKind::CosmeticSeparator),
            (b"##", TokenKind::CosmeticSeparator),
            (b"$@$", TokenKind::AllowlistCosmeticSeparator),
            (b"$$", TokenKind::CosmeticSeparator),
        ];

        SEPARATORS
            .iter()
            .find(|(lexeme, _)| rest.starts_with(lexeme))
            .filter(|(lexeme, _)| !preceded_by_space || (*lexeme != b"##" && *lexeme != b"#@#"))
            .map(|(lexeme, kind)| {
                let tokenize_content = *lexeme == b"#%#" || *lexeme == b"#@%#";
                (*kind, lexeme.len(), tokenize_content)
            })
    }
}

impl<'a> Iterator for Tokenizer<'a> {
    type Item = Token<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.pending_raw_content {
            return Some(self.emit_raw_content());
        }

        if self.offset == self.input.len() {
            if self.eof_emitted {
                return None;
            }
            self.eof_emitted = true;
            return Some(self.token(TokenKind::Eof, self.offset, self.offset));
        }

        let start = self.offset;
        let first = self.input.as_bytes()[start];

        if matches!(first, b' ' | b'\t') {
            self.offset += 1;
            while matches!(self.input.as_bytes().get(self.offset), Some(b' ' | b'\t')) {
                self.offset += 1;
            }
            return Some(self.token(TokenKind::Whitespace, start, self.offset));
        }

        if first == b'\r' {
            self.cosmetic_rule = false;
            self.offset += 1;
            if self.input.as_bytes().get(self.offset) == Some(&b'\n') {
                self.offset += 1;
            }
            return Some(self.token(TokenKind::LineBreak, start, self.offset));
        }
        if matches!(first, b'\n' | b'\x0c') {
            self.cosmetic_rule = false;
            self.offset += 1;
            return Some(self.token(TokenKind::LineBreak, start, self.offset));
        }

        if first == b'\\' {
            let next_length = self.input[start + 1..]
                .chars()
                .next()
                .map_or(0, char::len_utf8);
            self.offset += 1 + next_length;
            return Some(self.token(TokenKind::Escaped, start, self.offset));
        }

        if !self.cosmetic_rule
            && matches!(first, b'#' | b'$')
            && let Some((kind, length, tokenize_content)) = self.separator_at()
        {
            self.offset += length;
            if tokenize_content {
                self.cosmetic_rule = true;
            } else {
                self.pending_raw_content = true;
            }
            return Some(self.token(kind, start, self.offset));
        }

        if first.is_ascii_alphanumeric() || matches!(first, b'-' | b'_') {
            self.offset += 1;
            while self
                .input
                .as_bytes()
                .get(self.offset)
                .is_some_and(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
            {
                self.offset += 1;
            }
            return Some(self.token(TokenKind::Ident, start, self.offset));
        }

        let kind = match first {
            b'=' => TokenKind::EqualsSign,
            b'/' => TokenKind::Slash,
            b'$' => TokenKind::DollarSign,
            b',' => TokenKind::Comma,
            b'(' => TokenKind::OpenParen,
            b')' => TokenKind::CloseParen,
            b'{' => TokenKind::OpenBrace,
            b'}' => TokenKind::CloseBrace,
            b'[' => TokenKind::OpenSquare,
            b']' => TokenKind::CloseSquare,
            b'|' => TokenKind::Pipe,
            b'@' => TokenKind::AtSign,
            b'*' => TokenKind::Asterisk,
            b'\'' => TokenKind::Apostrophe,
            b'"' => TokenKind::Quote,
            b'`' => TokenKind::Backtick,
            b'!' => TokenKind::ExclamationMark,
            b'+' => TokenKind::PlusSign,
            b'&' => TokenKind::AndSign,
            b'~' => TokenKind::Tilde,
            b'^' => TokenKind::Caret,
            b'.' => TokenKind::Dot,
            b';' => TokenKind::Semicolon,
            b'#' if self.cosmetic_rule => TokenKind::HashMark,
            _ => {
                self.offset += self.next_char().len_utf8();
                return Some(self.token(TokenKind::Symbol, start, self.offset));
            }
        };
        self.offset += 1;
        Some(self.token(kind, start, self.offset))
    }
}

impl FusedIterator for Tokenizer<'_> {}

const fn is_token_line_break(byte: u8) -> bool {
    matches!(byte, b'\r' | b'\n' | b'\x0c')
}

/// Tokenizes `input` into borrowed tokens.
///
/// The iterator emits one [`TokenKind::Eof`] token at the input's UTF-8 byte
/// length, including for empty input.
#[must_use]
pub const fn tokenize(input: &str) -> Tokenizer<'_> {
    Tokenizer {
        input,
        offset: 0,
        cosmetic_rule: false,
        pending_raw_content: false,
        eof_emitted: false,
    }
}

/// A filter-list line ending recognized by [`Lines`].
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum LineEnding {
    /// Carriage return followed by line feed (`"\r\n"`).
    CrLf,
    /// Line feed (`"\n"`).
    Lf,
    /// Carriage return (`"\r"`).
    Cr,
}

impl LineEnding {
    /// Returns the exact lexical spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CrLf => "\r\n",
            Self::Lf => "\n",
            Self::Cr => "\r",
        }
    }
}

/// A borrowed filter-list line, excluding its line ending from `content`.
///
/// `span` includes the line ending when one is present. `content_span`
/// covers only the returned `content`.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct SourceLine<'a> {
    /// Text before the line ending.
    pub content: &'a str,
    /// The same text as `content`, named for callers that treat it as line text.
    pub text: &'a str,
    /// The complete line, including `ending` when present.
    pub lexeme: &'a str,
    /// The line ending that followed `content`.
    pub ending: Option<LineEnding>,
    /// The complete line range, including `ending`.
    pub span: SourceSpan,
    /// The content-only byte range.
    pub content_span: SourceSpan,
}

impl<'a> SourceLine<'a> {
    /// Returns the line text before its optional line ending.
    #[must_use]
    pub const fn text(self) -> &'a str {
        self.text
    }
}

/// An iterator over [`SourceLine`] values.
#[derive(Clone, Debug)]
pub struct Lines<'a> {
    input: &'a str,
    offset: usize,
    final_empty_pending: bool,
    finished: bool,
}

impl<'a> Lines<'a> {
    fn line(
        &self,
        start: usize,
        content_end: usize,
        end: usize,
        ending: Option<LineEnding>,
    ) -> SourceLine<'a> {
        SourceLine {
            content: &self.input[start..content_end],
            text: &self.input[start..content_end],
            lexeme: &self.input[start..end],
            ending,
            span: SourceSpan::new(start, end).expect("line offsets are ordered"),
            content_span: SourceSpan::new(start, content_end).expect("line offsets are ordered"),
        }
    }
}

impl FusedIterator for Lines<'_> {}

impl<'a> Iterator for Lines<'a> {
    type Item = SourceLine<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.finished {
            return None;
        }
        if self.offset == self.input.len() {
            self.finished = true;
            if self.final_empty_pending || self.input.is_empty() {
                return Some(self.line(self.offset, self.offset, self.offset, None));
            }
            return None;
        }

        let start = self.offset;
        let bytes = self.input.as_bytes();
        while self.offset < bytes.len() && !matches!(bytes[self.offset], b'\r' | b'\n') {
            self.offset += 1;
        }
        let content_end = self.offset;
        if self.offset == bytes.len() {
            self.finished = true;
            return Some(self.line(start, content_end, self.offset, None));
        }

        let ending = if bytes[self.offset] == b'\r' && bytes.get(self.offset + 1) == Some(&b'\n') {
            self.offset += 2;
            LineEnding::CrLf
        } else if bytes[self.offset] == b'\r' {
            self.offset += 1;
            LineEnding::Cr
        } else {
            self.offset += 1;
            LineEnding::Lf
        };
        self.final_empty_pending = self.offset == self.input.len();
        Some(self.line(start, content_end, self.offset, Some(ending)))
    }
}

/// Scans CRLF, LF, and CR boundaries while borrowing `input`.
///
/// As with `str::lines`, a final newline introduces no newline character in its
/// line. Unlike `str::lines`, the scanner retains that empty line as a value;
/// empty input likewise yields one empty line. Formfeed is content here.
#[must_use]
pub const fn lines(input: &str) -> Lines<'_> {
    Lines {
        input,
        offset: 0,
        final_empty_pending: false,
        finished: false,
    }
}
