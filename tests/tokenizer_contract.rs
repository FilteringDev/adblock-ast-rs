use adblock_ast::nodes::{QuoteKind, SourceSpan};
use adblock_ast::tokenizer::{self, LineEnding, Token, TokenKind};
use adblock_ast::utils::{
    escape_unescaped_occurrences, find_next_unescaped_byte, find_next_unquoted_unescaped_byte,
    find_next_unquoted_unescaped_non_regex_byte, find_previous_unescaped_byte,
    find_previous_unquoted_unescaped_byte, find_previous_unquoted_unescaped_non_regex_byte,
    is_escaped_at, is_line_break_byte, is_rule_whitespace, quote_kind, skip_rule_whitespace,
    split_by_unescaped_byte, split_by_unquoted_unescaped_byte,
    split_by_unquoted_unescaped_non_regex_byte, strip_matching_quotes, trim_rule_whitespace,
    unescape_single_escaped_occurrences,
};

fn token_data(input: &str) -> Vec<(TokenKind, &str, usize, usize)> {
    tokenizer::tokenize(input)
        .map(|token| {
            (
                token.kind,
                token.lexeme,
                token.span.start(),
                token.span.end(),
            )
        })
        .collect()
}

fn assert_send_sync<T: Send + Sync>() {}

#[test]
fn tokenizer_public_types_are_send_and_sync() {
    assert_send_sync::<Token<'static>>();
    assert_send_sync::<tokenizer::Tokenizer<'static>>();
    assert_send_sync::<tokenizer::SourceLine<'static>>();
    assert_send_sync::<tokenizer::Lines<'static>>();
}

#[test]
fn tokenizes_empty_input_with_one_exact_eof() {
    assert_eq!(token_data(""), [(TokenKind::Eof, "", 0, 0)]);

    let mut tokens = tokenizer::tokenize("");
    assert!(tokens.next().is_some());
    assert!(tokens.next().is_none());
}

#[test]
fn tokenizes_whitespace_and_all_tokenizer_line_breaks() {
    assert_eq!(
        token_data(" \t\r\n\n\r\u{c}"),
        [
            (TokenKind::Whitespace, " \t", 0, 2),
            (TokenKind::LineBreak, "\r\n", 2, 4),
            (TokenKind::LineBreak, "\n", 4, 5),
            (TokenKind::LineBreak, "\r", 5, 6),
            (TokenKind::LineBreak, "\u{c}", 6, 7),
            (TokenKind::Eof, "", 7, 7),
        ]
    );
}

#[test]
fn tokenizes_escaped_ascii_unicode_and_trailing_backslashes() {
    assert_eq!(
        token_data("\\n \\\\ \\😀 \\"),
        [
            (TokenKind::Escaped, "\\n", 0, 2),
            (TokenKind::Whitespace, " ", 2, 3),
            (TokenKind::Escaped, "\\\\", 3, 5),
            (TokenKind::Whitespace, " ", 5, 6),
            (TokenKind::Escaped, "\\😀", 6, 11),
            (TokenKind::Whitespace, " ", 11, 12),
            (TokenKind::Escaped, "\\", 12, 13),
            (TokenKind::Eof, "", 13, 13),
        ]
    );
}

#[test]
fn tokenizes_identifiers_and_utf8_symbols_by_character() {
    assert_eq!(
        token_data("abc A_B-123 é🙂"),
        [
            (TokenKind::Ident, "abc", 0, 3),
            (TokenKind::Whitespace, " ", 3, 4),
            (TokenKind::Ident, "A_B-123", 4, 11),
            (TokenKind::Whitespace, " ", 11, 12),
            (TokenKind::Symbol, "é", 12, 14),
            (TokenKind::Symbol, "🙂", 14, 18),
            (TokenKind::Eof, "", 18, 18),
        ]
    );
}

#[test]
fn tokenizes_cosmetic_separator_variants_and_raw_content() {
    let cases = [
        ("##div", TokenKind::CosmeticSeparator, 2),
        ("#?#div", TokenKind::CosmeticSeparator, 3),
        ("#$#div", TokenKind::CosmeticSeparator, 3),
        ("#$?#div", TokenKind::CosmeticSeparator, 4),
        ("#@#div", TokenKind::AllowlistCosmeticSeparator, 3),
        ("#@?#div", TokenKind::AllowlistCosmeticSeparator, 4),
        ("#@$#div", TokenKind::AllowlistCosmeticSeparator, 4),
        ("#@$?#div", TokenKind::AllowlistCosmeticSeparator, 5),
    ];

    for (input, kind, separator_length) in cases {
        let tokens = token_data(input);
        assert_eq!(
            tokens[0],
            (kind, &input[..separator_length], 0, separator_length)
        );
        assert_eq!(
            tokens[1],
            (
                TokenKind::RawContent,
                &input[separator_length..],
                separator_length,
                input.len()
            )
        );
        assert_eq!(tokens[2], (TokenKind::Eof, "", input.len(), input.len()));
    }
}

#[test]
fn emits_empty_raw_content_and_resets_at_line_breaks() {
    assert_eq!(
        token_data("a##\r\nb##"),
        [
            (TokenKind::Ident, "a", 0, 1),
            (TokenKind::CosmeticSeparator, "##", 1, 3),
            (TokenKind::RawContent, "", 3, 3),
            (TokenKind::LineBreak, "\r\n", 3, 5),
            (TokenKind::Ident, "b", 5, 6),
            (TokenKind::CosmeticSeparator, "##", 6, 8),
            (TokenKind::RawContent, "", 8, 8),
            (TokenKind::Eof, "", 8, 8),
        ]
    );
}

#[test]
fn does_not_recognize_space_prefixed_short_cosmetic_separators() {
    assert_eq!(
        token_data("a ##b"),
        [
            (TokenKind::Ident, "a", 0, 1),
            (TokenKind::Whitespace, " ", 1, 2),
            (TokenKind::Symbol, "#", 2, 3),
            (TokenKind::Symbol, "#", 3, 4),
            (TokenKind::Ident, "b", 4, 5),
            (TokenKind::Eof, "", 5, 5),
        ]
    );
    assert_eq!(
        token_data("a #@#b"),
        [
            (TokenKind::Ident, "a", 0, 1),
            (TokenKind::Whitespace, " ", 1, 2),
            (TokenKind::Symbol, "#", 2, 3),
            (TokenKind::AtSign, "@", 3, 4),
            (TokenKind::Symbol, "#", 4, 5),
            (TokenKind::Ident, "b", 5, 6),
            (TokenKind::Eof, "", 6, 6),
        ]
    );
}

#[test]
fn tokenizes_content_after_percent_cosmetic_separators() {
    for (separator, kind) in [
        ("#%#", TokenKind::CosmeticSeparator),
        ("#@%#", TokenKind::AllowlistCosmeticSeparator),
    ] {
        assert_eq!(
            token_data(&format!("{separator}div $##x\n##raw")),
            [
                (kind, separator, 0, separator.len()),
                (
                    TokenKind::Ident,
                    "div",
                    separator.len(),
                    separator.len() + 3
                ),
                (
                    TokenKind::Whitespace,
                    " ",
                    separator.len() + 3,
                    separator.len() + 4
                ),
                (
                    TokenKind::DollarSign,
                    "$",
                    separator.len() + 4,
                    separator.len() + 5
                ),
                (
                    TokenKind::HashMark,
                    "#",
                    separator.len() + 5,
                    separator.len() + 6
                ),
                (
                    TokenKind::HashMark,
                    "#",
                    separator.len() + 6,
                    separator.len() + 7
                ),
                (
                    TokenKind::Ident,
                    "x",
                    separator.len() + 7,
                    separator.len() + 8
                ),
                (
                    TokenKind::LineBreak,
                    "\n",
                    separator.len() + 8,
                    separator.len() + 9
                ),
                (
                    TokenKind::CosmeticSeparator,
                    "##",
                    separator.len() + 9,
                    separator.len() + 11
                ),
                (
                    TokenKind::RawContent,
                    "raw",
                    separator.len() + 11,
                    separator.len() + 14
                ),
                (
                    TokenKind::Eof,
                    "",
                    separator.len() + 14,
                    separator.len() + 14
                ),
            ]
        );
    }
}

#[test]
fn tokenizes_punctuation_exactly() {
    let input = "= / , ( ) { } [ ] | @ * ' \" ` ! # + & ~ ^ . ; %";
    let expected = [
        (TokenKind::EqualsSign, "="),
        (TokenKind::Slash, "/"),
        (TokenKind::Comma, ","),
        (TokenKind::OpenParen, "("),
        (TokenKind::CloseParen, ")"),
        (TokenKind::OpenBrace, "{"),
        (TokenKind::CloseBrace, "}"),
        (TokenKind::OpenSquare, "["),
        (TokenKind::CloseSquare, "]"),
        (TokenKind::Pipe, "|"),
        (TokenKind::AtSign, "@"),
        (TokenKind::Asterisk, "*"),
        (TokenKind::Apostrophe, "'"),
        (TokenKind::Quote, "\""),
        (TokenKind::Backtick, "`"),
        (TokenKind::ExclamationMark, "!"),
        (TokenKind::Symbol, "#"),
        (TokenKind::PlusSign, "+"),
        (TokenKind::AndSign, "&"),
        (TokenKind::Tilde, "~"),
        (TokenKind::Caret, "^"),
        (TokenKind::Dot, "."),
        (TokenKind::Semicolon, ";"),
        (TokenKind::Symbol, "%"),
    ];
    let mut exact_expected = Vec::new();
    let mut offset = 0;
    for (index, (kind, lexeme)) in expected.into_iter().enumerate() {
        if index > 0 {
            exact_expected.push((TokenKind::Whitespace, " ", offset, offset + 1));
            offset += 1;
        }
        exact_expected.push((kind, lexeme, offset, offset + lexeme.len()));
        offset += lexeme.len();
    }
    exact_expected.push((TokenKind::Eof, "", offset, offset));
    assert_eq!(token_data(input), exact_expected);
}

#[test]
fn tokenizes_complex_agtree_example_exactly() {
    let input = r"@@||example.org^$replace=/(<VAST[\s\S]*?>)[\s\S]*<\/VAST>/v\$1<\/VAST>/i";
    let values = [
        (TokenKind::AtSign, "@"),
        (TokenKind::AtSign, "@"),
        (TokenKind::Pipe, "|"),
        (TokenKind::Pipe, "|"),
        (TokenKind::Ident, "example"),
        (TokenKind::Dot, "."),
        (TokenKind::Ident, "org"),
        (TokenKind::Caret, "^"),
        (TokenKind::DollarSign, "$"),
        (TokenKind::Ident, "replace"),
        (TokenKind::EqualsSign, "="),
        (TokenKind::Slash, "/"),
        (TokenKind::OpenParen, "("),
        (TokenKind::Symbol, "<"),
        (TokenKind::Ident, "VAST"),
        (TokenKind::OpenSquare, "["),
        (TokenKind::Escaped, "\\s"),
        (TokenKind::Escaped, "\\S"),
        (TokenKind::CloseSquare, "]"),
        (TokenKind::Asterisk, "*"),
        (TokenKind::Symbol, "?"),
        (TokenKind::Symbol, ">"),
        (TokenKind::CloseParen, ")"),
        (TokenKind::OpenSquare, "["),
        (TokenKind::Escaped, "\\s"),
        (TokenKind::Escaped, "\\S"),
        (TokenKind::CloseSquare, "]"),
        (TokenKind::Asterisk, "*"),
        (TokenKind::Symbol, "<"),
        (TokenKind::Escaped, "\\/"),
        (TokenKind::Ident, "VAST"),
        (TokenKind::Symbol, ">"),
        (TokenKind::Slash, "/"),
        (TokenKind::Ident, "v"),
        (TokenKind::Escaped, "\\$"),
        (TokenKind::Ident, "1"),
        (TokenKind::Symbol, "<"),
        (TokenKind::Escaped, "\\/"),
        (TokenKind::Ident, "VAST"),
        (TokenKind::Symbol, ">"),
        (TokenKind::Slash, "/"),
        (TokenKind::Ident, "i"),
    ];
    let mut expected = Vec::new();
    let mut offset = 0;
    for (kind, lexeme) in values {
        assert_eq!(&input[offset..offset + lexeme.len()], lexeme);
        expected.push((kind, lexeme, offset, offset + lexeme.len()));
        offset += lexeme.len();
    }
    expected.push((TokenKind::Eof, "", offset, offset));
    assert_eq!(token_data(input), expected);
}

#[test]
fn distinguishes_dollar_sign_and_dollar_cosmetic_separators() {
    assert_eq!(
        token_data("$ $$x $@$y"),
        [
            (TokenKind::DollarSign, "$", 0, 1),
            (TokenKind::Whitespace, " ", 1, 2),
            (TokenKind::CosmeticSeparator, "$$", 2, 4),
            (TokenKind::RawContent, "x $@$y", 4, 10),
            (TokenKind::Eof, "", 10, 10),
        ]
    );
    assert_eq!(
        token_data("$@$"),
        [
            (TokenKind::AllowlistCosmeticSeparator, "$@$", 0, 3),
            (TokenKind::RawContent, "", 3, 3),
            (TokenKind::Eof, "", 3, 3),
        ]
    );
}

#[test]
fn utility_whitespace_and_line_break_classification_matches_rules() {
    assert!(is_rule_whitespace(b' '));
    assert!(is_rule_whitespace(b'\t'));
    assert!(!is_rule_whitespace(b'\n'));
    assert_eq!(skip_rule_whitespace(" \t\r\nx"), "\r\nx");
    assert_eq!(skip_rule_whitespace(" \t"), "");
    assert_eq!(trim_rule_whitespace(" \ta \t"), "a");
    assert_eq!(trim_rule_whitespace(" \t"), "");
    assert_eq!(trim_rule_whitespace("é \t"), "é");
    assert!(is_line_break_byte(b'\r'));
    assert!(is_line_break_byte(b'\n'));
    assert!(!is_line_break_byte(b'\x0c'));
}

#[test]
fn searches_unescaped_bytes_with_odd_even_backslash_parity() {
    assert!(!is_escaped_at("a", 0));
    assert!(is_escaped_at(r"a\,b", 2));
    assert!(!is_escaped_at(r"a\\,b", 3));
    assert!(!is_escaped_at("a\\😀", 4));
    assert!(!is_escaped_at("a", 99));

    assert_eq!(find_next_unescaped_byte(r"a\,b,a\\,c,", b',', 0), Some(4));
    assert_eq!(find_next_unescaped_byte(r"a\\,b", b',', 0), Some(3));
    assert_eq!(find_previous_unescaped_byte(r"a,b\,c,d", b',', 99), Some(6));
    assert_eq!(find_previous_unescaped_byte(r"a,b\,c,d", b',', 6), Some(1));
}

#[test]
fn searches_quote_aware_and_quote_regex_aware_separators() {
    let input = r#"a,'b,c',"d,e",`f,g`,h"#;
    assert_eq!(find_next_unquoted_unescaped_byte(input, b',', 0), Some(1));
    assert_eq!(find_next_unquoted_unescaped_byte(input, b',', 2), Some(7));
    assert_eq!(
        find_previous_unquoted_unescaped_byte(input, b',', input.len()),
        Some(input.len() - 2)
    );

    let regex = r#"a,/b,c/,d,"e,f",g"#;
    assert_eq!(
        find_next_unquoted_unescaped_non_regex_byte(regex, b',', 0),
        Some(1)
    );
    assert_eq!(
        find_next_unquoted_unescaped_non_regex_byte(regex, b',', 2),
        Some(7)
    );
    assert_eq!(
        find_previous_unquoted_unescaped_non_regex_byte(regex, b',', regex.len()),
        Some(regex.len() - 2)
    );

    let class = "a,/[/,]/,b";
    assert_eq!(
        find_next_unquoted_unescaped_non_regex_byte(class, b',', 2),
        Some(8)
    );
    assert_eq!(
        find_previous_unquoted_unescaped_non_regex_byte(class, b',', class.len()),
        Some(8)
    );

    let escaped_class = r"a,/[\]\/,]/,b";
    assert_eq!(
        find_next_unquoted_unescaped_non_regex_byte(escaped_class, b',', 2),
        Some(11)
    );
    assert_eq!(
        find_previous_unquoted_unescaped_non_regex_byte(escaped_class, b',', escaped_class.len()),
        Some(11)
    );

    let escaped_delimiters = r"a,/\[x\/y,]/,b";
    assert_eq!(
        find_next_unquoted_unescaped_non_regex_byte(escaped_delimiters, b',', 2),
        Some(12)
    );
}

#[test]
fn splitting_preserves_empty_leading_middle_and_trailing_pieces() {
    assert_eq!(
        split_by_unescaped_byte(",a,,b\\,c,", b','),
        ["", "a", "", "b\\,c", ""]
    );
    assert_eq!(
        split_by_unescaped_byte(r"a\,b,a\\,b", b','),
        [r"a\,b", r"a\\", "b"]
    );
    assert_eq!(
        split_by_unquoted_unescaped_byte(r#",a,'b,c',,"d,e`",`f,g`,"#, b','),
        ["", "a", "'b,c'", "", r#""d,e`""#, "`f,g`", ""]
    );
    assert_eq!(
        split_by_unquoted_unescaped_non_regex_byte(r##",/a,b/,"c,d",e,"##, b','),
        ["", "/a,b/", "\"c,d\"", "e", ""]
    );
    assert_eq!(
        split_by_unquoted_unescaped_non_regex_byte("a,/[/,]/,b", b','),
        ["a", "/[/,]/", "b"]
    );
    assert_eq!(
        split_by_unquoted_unescaped_non_regex_byte(r"a,/[\]\/,]/,b", b','),
        ["a", r"/[\]\/,]/", "b"]
    );
    assert_eq!(
        split_by_unquoted_unescaped_non_regex_byte(r"a,/\[x\/y,]/,b", b','),
        ["a", r"/\[x\/y,]/", "b"]
    );
    assert_eq!(split_by_unescaped_byte("aé", 0xa9), ["aé"]);
}

#[test]
fn handles_scriptlet_argument_separator_examples_semantically() {
    assert_eq!(
        split_by_unquoted_unescaped_byte("+js(a,,c)", b','),
        ["+js(a", "", "c)"]
    );
    assert_eq!(
        split_by_unquoted_unescaped_byte("+js(a,)", b','),
        ["+js(a", ")"]
    );
    assert_eq!(
        split_by_unquoted_unescaped_byte("//scriptlet('a,b', 'c')", b','),
        ["//scriptlet('a,b'", " 'c')"]
    );
    assert_eq!(split_by_unescaped_byte(r"a\,b", b','), [r"a\,b"]);
    assert_eq!(split_by_unescaped_byte(r"a\\,b", b','), [r"a\\", "b"]);
}

#[test]
fn detects_and_strips_supported_outer_quotes() {
    assert_eq!(quote_kind("'a'"), QuoteKind::Single);
    assert_eq!(quote_kind("\"a\""), QuoteKind::Double);
    assert_eq!(quote_kind("`a`"), QuoteKind::Backtick);
    assert_eq!(quote_kind("'"), QuoteKind::Unquoted);
    assert_eq!(quote_kind("'a\""), QuoteKind::Unquoted);
    assert_eq!(strip_matching_quotes("`a,b`"), "a,b");
    assert_eq!(strip_matching_quotes("a"), "a");
    assert_eq!(strip_matching_quotes("'"), "'");
}

#[test]
fn outer_quotes_require_the_first_unescaped_close_at_the_end() {
    assert_eq!(quote_kind(r"'a\''"), QuoteKind::Single);
    assert_eq!(quote_kind(r"`a\``"), QuoteKind::Backtick);
    assert_eq!(quote_kind(r"'a\'"), QuoteKind::Unquoted);
    assert_eq!(quote_kind(r"`a\`"), QuoteKind::Unquoted);
    assert_eq!(strip_matching_quotes(r"'a\'"), r"'a\'");
    assert_eq!(strip_matching_quotes(r"`a\`"), r"`a\`");
    assert_eq!(quote_kind(r"'a'b'"), QuoteKind::Unquoted);
    assert_eq!(strip_matching_quotes(r"'a'b'"), r"'a'b'");
    assert_eq!(quote_kind(r"'a\'b'"), QuoteKind::Single);
    assert_eq!(quote_kind(r#""a\"b""#), QuoteKind::Double);
    assert_eq!(quote_kind(r"`a\`b`"), QuoteKind::Backtick);
    assert_eq!(strip_matching_quotes(r"'a\'b'"), r"a\'b");
}

#[test]
fn escapes_and_unescapes_with_backslash_parity() {
    assert_eq!(escape_unescaped_occurrences("a'b", '\''), r"a\'b");
    assert_eq!(escape_unescaped_occurrences(r"a\'b", '\''), r"a\'b");
    assert_eq!(escape_unescaped_occurrences(r"a\\'b", '\''), r"a\\\'b");
    assert_eq!(unescape_single_escaped_occurrences(r"a\'b", '\''), "a'b");
    assert_eq!(
        unescape_single_escaped_occurrences(r"a\\\'b", '\''),
        r"a\\'b"
    );
    assert_eq!(unescape_single_escaped_occurrences(r"a\\b", 'b'), r"a\\b");
}

#[test]
fn scans_crlf_lf_cr_boundaries_with_exact_spans() {
    let input = "a\r\nb\nc\rd";
    let lines: Vec<_> = tokenizer::lines(input).collect();
    assert_eq!(lines.len(), 4);
    assert_eq!(
        (
            lines[0].content,
            lines[0].ending,
            lines[0].span,
            lines[0].content_span
        ),
        (
            "a",
            Some(LineEnding::CrLf),
            SourceSpan::new(0, 3).unwrap(),
            SourceSpan::new(0, 1).unwrap(),
        )
    );
    assert_eq!(
        (
            lines[1].content,
            lines[1].ending,
            lines[1].span.start(),
            lines[1].span.end()
        ),
        ("b", Some(LineEnding::Lf), 3, 5)
    );
    assert_eq!(
        (
            lines[2].content,
            lines[2].ending,
            lines[2].span.start(),
            lines[2].span.end()
        ),
        ("c", Some(LineEnding::Cr), 5, 7)
    );
    assert_eq!(
        (
            lines[3].content,
            lines[3].ending,
            lines[3].span.start(),
            lines[3].span.end()
        ),
        ("d", None, 7, 8)
    );
}

#[test]
fn line_scanner_preserves_trailing_empty_line_but_not_without_newline() {
    let trailing = tokenizer::lines("a\n").collect::<Vec<_>>();
    assert_eq!(
        trailing
            .iter()
            .map(|line| (
                line.content,
                line.ending,
                line.span.start(),
                line.span.end()
            ))
            .collect::<Vec<_>>(),
        [("a", Some(LineEnding::Lf), 0, 2), ("", None, 2, 2),]
    );
    let no_trailing = tokenizer::lines("a").collect::<Vec<_>>();
    assert_eq!(no_trailing.len(), 1);
    assert_eq!(no_trailing[0].content, "a");

    let empty = tokenizer::lines("").collect::<Vec<_>>();
    assert_eq!(empty.len(), 1);
    assert_eq!(empty[0].content, "");
    assert_eq!(empty[0].span, SourceSpan::new(0, 0).unwrap());

    let formfeed = tokenizer::lines("a\u{c}b").collect::<Vec<_>>();
    assert_eq!(formfeed.len(), 1);
    assert_eq!(formfeed[0].content, "a\u{c}b");
}
