use super::CapabilitySupport;
use super::RegexSpan;

pub(super) fn is_escaped_byte(input: &str, index: usize) -> bool {
    let bytes = input.as_bytes();
    let mut slash_count = 0;
    let mut cursor = index;
    while cursor > 0 && bytes[cursor - 1] == b'\\' {
        slash_count += 1;
        cursor -= 1;
    }
    slash_count % 2 == 1
}

pub(super) const fn span(start: usize, end: usize) -> RegexSpan {
    RegexSpan::internal(start, end)
}

pub(super) fn char_width(input: &str, index: usize) -> usize {
    input
        .get(index..)
        .and_then(|source| source.chars().next())
        .map_or(1, char::len_utf8)
}

pub(super) fn uncertain_support(support: CapabilitySupport) -> CapabilitySupport {
    if support == CapabilitySupport::Unsupported {
        support
    } else {
        CapabilitySupport::Unknown
    }
}
