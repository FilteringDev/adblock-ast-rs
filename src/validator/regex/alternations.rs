pub(super) fn translated_estimate(pattern: &str) -> Option<usize> {
    struct Parser<'a> {
        bytes: &'a [u8],
        index: usize,
    }

    impl Parser<'_> {
        fn parse_expression(&mut self, end: usize) -> Option<usize> {
            let mut alternatives = self.parse_sequence(end)?;
            while self.index < end && self.bytes[self.index] == b'|' {
                self.index += 1;
                alternatives = alternatives.saturating_add(self.parse_sequence(end)?);
            }
            Some(alternatives)
        }

        fn parse_sequence(&mut self, end: usize) -> Option<usize> {
            let mut product = 1usize;
            while self.index < end && !matches!(self.bytes[self.index], b'|' | b')') {
                let alternatives = self.parse_atom(end)?;
                let repetition = self.parse_repetition(end);
                product = product.saturating_mul(
                    alternatives.saturating_pow(repetition.min(u32::MAX as usize) as u32),
                );
            }
            Some(product)
        }

        fn parse_atom(&mut self, end: usize) -> Option<usize> {
            let byte = *self.bytes.get(self.index)?;
            match byte {
                b'[' => {
                    self.index += 1;
                    while self.index < end {
                        match self.bytes[self.index] {
                            b'\\' => self.index += 2,
                            b']' => {
                                self.index += 1;
                                return Some(1);
                            }
                            _ => self.index += 1,
                        }
                    }
                    None
                }
                b'\\' => {
                    self.index = (self.index + 2).min(end);
                    Some(1)
                }
                b'(' => {
                    self.index += 1;
                    let alternatives = self.parse_expression(end)?;
                    if self.bytes.get(self.index) != Some(&b')') {
                        return None;
                    }
                    self.index += 1;
                    Some(alternatives)
                }
                _ => {
                    self.index += 1;
                    Some(1)
                }
            }
        }

        fn parse_repetition(&mut self, end: usize) -> usize {
            let Some(byte) = self.bytes.get(self.index).copied() else {
                return 1;
            };
            if matches!(byte, b'*' | b'+' | b'?') {
                self.index += 1;
                if self.bytes.get(self.index) == Some(&b'?') {
                    self.index += 1;
                }
                return 1;
            }
            if byte != b'{' {
                return 1;
            }
            let Some(relative_close) = self.bytes[self.index + 1..end]
                .iter()
                .position(|candidate| *candidate == b'}')
            else {
                return 1;
            };
            let close = self.index + 1 + relative_close;
            let body = &self.bytes[self.index + 1..close];
            let maximum = body
                .split(|byte| *byte == b',')
                .filter(|field| !field.is_empty())
                .filter_map(|field| std::str::from_utf8(field).ok()?.parse::<usize>().ok())
                .next_back();
            self.index = close + 1;
            if self.bytes.get(self.index) == Some(&b'?') {
                self.index += 1;
            }
            maximum.unwrap_or(1)
        }
    }

    if !pattern.is_ascii() {
        return None;
    }
    let mut parser = Parser {
        bytes: pattern.as_bytes(),
        index: 0,
    };
    parser.parse_expression(pattern.len())
}
