//! Minimal bounded JSON value parser for mutation assignments.

pub(super) fn valid_json(value: &str) -> bool {
    let mut parser = JsonParser::new(value.as_bytes());
    parser.parse_value() && parser.skip_space() == parser.input.len()
}

struct JsonParser<'a> {
    input: &'a [u8],
    index: usize,
    depth: usize,
}

impl<'a> JsonParser<'a> {
    const MAX_DEPTH: usize = 128;

    const fn new(input: &'a [u8]) -> Self {
        Self {
            input,
            index: 0,
            depth: 0,
        }
    }

    fn parse_value(&mut self) -> bool {
        self.skip_space();
        match self.input.get(self.index).copied() {
            Some(b'"') => self.parse_string(),
            Some(b'{') => self.parse_object(),
            Some(b'[') => self.parse_array(),
            Some(b't') => self.literal(b"true"),
            Some(b'f') => self.literal(b"false"),
            Some(b'n') => self.literal(b"null"),
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            _ => false,
        }
    }

    fn parse_object(&mut self) -> bool {
        if !self.enter_container() {
            return false;
        }
        let result = self.parse_object_inner();
        self.depth -= 1;
        result
    }

    fn parse_object_inner(&mut self) -> bool {
        self.index += 1;
        self.skip_space();
        if self.consume(b'}') {
            return true;
        }
        loop {
            if !self.parse_string() || !self.consume_space(b':') || !self.parse_value() {
                return false;
            }
            self.skip_space();
            if self.consume(b'}') {
                return true;
            }
            if !self.consume(b',') {
                return false;
            }
            self.skip_space();
        }
    }

    fn parse_array(&mut self) -> bool {
        if !self.enter_container() {
            return false;
        }
        let result = self.parse_array_inner();
        self.depth -= 1;
        result
    }

    fn parse_array_inner(&mut self) -> bool {
        self.index += 1;
        self.skip_space();
        if self.consume(b']') {
            return true;
        }
        loop {
            if !self.parse_value() {
                return false;
            }
            self.skip_space();
            if self.consume(b']') {
                return true;
            }
            if !self.consume(b',') {
                return false;
            }
        }
    }

    fn parse_string(&mut self) -> bool {
        if !self.consume(b'"') {
            return false;
        }
        while let Some(byte) = self.input.get(self.index).copied() {
            self.index += 1;
            match byte {
                b'"' => return true,
                b'\\' => {
                    let Some(escaped) = self.input.get(self.index).copied() else {
                        return false;
                    };
                    self.index += 1;
                    if escaped == b'u' {
                        for _ in 0..4 {
                            let Some(hex) = self.input.get(self.index).copied() else {
                                return false;
                            };
                            if !hex.is_ascii_hexdigit() {
                                return false;
                            }
                            self.index += 1;
                        }
                    } else if !matches!(
                        escaped,
                        b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't'
                    ) {
                        return false;
                    }
                }
                0..=0x1f => return false,
                _ => {}
            }
        }
        false
    }

    fn parse_number(&mut self) -> bool {
        if self.consume(b'-') && self.input.get(self.index).is_none() {
            return false;
        }
        if self.consume(b'0') {
            if self.input.get(self.index).is_some_and(u8::is_ascii_digit) {
                return false;
            }
        } else {
            let start = self.index;
            while self.input.get(self.index).is_some_and(u8::is_ascii_digit) {
                self.index += 1;
            }
            if self.index == start {
                return false;
            }
        }
        if self.consume(b'.') {
            let start = self.index;
            while self.input.get(self.index).is_some_and(u8::is_ascii_digit) {
                self.index += 1;
            }
            if self.index == start {
                return false;
            }
        }
        if self
            .input
            .get(self.index)
            .is_some_and(|byte| matches!(byte, b'e' | b'E'))
        {
            self.index += 1;
            if self
                .input
                .get(self.index)
                .is_some_and(|byte| matches!(byte, b'+' | b'-'))
            {
                self.index += 1;
            }
            let start = self.index;
            while self.input.get(self.index).is_some_and(u8::is_ascii_digit) {
                self.index += 1;
            }
            if self.index == start {
                return false;
            }
        }
        true
    }

    fn literal(&mut self, literal: &[u8]) -> bool {
        if self.input.get(self.index..self.index + literal.len()) == Some(literal) {
            self.index += literal.len();
            true
        } else {
            false
        }
    }

    fn consume_space(&mut self, expected: u8) -> bool {
        self.skip_space();
        self.consume(expected)
    }

    fn enter_container(&mut self) -> bool {
        if self.depth >= Self::MAX_DEPTH {
            return false;
        }
        self.depth += 1;
        true
    }

    fn consume(&mut self, expected: u8) -> bool {
        if self.input.get(self.index) == Some(&expected) {
            self.index += 1;
            true
        } else {
            false
        }
    }

    fn skip_space(&mut self) -> usize {
        while self
            .input
            .get(self.index)
            .is_some_and(|byte| matches!(byte, b' ' | b'\t' | b'\r' | b'\n'))
        {
            self.index += 1;
        }
        self.index
    }
}
