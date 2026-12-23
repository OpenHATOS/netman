#[must_use]
pub fn clean(text: &str) -> String {
    let mut result = String::new();
    let mut chars = text.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '\x1b' | '\u{009b}' | '\u{0090}' | '\u{009d}' | '\u{009e}' | '\u{009f}' => {
                let next = match ch {
                    '\x1b' => chars.next(),
                    '\u{009b}' => Some('['),
                    _ => Some(']'),
                };
                match next {
                    Some('[') => {
                        for c in chars.by_ref() {
                            if ('\x40'..='\x7e').contains(&c) {
                                break;
                            }
                        }
                    }
                    Some(']' | 'P' | '^' | '_') => {
                        while let Some(c) = chars.next() {
                            if c == '\x07'
                                || c == '\u{009c}'
                                || (c == '\x1b' && chars.next() == Some('\\'))
                            {
                                break;
                            }
                        }
                    }
                    Some(c) if ('\x20'..='\x2f').contains(&c) => {
                        for c in chars.by_ref() {
                            if ('\x30'..='\x7e').contains(&c) {
                                break;
                            }
                        }
                    }
                    _ => {}
                }
            }
            c if !c.is_control()
                && !matches!(c, '\u{061c}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{2069}' | '\u{feff}' | '\u{00ad}' | '\u{034f}' | '\u{180e}') =>
            {
                result.push(c);
            }
            _ => {}
        }
    }
    result
}

/// Clean and bound human-supplied change attribution.
#[must_use]
pub fn clean_origin(text: &str) -> String {
    clean(text).chars().take(256).collect()
}
