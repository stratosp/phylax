//! Helpers for putting text from the system into results that people read.

/// `text` with every control character (terminal escapes, newlines, tabs) replaced by `?`,
/// so a hostile file or process name cannot rewrite what the user sees.
pub(crate) fn printable(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::printable;

    #[test]
    fn control_characters_become_question_marks() {
        assert_eq!(printable("ok name"), "ok name");
        assert_eq!(printable("a\x1b[31mb\nc\td"), "a?[31mb?c?d");
    }
}
