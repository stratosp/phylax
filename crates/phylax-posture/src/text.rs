//! Helpers for putting text from the system into results that people read.

/// `text` with every control character (terminal escapes, newlines, tabs) replaced by `?`,
/// so a hostile file or process name cannot rewrite what the user sees.
pub(crate) fn printable(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

/// `word` as one shell word, quoted only if it needs it.
pub(crate) fn shell_quote(word: &str) -> String {
    if word
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b))
    {
        word.to_string()
    } else {
        format!("'{}'", word.replace('\'', "'\\''"))
    }
}

#[cfg(test)]
mod tests {
    use super::{printable, shell_quote};

    #[test]
    fn control_characters_become_question_marks() {
        assert_eq!(printable("ok name"), "ok name");
        assert_eq!(printable("a\x1b[31mb\nc\td"), "a?[31mb?c?d");
    }

    #[test]
    fn shell_words_are_quoted_only_when_needed() {
        assert_eq!(shell_quote("/home/a/.ssh/id_rsa"), "/home/a/.ssh/id_rsa");
        assert_eq!(shell_quote("/home/a b/it's"), "'/home/a b/it'\\''s'");
    }
}
