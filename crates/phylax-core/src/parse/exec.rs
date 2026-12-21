//! Splitting an `ExecStart=` or `Exec=` value into a program and arguments.

/// The special characters systemd accepts in front of a command: one flag per character,
/// so a struct of bools is the clearest form.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ExecPrefixes {
    /// `-`: a failure of the command is ignored.
    pub ignore_failure: bool,
    /// `@`: the second word is `argv[0]`, not an argument.
    pub argv0: bool,
    /// `+`: runs with full privileges, ignoring sandboxing options.
    pub full_privileges: bool,
    /// `!` or `!!`: a restricted form of elevated privileges.
    pub elevated: bool,
    /// `:`: environment variables are not expanded.
    pub no_env_expansion: bool,
}

/// A command line from `ExecStart=` and friends, or from a desktop entry's `Exec=`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecCommand {
    /// The value exactly as written, prefixes and quotes included.
    pub raw: String,
    /// The program, with prefixes removed, quotes resolved and (for desktop entries) field
    /// codes dropped. `None` if the value names no program. It is *not* checked for being an
    /// absolute path or existing: that is the caller's judgement.
    pub program: Option<String>,
    /// The arguments after the program.
    pub args: Vec<String>,
    /// systemd prefixes; all false for desktop entries.
    pub prefixes: ExecPrefixes,
}

impl ExecCommand {
    /// A systemd `Exec*=` value.
    pub(crate) fn from_unit(raw: &str) -> Self {
        let mut prefixes = ExecPrefixes::default();
        let mut rest = raw.trim_start();
        while let Some(c) = rest.chars().next() {
            match c {
                '-' => prefixes.ignore_failure = true,
                '@' => prefixes.argv0 = true,
                '+' => prefixes.full_privileges = true,
                '!' => prefixes.elevated = true,
                ':' => prefixes.no_env_expansion = true,
                _ => break,
            }
            rest = &rest[c.len_utf8()..];
        }
        let mut words = split_words(rest).into_iter();
        let program = words.next().filter(|w| !w.is_empty());
        Self {
            raw: raw.to_owned(),
            program,
            args: words.collect(),
            prefixes,
        }
    }

    /// A desktop entry `Exec=` value: quoting per the spec, field codes removed.
    pub(crate) fn from_desktop(raw: &str) -> Self {
        let mut words = split_words(raw)
            .into_iter()
            .map(|w| strip_field_codes(&w))
            .filter(|w| !w.is_empty());
        let program = words.next();
        Self {
            raw: raw.to_owned(),
            program,
            args: words.collect(),
            prefixes: ExecPrefixes::default(),
        }
    }
}

/// Splits on whitespace outside quotes. `"` and `'` quote; a backslash makes the next
/// character literal. An unterminated quote runs to the end of the value.
fn split_words(s: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut cur = String::new();
    let mut in_word = false;
    let mut quote: Option<char> = None;
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        match (quote, c) {
            (_, '\\') => {
                in_word = true;
                if let Some(next) = chars.next() {
                    cur.push(next);
                }
            }
            (Some(q), c) if c == q => quote = None,
            (Some(_), c) => cur.push(c),
            (None, '"' | '\'') => {
                in_word = true;
                quote = Some(c);
            }
            (None, c) if c.is_whitespace() => {
                if in_word {
                    words.push(std::mem::take(&mut cur));
                    in_word = false;
                }
            }
            (None, c) => {
                in_word = true;
                cur.push(c);
            }
        }
    }
    if in_word {
        words.push(cur);
    }
    words
}

/// Removes `%f`, `%U` and the other field codes from one argument; `%%` becomes `%`.
fn strip_field_codes(word: &str) -> String {
    let mut out = String::with_capacity(word.len());
    let mut chars = word.chars();
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        // `%%` is a literal `%`; a field code (or a stray `%x`) expands to nothing here.
        if chars.next() == Some('%') {
            out.push('%');
        }
    }
    out
}
