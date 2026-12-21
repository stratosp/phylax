//! Path globs for rules: `*` inside a component, `**` as a whole component, `~/` for "any home".

/// Longest pattern accepted.
pub(crate) const MAX_GLOB_BYTES: usize = 256;
/// Most wildcard characters in one pattern; keeps matching cheap.
const MAX_WILDCARDS: usize = 6;

/// A validated glob over absolute paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Glob {
    /// One alternative per home form: `~/x` is `/home/*/x` and `/root/x`.
    alternatives: Vec<Vec<String>>,
}

impl Glob {
    /// Validates and compiles `pattern`, which must be absolute or start with `~/`.
    pub(crate) fn new(pattern: &str) -> Result<Self, String> {
        if pattern.is_empty() || pattern.len() > MAX_GLOB_BYTES {
            return Err(format!(
                "a path pattern must be 1 to {MAX_GLOB_BYTES} bytes"
            ));
        }
        if pattern.contains('\0') || pattern.contains("//") {
            return Err("a path pattern must not contain NUL or `//`".into());
        }
        let wildcards = pattern.matches('*').count();
        if wildcards > MAX_WILDCARDS {
            return Err(format!(
                "a path pattern may have at most {MAX_WILDCARDS} wildcards"
            ));
        }
        let forms: Vec<String> = if let Some(rest) = pattern.strip_prefix("~/") {
            vec![format!("/home/*/{rest}"), format!("/root/{rest}")]
        } else if pattern.starts_with('/') {
            vec![pattern.to_owned()]
        } else {
            return Err("a path pattern must start with `/` or `~/`".into());
        };
        let mut alternatives = Vec::new();
        for form in forms {
            let parts: Vec<String> = form
                .trim_end_matches('/')
                .split('/')
                .skip(1)
                .map(str::to_owned)
                .collect();
            if parts
                .iter()
                .any(|p| p == ".." || p == "." || (p.contains("**") && p != "**"))
            {
                return Err("`..`, `.` and a `**` mixed into a name are not allowed".into());
            }
            alternatives.push(parts);
        }
        Ok(Self { alternatives })
    }

    /// Whether `path` (absolute, resolved) matches.
    pub(crate) fn matches(&self, path: &str) -> bool {
        let parts: Vec<&str> = path.trim_end_matches('/').split('/').skip(1).collect();
        self.alternatives
            .iter()
            .any(|pattern| components(pattern, &parts))
    }
}

/// Matches pattern components against path components. Iterative, with the usual
/// single-backtrack scheme for `**`, so it is linear in the path for any pattern.
fn components(pattern: &[String], path: &[&str]) -> bool {
    let (mut p, mut s) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while s < path.len() {
        if p < pattern.len() && pattern[p] == "**" {
            star = Some((p, s));
            p += 1;
        } else if p < pattern.len() && name_matches(&pattern[p], path[s]) {
            p += 1;
            s += 1;
        } else if let Some((sp, ss)) = star {
            star = Some((sp, ss + 1));
            p = sp + 1;
            s = ss + 1;
        } else {
            return false;
        }
    }
    while p < pattern.len() && pattern[p] == "**" {
        p += 1;
    }
    p == pattern.len()
}

/// `*` matches any run of characters within one name.
fn name_matches(pattern: &str, name: &str) -> bool {
    let (pat, txt): (Vec<char>, Vec<char>) = (pattern.chars().collect(), name.chars().collect());
    let (mut p, mut t) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while t < txt.len() {
        if p < pat.len() && pat[p] == '*' {
            star = Some((p, t));
            p += 1;
        } else if p < pat.len() && pat[p] == txt[t] {
            p += 1;
            t += 1;
        } else if let Some((sp, st)) = star {
            star = Some((sp, st + 1));
            p = sp + 1;
            t = st + 1;
        } else {
            return false;
        }
    }
    while p < pat.len() && pat[p] == '*' {
        p += 1;
    }
    p == pat.len()
}
