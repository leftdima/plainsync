use unicode_normalization::UnicodeNormalization;

pub const MAX_PATH_BYTES: usize = 1024;
pub const MAX_SEGMENT_BYTES: usize = 255;
pub const MAX_SEGMENT_UTF16: usize = 255;

const WINDOWS_FORBIDDEN_CHARS: &[char] = &['<', '>', ':', '"', '/', '\\', '|', '?', '*'];

const WINDOWS_RESERVED_NAMES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

const BUILTIN_IGNORED_SEGMENTS_CI: &[&str] = &[
    ".obsidian",
    ".git",
    ".trash",
    ".sync-trash",
    ".ds_store",
    "thumbs.db",
    "desktop.ini",
    ".nomedia",
    ".spotlight-v100",
    ".trashes",
    ".fseventsd",
    ".stfolder",
    ".stversions",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedPath {
    pub path: String,
    pub path_lower: String,
}

impl ValidatedPath {
    /// Returns `(exact_dir, lower_dir)` for each ancestor directory prefix, shortest to longest.
    /// For `"A/B/c.md"`, yields `[("A", "a"), ("A/B", "a/b")]`.
    pub fn ancestor_prefixes(&self) -> Vec<(&str, &str)> {
        let exact_slashes = self.path.match_indices('/').map(|(i, _)| i);
        let lower_slashes = self.path_lower.match_indices('/').map(|(i, _)| i);
        exact_slashes
            .zip(lower_slashes)
            .map(|(ei, li)| (&self.path[..ei], &self.path_lower[..li]))
            .collect()
    }

    /// Returns all ancestor directory prefixes of `path_lower`, shortest to longest.
    /// For `"a/b/c.md"`, yields `["a", "a/b"]`.
    pub fn ancestor_prefixes_lower(&self) -> Vec<String> {
        let mut out = Vec::new();
        for (idx, ch) in self.path_lower.char_indices() {
            if ch == '/' {
                out.push(self.path_lower[..idx].to_string());
            }
        }
        out
    }

    /// Returns all prefixes including self, shortest to longest (for deadlock-free lock ordering).
    pub fn lock_keys(&self) -> Vec<String> {
        let mut keys = self.ancestor_prefixes_lower();
        keys.push(self.path_lower.clone());
        keys
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathError {
    Invalid(String),
    Ignored(String),
}

impl std::fmt::Display for PathError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PathError::Invalid(msg) | PathError::Ignored(msg) => f.write_str(msg),
        }
    }
}

#[derive(Debug, Clone)]
enum CustomRule {
    Segment { pattern: String },
    Path { pattern: String, dir_only: bool },
}

#[derive(Debug, Clone, Default)]
pub struct IgnoreRules {
    custom: Vec<CustomRule>,
}

impl IgnoreRules {
    pub fn new(patterns: &[String]) -> Result<Self, String> {
        let mut custom = Vec::new();
        for raw in patterns {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if trimmed.contains('\\') {
                return Err(format!("ignore pattern must use '/' not '\\': {raw:?}"));
            }
            let normalized: String = trimmed.nfc().collect();
            let dir_only = normalized.ends_with('/');
            let body = normalized
                .trim_start_matches('/')
                .trim_end_matches('/')
                .to_lowercase();
            if body.is_empty() {
                continue;
            }
            if body.contains('/') {
                custom.push(CustomRule::Path {
                    pattern: body,
                    dir_only,
                });
            } else {
                // Segment-only pattern matches any path segment (file or directory).
                custom.push(CustomRule::Segment { pattern: body });
            }
        }
        Ok(Self { custom })
    }

    pub fn is_ignored(&self, normalized_path: &str) -> bool {
        self.matches_ignore(normalized_path, false)
    }

    /// Returns true if an entire directory (and therefore all its descendants) is ignored.
    pub fn is_dir_ignored(&self, normalized_dir_path: &str) -> bool {
        self.matches_ignore(normalized_dir_path, true)
    }

    fn matches_ignore(&self, normalized_path: &str, dir_only_check: bool) -> bool {
        let lower = normalized_path.to_lowercase();
        let segments: Vec<&str> = lower.split('/').collect();

        for &seg in &segments {
            if BUILTIN_IGNORED_SEGMENTS_CI.contains(&seg) {
                return true;
            }
            if seg.ends_with(".icloud")
                || seg.ends_with(".swp")
                || seg.ends_with(".tmp")
                || seg.ends_with(".crdownload")
                || seg.ends_with(".part")
                || seg.ends_with('~')
                || seg.starts_with(".#")
                || seg.starts_with("._")
                || seg.starts_with("~$")
            {
                return true;
            }
        }

        for rule in &self.custom {
            match rule {
                CustomRule::Segment { pattern } => {
                    if segments.iter().any(|seg| glob_match(pattern, seg, false)) {
                        return true;
                    }
                }
                CustomRule::Path { pattern, dir_only } => {
                    if !dir_only_check && glob_match(pattern, &lower, true) {
                        return true;
                    }
                    if *dir_only {
                        // Also match any descendant under a matching directory prefix.
                        let mut prefix = String::new();
                        for (i, seg) in segments.iter().enumerate() {
                            if i > 0 {
                                prefix.push('/');
                            }
                            prefix.push_str(seg);
                            if glob_match(pattern, &prefix, true) {
                                return true;
                            }
                        }
                    }
                }
            }
        }

        false
    }
}

pub fn validate_and_normalize(raw: &str, ignore: &IgnoreRules) -> Result<ValidatedPath, PathError> {
    if raw.is_empty() {
        return Err(PathError::Invalid("path must not be empty".into()));
    }
    if raw.contains('\\') {
        return Err(PathError::Invalid(
            "backslashes are not allowed in path".into(),
        ));
    }
    if raw.starts_with('/') || raw.ends_with('/') {
        return Err(PathError::Invalid(
            "path must be relative and must not start or end with '/'".into(),
        ));
    }

    let nfc: String = raw.nfc().collect();

    if nfc.len() > MAX_PATH_BYTES {
        return Err(PathError::Invalid(format!(
            "path exceeds maximum length of {MAX_PATH_BYTES} bytes"
        )));
    }

    for seg in nfc.split('/') {
        validate_segment(seg)?;
    }

    if ignore.is_ignored(&nfc) {
        return Err(PathError::Ignored(format!(
            "path is ignored by sync rules: {nfc}"
        )));
    }

    let path_lower = nfc.to_lowercase();
    Ok(ValidatedPath {
        path: nfc,
        path_lower,
    })
}

fn validate_segment(seg: &str) -> Result<(), PathError> {
    if seg.is_empty() {
        return Err(PathError::Invalid("empty path segment".into()));
    }
    if seg == "." || seg == ".." {
        return Err(PathError::Invalid(
            "path traversal segments '.' and '..' are forbidden".into(),
        ));
    }
    if seg.len() > MAX_SEGMENT_BYTES {
        return Err(PathError::Invalid(format!(
            "path segment exceeds {MAX_SEGMENT_BYTES} UTF-8 bytes"
        )));
    }
    if seg.encode_utf16().count() > MAX_SEGMENT_UTF16 {
        return Err(PathError::Invalid(format!(
            "path segment exceeds {MAX_SEGMENT_UTF16} UTF-16 code units"
        )));
    }
    if seg.ends_with(' ') || seg.ends_with('.') {
        return Err(PathError::Invalid(
            "path segment must not end with a space or dot".into(),
        ));
    }

    for ch in seg.chars() {
        if ch.is_control() {
            return Err(PathError::Invalid(
                "control characters are not allowed in path".into(),
            ));
        }
        if WINDOWS_FORBIDDEN_CHARS.contains(&ch) {
            return Err(PathError::Invalid(format!(
                "character {ch:?} is not allowed in path"
            )));
        }
    }

    // Windows treats reserved names as forbidden even with extensions (e.g. CON.md) or trailing spaces before dot.
    let stem = seg.split('.').next().unwrap_or(seg).trim_end_matches(' ');
    if WINDOWS_RESERVED_NAMES
        .iter()
        .any(|reserved| stem.eq_ignore_ascii_case(reserved))
    {
        return Err(PathError::Invalid(format!(
            "Windows reserved name is not allowed: {seg:?}"
        )));
    }

    Ok(())
}

#[derive(Debug, Clone, Copy)]
enum GlobToken {
    DoubleStarSlash,
    DoubleStar,
    Star,
    Question,
    Literal(char),
}

fn parse_glob_tokens(pattern: &str, slash_aware: bool) -> Vec<GlobToken> {
    let chars: Vec<char> = pattern.chars().collect();
    let mut tokens = Vec::with_capacity(chars.len());
    let mut i = 0;

    while i < chars.len() {
        match chars[i] {
            '*' => {
                let start = i;
                while i < chars.len() && chars[i] == '*' {
                    i += 1;
                }
                if slash_aware && i - start >= 2 {
                    if i < chars.len() && chars[i] == '/' {
                        i += 1;
                        tokens.push(GlobToken::DoubleStarSlash);
                    } else {
                        tokens.push(GlobToken::DoubleStar);
                    }
                } else {
                    tokens.push(GlobToken::Star);
                }
            }
            '?' => {
                i += 1;
                tokens.push(GlobToken::Question);
            }
            ch => {
                i += 1;
                tokens.push(GlobToken::Literal(ch));
            }
        }
    }

    tokens
}

/// Exact O(|P| * |T|) glob matcher supporting `*`, `?`, `**`, and `**/`.
fn glob_match(pattern: &str, text: &str, slash_aware: bool) -> bool {
    let tokens = parse_glob_tokens(pattern, slash_aware);
    let t: Vec<char> = text.chars().collect();
    let n = t.len();

    let mut prev = vec![false; n + 1];
    prev[0] = true;
    let mut curr = vec![false; n + 1];

    for tok in tokens {
        curr.fill(false);
        match tok {
            GlobToken::Literal(ch) => {
                for j in 0..n {
                    if prev[j] && t[j] == ch {
                        curr[j + 1] = true;
                    }
                }
            }
            GlobToken::Question => {
                for j in 0..n {
                    if prev[j] && (!slash_aware || t[j] != '/') {
                        curr[j + 1] = true;
                    }
                }
            }
            GlobToken::Star => {
                for j in 0..=n {
                    if prev[j] {
                        curr[j] = true;
                    }
                    if curr[j] && j < n && (!slash_aware || t[j] != '/') {
                        curr[j + 1] = true;
                    }
                }
            }
            GlobToken::DoubleStar => {
                let mut seen = false;
                for j in 0..=n {
                    if prev[j] {
                        seen = true;
                    }
                    if seen {
                        curr[j] = true;
                    }
                }
            }
            GlobToken::DoubleStarSlash => {
                let mut seen = false;
                for j in 0..=n {
                    if prev[j] {
                        seen = true;
                        // Match zero directories only at a segment boundary.
                        if j == 0 || t[j - 1] == '/' {
                            curr[j] = true;
                        }
                    }
                    if seen && j < n && t[j] == '/' {
                        curr[j + 1] = true;
                    }
                }
            }
        }
        std::mem::swap(&mut prev, &mut curr);
    }

    prev[n]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nfc_and_special_chars() {
        let rules = IgnoreRules::default();
        let p = validate_and_normalize("!Kava/C# 100% + тест.md", &rules).unwrap();
        assert_eq!(p.path, "!Kava/C# 100% + тест.md");

        // NFD "и" + combining breve -> NFC "й"
        let nfd = "папка/и\u{0306}.md";
        let norm = validate_and_normalize(nfd, &rules).unwrap();
        assert_eq!(norm.path, "папка/й.md");

        // Ordinary dotfiles are allowed.
        let dot = validate_and_normalize(".gitignore", &rules).unwrap();
        assert_eq!(dot.path, ".gitignore");
    }

    #[test]
    fn rejects_invalid_and_windows_names() {
        let rules = IgnoreRules::default();
        for bad in [
            "",
            "/abs.md",
            "trailing/",
            "a//b.md",
            "../secret.md",
            "a/../b.md",
            "a/./b.md",
            "a\\b.md",
            "a:b.md",
            "a*b.md",
            "a?b.md",
            "a<b.md",
            "a>b.md",
            "a|b.md",
            "a\"b.md",
            "CON",
            "con.md",
            "dir/LPT1.txt",
            "nul .md",
            "note.",
            "dir./a.md",
            "note ",
            "dir /a.md",
            "a\x00b.md",
            "a\nb.md",
        ] {
            assert!(
                matches!(
                    validate_and_normalize(bad, &rules),
                    Err(PathError::Invalid(_))
                ),
                "expected Invalid for {bad:?}"
            );
        }

        let long_seg = format!("{}.md", "a".repeat(255));
        assert!(matches!(
            validate_and_normalize(&long_seg, &rules),
            Err(PathError::Invalid(_))
        ));

        let long_path = vec!["a".repeat(100); 11].join("/");
        assert!(matches!(
            validate_and_normalize(&long_path, &rules),
            Err(PathError::Invalid(_))
        ));
    }

    #[test]
    fn rejects_builtin_and_custom_ignores() {
        let rules = IgnoreRules::new(&[
            "**/*.bak".into(),
            "private/".into(),
            "docs/**/draft-*.md".into(),
            "single/*/only.md".into(),
        ])
        .unwrap();
        for ignored in [
            ".obsidian/workspace.json",
            "sub/.git/config",
            ".trash/old.md",
            ".sync-trash/123/a.md",
            ".DS_Store",
            "dir/Thumbs.db",
            "dir/desktop.ini",
            "dir/.nomedia",
            ".NOMEDIA",
            ".Spotlight-V100/Store-V2/index",
            ".Trashes/501/old.md",
            ".fseventsd/fseventsd-uuid",
            ".stfolder",
            ".stversions/note~20260101.md",
            "._note.md",
            "docs/~$budget.xlsx",
            "downloads/archive.zip.crdownload",
            "downloads/file.pdf.part",
            "photo.icloud",
            ".note.md.swp",
            "file.tmp",
            "backup~",
            ".#draft.md",
            "root.bak",
            "notes/old.bak",
            "a/b/c.bak",
            "a/b/c/d/deep.bak",
            "private/secret.md",
            "docs/draft-1.md",
            "docs/a/draft-2.md",
            "docs/a/b/c/draft-3.md",
            "single/x/only.md",
        ] {
            assert!(
                matches!(
                    validate_and_normalize(ignored, &rules),
                    Err(PathError::Ignored(_))
                ),
                "expected Ignored for {ignored:?}"
            );
        }

        for allowed in [
            ".gitignore",
            ".space/def.json",
            "Drawings/sketch.excalidraw.md",
            "board.canvas",
            "a/b/c.md",
            "other/a/draft-1.md",
            "single/x/y/only.md",
            "docs/final.md",
        ] {
            assert!(
                validate_and_normalize(allowed, &rules).is_ok(),
                "expected Allowed for {allowed:?}"
            );
        }
    }
}
