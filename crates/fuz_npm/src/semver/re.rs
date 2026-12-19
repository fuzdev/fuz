//! node-semver's grammar, transcribed from its `internal/re.js`.
//!
//! Each source string is built from the same fragments, in the same order,
//! as there; [`safe`] is its `makeSafeRegex`, which bounds `\s`, `\d`, and
//! the identifier class. node-semver matches with the bounded forms
//! everywhere except the build-metadata stripper (`Patterns::build_strip`). The
//! range length cap makes the bounds unreachable in practice, but keeping
//! them means the patterns are node's, character for character.

use std::sync::LazyLock;

use super::pattern::Pattern;

/// node-semver's `MAX_LENGTH`: the longest version string it parses.
pub(super) const MAX_LENGTH: usize = 256;
const MAX_SAFE_BUILD_LENGTH: usize = MAX_LENGTH - 6;
const LETTERDASHNUMBER: &str = "[a-zA-Z0-9-]";

/// `makeSafeRegex`.
fn safe(value: &str) -> String {
    let mut value = value.to_string();
    for (token, max) in [
        ("\\s", 1),
        ("\\d", MAX_LENGTH),
        (LETTERDASHNUMBER, MAX_SAFE_BUILD_LENGTH),
    ] {
        value = value
            .split(&format!("{token}*"))
            .collect::<Vec<_>>()
            .join(&format!("{token}{{0,{max}}}"));
        value = value
            .split(&format!("{token}+"))
            .collect::<Vec<_>>()
            .join(&format!("{token}{{1,{max}}}"));
    }
    value
}

/// The source strings, by node-semver's token names.
struct Src {
    full: String,
    loose: String,
    build: String,
    xrange: String,
    xrange_loose: String,
    tilde_trim: String,
    tilde: String,
    tilde_loose: String,
    caret_trim: String,
    caret: String,
    caret_loose: String,
    comparator: String,
    comparator_loose: String,
    comparator_trim: String,
    hyphen_range: String,
    hyphen_range_loose: String,
    star: String,
    gte0: String,
}

fn sources() -> Src {
    let numeric_identifier = "0|[1-9]\\d*";
    let numeric_identifier_loose = "\\d+";
    let non_numeric_identifier = format!("\\d*[a-zA-Z-]{LETTERDASHNUMBER}*");
    let main_version =
        format!("({numeric_identifier})\\.({numeric_identifier})\\.({numeric_identifier})");
    let main_version_loose = format!(
        "({numeric_identifier_loose})\\.({numeric_identifier_loose})\\.({numeric_identifier_loose})"
    );
    let prerelease_identifier = format!("(?:{non_numeric_identifier}|{numeric_identifier})");
    let prerelease_identifier_loose =
        format!("(?:{non_numeric_identifier}|{numeric_identifier_loose})");
    let prerelease = format!("(?:-({prerelease_identifier}(?:\\.{prerelease_identifier})*))");
    let prerelease_loose =
        format!("(?:-?({prerelease_identifier_loose}(?:\\.{prerelease_identifier_loose})*))");
    let build_identifier = format!("{LETTERDASHNUMBER}+");
    let build = format!("(?:\\+({build_identifier}(?:\\.{build_identifier})*))");
    let full_plain = format!("v?{main_version}{prerelease}?{build}?");
    let loose_plain = format!("[v=\\s]*{main_version_loose}{prerelease_loose}?{build}?");
    let gtlt = "((?:<|>)?=?)";
    let xrange_identifier_loose = format!("{numeric_identifier_loose}|x|X|\\*");
    let xrange_identifier = format!("{numeric_identifier}|x|X|\\*");
    let xrange_plain = format!(
        "[v=\\s]*({xrange_identifier})(?:\\.({xrange_identifier})(?:\\.({xrange_identifier})(?:{prerelease})?{build}?)?)?"
    );
    let xrange_plain_loose = format!(
        "[v=\\s]*({xrange_identifier_loose})(?:\\.({xrange_identifier_loose})(?:\\.({xrange_identifier_loose})(?:{prerelease_loose})?{build}?)?)?"
    );
    let lone_tilde = "(?:~>?)";
    let lone_caret = "(?:\\^)";
    Src {
        full: format!("^{full_plain}$"),
        loose: format!("^{loose_plain}$"),
        xrange: format!("^{gtlt}\\s*{xrange_plain}$"),
        xrange_loose: format!("^{gtlt}\\s*{xrange_plain_loose}$"),
        tilde_trim: format!("(\\s*){lone_tilde}\\s+"),
        tilde: format!("^{lone_tilde}{xrange_plain}$"),
        tilde_loose: format!("^{lone_tilde}{xrange_plain_loose}$"),
        caret_trim: format!("(\\s*){lone_caret}\\s+"),
        caret: format!("^{lone_caret}{xrange_plain}$"),
        caret_loose: format!("^{lone_caret}{xrange_plain_loose}$"),
        comparator_loose: format!("^{gtlt}\\s*({loose_plain})$|^$"),
        comparator: format!("^{gtlt}\\s*({full_plain})$|^$"),
        comparator_trim: format!("(\\s*){gtlt}\\s*({loose_plain}|{xrange_plain})"),
        hyphen_range: format!("^\\s*({xrange_plain})\\s+-\\s+({xrange_plain})\\s*$"),
        hyphen_range_loose: format!(
            "^\\s*({xrange_plain_loose})\\s+-\\s+({xrange_plain_loose})\\s*$"
        ),
        star: "(<|>)?=?\\s*\\*".to_string(),
        gte0: "^\\s*>=\\s*0\\.0\\.0\\s*$".to_string(),
        build,
    }
}

/// The compiled patterns, strict and loose where node-semver has both.
pub(super) struct Patterns {
    pub(super) full: Pattern,
    pub(super) loose: Pattern,
    pub(super) build: Pattern,
    /// `BUILDSTRIPRE`: the unbounded build pattern, applied globally.
    pub(super) build_strip: Pattern,
    pub(super) xrange: [Pattern; 2],
    pub(super) tilde_trim: Pattern,
    pub(super) tilde: [Pattern; 2],
    pub(super) caret_trim: Pattern,
    pub(super) caret: [Pattern; 2],
    pub(super) comparator: [Pattern; 2],
    pub(super) comparator_trim: Pattern,
    pub(super) hyphen_range: [Pattern; 2],
    pub(super) star: Pattern,
    pub(super) gte0: Pattern,
}

fn compile_all() -> Result<Patterns, String> {
    let s = sources();
    let c = |src: &str| Pattern::new(&safe(src)).map_err(|e| format!("{src}: {e}"));
    Ok(Patterns {
        full: c(&s.full)?,
        loose: c(&s.loose)?,
        build: c(&s.build)?,
        build_strip: Pattern::new(&s.build).map_err(|e| format!("{}: {e}", s.build))?,
        xrange: [c(&s.xrange)?, c(&s.xrange_loose)?],
        tilde_trim: c(&s.tilde_trim)?,
        tilde: [c(&s.tilde)?, c(&s.tilde_loose)?],
        caret_trim: c(&s.caret_trim)?,
        caret: [c(&s.caret)?, c(&s.caret_loose)?],
        comparator: [c(&s.comparator)?, c(&s.comparator_loose)?],
        comparator_trim: c(&s.comparator_trim)?,
        hyphen_range: [c(&s.hyphen_range)?, c(&s.hyphen_range_loose)?],
        star: c(&s.star)?,
        gte0: c(&s.gte0)?,
    })
}

static PATTERNS: LazyLock<Patterns> = LazyLock::new(|| {
    #[expect(
        clippy::expect_used,
        reason = "the sources are constants; `patterns_compile` proves they compile"
    )]
    compile_all().expect("node-semver's patterns compile")
});

/// The compiled patterns.
pub(super) fn patterns() -> &'static Patterns {
    &PATTERNS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patterns_compile() {
        compile_all().unwrap();
    }

    #[test]
    fn safe_bounds_quantifiers_like_node() {
        assert_eq!(safe("(\\s*)~\\s+"), "(\\s{0,1})~\\s{1,1}");
        assert_eq!(safe("[1-9]\\d*"), "[1-9]\\d{0,256}");
        assert_eq!(safe("[a-zA-Z0-9-]+"), "[a-zA-Z0-9-]{1,250}");
        // `[v=\s]*` is not `\s*`, so it stays unbounded, as in node-semver.
        assert_eq!(safe("[v=\\s]*"), "[v=\\s]*");
    }
}
