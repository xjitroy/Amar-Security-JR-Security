//! Isolated local YARA-X compatibility probe. This is NOT an antivirus ruleset.
//! No network client, external metadata, APK upload, rule download or automatic deletion.
use std::time::Duration;

pub const MAX_INPUT: usize = 32 * 1024 * 1024;
pub const MAX_RULES: usize = 64 * 1024;

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Matched(usize),
    NoMatch,
    Unavailable,
}

pub fn inspect_local(source: &str, bytes: &[u8]) -> Outcome {
    if source.is_empty() || source.len() > MAX_RULES || bytes.len() > MAX_INPUT {
        return Outcome::Unavailable;
    }
    // Only owner-reviewed embedded source is admitted in this qualification crate.
    let mut compiler = yara_x::Compiler::new();
    if compiler.add_source(source).is_err() {
        return Outcome::Unavailable;
    }
    let rules = compiler.build();
    let mut scanner = yara_x::Scanner::new(&rules);
    scanner.set_timeout(Duration::from_secs(3));
    scanner.max_matches_per_pattern(32);
    match scanner.scan(bytes) {
        Ok(result) => {
            let count = result.matching_rules().len();
            if count == 0 { Outcome::NoMatch } else { Outcome::Matched(count) }
        }
        Err(_) => Outcome::Unavailable,
    }
}

// A harmless, artificial marker for qualification only. Never distribute as malware evidence.
pub const FIXTURE_RULE: &str = r#"rule qualification_marker {
  strings:
    $marker = "AMAR_SECURITY_LOCAL_TEST_ONLY"
  condition:
    $marker
}"#;

pub fn self_check() -> bool {
    inspect_local(FIXTURE_RULE, b"AMAR_SECURITY_LOCAL_TEST_ONLY") == Outcome::Matched(1)
        && inspect_local(FIXTURE_RULE, b"ordinary text") == Outcome::NoMatch
        && inspect_local("not a valid rule", b"ordinary text") == Outcome::Unavailable
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn local_fixture_and_invalid_rule() { assert!(self_check()); }
    #[test]
    fn bounds() {
        assert_eq!(inspect_local("", b"x"), Outcome::Unavailable);
        assert_eq!(inspect_local(&"a".repeat(MAX_RULES + 1), b"x"), Outcome::Unavailable);
        assert_eq!(inspect_local(FIXTURE_RULE, &vec![0; MAX_INPUT + 1]), Outcome::Unavailable);
    }
    #[test]
    fn dex_module_compiles_and_non_dex_is_not_a_match() {
        let rule = r#"import "dex" rule dex_probe { condition: dex.header.magic == "dex\n035\x00" }"#;
        assert_eq!(inspect_local(rule, b"ordinary text"), Outcome::NoMatch);
    }
}
