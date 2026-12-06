//! The rules a new password must meet: the administrator's length and character requirements,
//! and a check against passwords that are guessed first.

use std::{collections::HashSet, sync::LazyLock};

use crate::settings::Runtime;

pub const MAX_LEN: usize = 256;

/// The most common passwords, in their plain form: lower case, without the digits and marks
/// people add at the ends.
static COMMON: LazyLock<HashSet<&'static str>> = LazyLock::new(|| include_str!("common_passwords.txt").lines().map(str::trim).filter(|line| !line.is_empty()).collect());

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    pub min_length: usize,
    pub lowercase: bool,
    pub uppercase: bool,
    pub digit: bool,
    pub symbol: bool,
    pub reject_weak: bool,
}

impl Policy {
    pub fn from_settings(rt: &Runtime) -> Self {
        Policy {
            min_length: usize::try_from(rt.password_min_length).unwrap_or(10),
            lowercase: rt.password_require_lowercase,
            uppercase: rt.password_require_uppercase,
            digit: rt.password_require_digit,
            symbol: rt.password_require_symbol,
            reject_weak: rt.password_reject_weak,
        }
    }

    /// Whether `password` may be set for the account `email`.
    pub fn check(&self, password: &str, email: &str) -> Result<(), String> {
        if password.chars().count() < self.min_length {
            return Err(format!("password must be at least {} characters long", self.min_length));
        }
        if password.len() > MAX_LEN {
            return Err("password is too long".into());
        }
        if password.chars().any(char::is_control) {
            return Err("password must not contain control characters".into());
        }
        for (needed, found, what) in [
            (self.lowercase, password.chars().any(char::is_lowercase), "a lowercase letter"),
            (self.uppercase, password.chars().any(char::is_uppercase), "an uppercase letter"),
            (self.digit, password.chars().any(char::is_numeric), "a digit"),
            (self.symbol, password.chars().any(|c| !c.is_alphanumeric()), "a symbol"),
        ] {
            if needed && !found {
                return Err(format!("password must contain {what}"));
            }
        }
        if self.reject_weak && is_weak(password, email) {
            return Err("password is too easy to guess: avoid common passwords, repeated or sequential characters and parts of your own address".into());
        }
        Ok(())
    }
}

/// Letters and digits only, lower case, with the usual look-alike substitutions undone
/// (`p@55w0rd` is `password`).
fn plain_and_leet(password: &str) -> (String, String) {
    let plain: String = password.chars().filter(|c| c.is_alphanumeric()).flat_map(char::to_lowercase).collect();
    let leet = password
        .chars()
        .map(|c| match c {
            '@' | '4' => 'a',
            '$' | '5' => 's',
            '0' => 'o',
            '3' => 'e',
            '7' | '+' => 't',
            '1' | '|' => 'i',
            other => other,
        })
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect();
    (plain, leet)
}

fn is_common(core: &str) -> bool {
    let trimmed = core.trim_matches(|c: char| c.is_ascii_digit());
    let stripped_end = core.trim_end_matches(|c: char| c.is_ascii_digit());
    let stripped_start = core.trim_start_matches(|c: char| c.is_ascii_digit());
    [core, trimmed, stripped_end, stripped_start].into_iter().any(|candidate| !candidate.is_empty() && COMMON.contains(candidate))
}

/// One character, or a short group of them, repeated all the way (`aaaaaaaa`, `abcabcabc`).
fn is_repetition(core: &[char]) -> bool {
    (1..=core.len() / 2).any(|unit| core.len().is_multiple_of(unit) && core.chunks(unit).all(|chunk| chunk == &core[..unit]))
}

/// Every character one step from the one before it (`12345678`, `abcdefgh`, `87654321`).
fn is_sequence(core: &[char]) -> bool {
    // Digits wrap around: 8901 goes on.
    let up = |from: char, to: char| to as i64 - from as i64 == 1 || (from == '9' && to == '0');
    core.len() >= 4 && (core.windows(2).all(|w| up(w[0], w[1])) || core.windows(2).all(|w| up(w[1], w[0])))
}

pub fn is_weak(password: &str, email: &str) -> bool {
    let (plain, leet) = plain_and_leet(password);
    if plain.is_empty() {
        // Nothing but symbols: only the pattern checks make sense.
        let chars: Vec<char> = password.chars().collect();
        return is_repetition(&chars) || is_sequence(&chars);
    }
    let (plain_chars, leet_chars): (Vec<char>, Vec<char>) = (plain.chars().collect(), leet.chars().collect());
    let distinct: HashSet<char> = plain_chars.iter().copied().collect();
    if distinct.len() <= 2 || is_repetition(&plain_chars) || is_sequence(&plain_chars) || is_sequence(&leet_chars) {
        return true;
    }
    if is_common(&plain) || is_common(&leet) {
        return true;
    }
    // Parts of the account's own address: what an attacker tries after the owner's name.
    let address = email.to_lowercase();
    let (local, domain) = address.split_once('@').unwrap_or((address.as_str(), ""));
    let local: String = local.chars().filter(|c| c.is_alphanumeric()).collect();
    let label: String = domain.split('.').next().unwrap_or("").chars().filter(|c| c.is_alphanumeric()).collect();
    [local, label].iter().any(|part| part.chars().count() >= 4 && (plain.contains(part.as_str()) || leet.contains(part.as_str())))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> Policy {
        Policy { min_length: 10, lowercase: false, uppercase: false, digit: false, symbol: false, reject_weak: true }
    }

    #[test]
    fn length_and_characters() {
        let strong = "tulip-Harbor-47";
        assert!(policy().check(strong, "bob@example.org").is_ok());
        assert!(policy().check("short", "bob@example.org").unwrap_err().contains("at least 10"));
        assert!(policy().check("with\nnewline!!", "bob@example.org").is_err());
        assert!(policy().check(&"x1y2".repeat(MAX_LEN), "bob@example.org").unwrap_err().contains("too long"));
        let strict = Policy { min_length: 14, lowercase: true, uppercase: true, digit: true, symbol: true, ..policy() };
        assert!(strict.check("Tulip-Har-47", "bob@example.org").unwrap_err().contains("at least 14"));
        for (password, missing) in [("TULIP-HARBOR-4711", "lowercase"), ("tulip-harbor-4711", "uppercase"), ("Tulip-Harbor-Lamp", "digit"), ("TulipHarbor4711x", "symbol")] {
            let error = strict.check(password, "bob@example.org").unwrap_err();
            assert!(error.contains(missing), "{password}: {error}");
        }
        assert!(strict.check("Tulip-Harbor-4711", "bob@example.org").is_ok());
    }

    #[test]
    fn weak_passwords_are_refused_unless_the_check_is_off() {
        for weak in ["password123", "Password1234", "P@ssw0rd!!!", "qwertyuiop", "1q2w3e4r5t", "12345678901", "aaaaaaaaaaaa", "abcdefghijkl", "abcabcabcabc", "letmein2024!", "L3tM3In!!!!", "welcome-1234", "!!!!!!!!!!!!"] {
            assert!(is_weak(weak, "bob@example.org"), "{weak}");
            assert!(policy().check(weak, "bob@example.org").is_err(), "{weak}");
        }
        // The address of the account, and the name of its domain.
        assert!(is_weak("Alexandra-2024!", "alexandra@example.org"));
        assert!(is_weak("my-example-secret", "bob@example.org"));
        assert!(!is_weak("bob-tulip-harbor-47", "bob@example.org"), "short names are not held against the password");
        for fine in ["tulip-Harbor-47", "correct horse battery", "Zk9#vPq2!mLx", "gefährlich-schön-4711"] {
            assert!(!is_weak(fine, "bob@example.org"), "{fine}");
        }
        let off = Policy { reject_weak: false, ..policy() };
        assert!(off.check("password123", "bob@example.org").is_ok());
    }
}
