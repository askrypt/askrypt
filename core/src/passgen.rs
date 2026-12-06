use rand::RngExt;
use rand::seq::SliceRandom;

const LOWERCASE: &str = "abcdefghijklmnopqrstuvwxyz";
const UPPERCASE: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const NUMBERS: &str = "0123456789";
const SYMBOLS: &str = "!@#$%^&*()_+-=[]{}|;:,.<>?";

#[derive(Debug, Clone)]
pub struct PasswordGenConfig {
    pub length: usize,
    pub use_uppercase: bool,
    pub use_lowercase: bool,
    pub use_numbers: bool,
    pub use_symbols: bool,
}

impl Default for PasswordGenConfig {
    fn default() -> Self {
        Self {
            length: 20,
            use_uppercase: true,
            use_lowercase: true,
            use_numbers: true,
            use_symbols: true,
        }
    }
}

impl PasswordGenConfig {
    pub const MIN_LENGTH: usize = 8;
    pub const MAX_LENGTH: usize = 100;

    pub fn set_length(&mut self, length: usize) {
        self.length = length.clamp(Self::MIN_LENGTH, Self::MAX_LENGTH);
    }

    /// The selected sets, in a fixed order (lowercase, uppercase, numbers,
    /// symbols).
    fn selected_sets(&self) -> Vec<Vec<char>> {
        [
            (self.use_lowercase, LOWERCASE),
            (self.use_uppercase, UPPERCASE),
            (self.use_numbers, NUMBERS),
            (self.use_symbols, SYMBOLS),
        ]
        .into_iter()
        .filter(|(on, _)| *on)
        .map(|(_, set)| set.chars().collect())
        .collect()
    }

    pub fn has_valid_options(&self) -> bool {
        self.use_uppercase || self.use_lowercase || self.use_numbers || self.use_symbols
    }
}

/// A password of `config.length` characters holding at least one character
/// of every selected set (when the length allows it — it always does within
/// the `MIN_LENGTH` clamp). One character is drawn from each set, the rest
/// uniformly from their union, then the whole is shuffled so the guaranteed
/// characters sit at random positions.
pub fn generate_password(config: &PasswordGenConfig) -> Result<String, String> {
    if !config.has_valid_options() {
        return Err("At least one character type must be selected".to_string());
    }

    let sets = config.selected_sets();
    let charset: Vec<char> = sets.concat();
    if charset.is_empty() {
        return Err("No character set available".to_string());
    }

    let mut rng = rand::rng();
    let mut password: Vec<char> = sets
        .iter()
        .take(config.length)
        .map(|set| set[rng.random_range(0..set.len())])
        .collect();
    while password.len() < config.length {
        password.push(charset[rng.random_range(0..charset.len())]);
    }
    password.shuffle(&mut rng);

    Ok(password.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_config() {
        let config = PasswordGenConfig::default();
        assert_eq!(config.length, 20);
        assert!(config.use_uppercase);
        assert!(config.use_lowercase);
        assert!(config.use_numbers);
        assert!(config.use_symbols);
    }

    #[test]
    fn test_generate_password_length() {
        let config = PasswordGenConfig::default();
        let password = generate_password(&config).unwrap();
        assert_eq!(password.len(), 20);
    }

    #[test]
    fn test_generate_password_min_length() {
        let mut config = PasswordGenConfig::default();
        config.set_length(5); // Should clamp to MIN_LENGTH
        assert_eq!(config.length, PasswordGenConfig::MIN_LENGTH);
    }

    #[test]
    fn test_generate_password_max_length() {
        let mut config = PasswordGenConfig::default();
        config.set_length(150); // Should clamp to MAX_LENGTH
        assert_eq!(config.length, PasswordGenConfig::MAX_LENGTH);
    }

    #[test]
    fn test_every_selected_set_is_present() {
        let sets = [LOWERCASE, UPPERCASE, NUMBERS, SYMBOLS];
        for mask in 1u8..16 {
            let config = PasswordGenConfig {
                length: PasswordGenConfig::MIN_LENGTH,
                use_lowercase: mask & 1 != 0,
                use_uppercase: mask & 2 != 0,
                use_numbers: mask & 4 != 0,
                use_symbols: mask & 8 != 0,
            };
            for _ in 0..500 {
                let password = generate_password(&config).unwrap();
                assert_eq!(password.chars().count(), config.length);
                for (bit, set) in sets.iter().enumerate() {
                    let on = mask & (1 << bit) != 0;
                    let present = password.chars().any(|c| set.contains(c));
                    assert_eq!(on, present, "mask {mask:04b}, set {set}: {password}");
                }
            }
        }
    }

    #[test]
    fn test_no_options_selected() {
        let config = PasswordGenConfig {
            length: 20,
            use_uppercase: false,
            use_lowercase: false,
            use_numbers: false,
            use_symbols: false,
        };
        let result = generate_password(&config);
        assert!(result.is_err());
    }
}
