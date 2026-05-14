/// Luhn checksum — credit card numbers.
pub fn luhn_check(input: &str) -> bool {
    let digits: Vec<u32> = input.chars().filter_map(|c| c.to_digit(10)).collect();
    if digits.len() < 13 || digits.len() > 19 {
        return false;
    }
    let mut sum = 0u32;
    let mut alternate = false;
    for &d in digits.iter().rev() {
        let mut n = d;
        if alternate {
            n *= 2;
            if n > 9 {
                n -= 9;
            }
        }
        sum += n;
        alternate = !alternate;
    }
    sum % 10 == 0
}

/// US SSN structural validation (excludes 000/666/9xx area, 00 group, 0000 serial).
pub fn ssn_check(input: &str) -> bool {
    let digits: String = input.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() != 9 {
        return false;
    }
    let area: u32 = digits[0..3].parse().unwrap_or(0);
    let group: u32 = digits[3..5].parse().unwrap_or(0);
    let serial: u32 = digits[5..9].parse().unwrap_or(0);
    if area == 0 || area == 666 || area >= 900 {
        return false;
    }
    if group == 0 || serial == 0 {
        return false;
    }
    true
}

pub(crate) fn run(name: &str, value: &str) -> bool {
    match name {
        "luhn" => luhn_check(value),
        "ssn" => ssn_check(value),
        // Unknown validator: don't silently pass — but don't fail loud either.
        // Default to true so a typo'd validator doesn't drop all findings.
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn luhn_valid_visa() {
        assert!(luhn_check("4532015112830366"));
    }

    #[test]
    fn luhn_invalid() {
        assert!(!luhn_check("4532015112830367"));
    }

    #[test]
    fn ssn_valid() {
        assert!(ssn_check("123-45-6789"));
    }

    #[test]
    fn ssn_invalid_area() {
        assert!(!ssn_check("666-45-6789"));
        assert!(!ssn_check("000-45-6789"));
        assert!(!ssn_check("900-45-6789"));
    }
}
