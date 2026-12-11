use std::net::{Ipv4Addr, Ipv6Addr};

use unicode_normalization::UnicodeNormalization;

pub fn validate_address(address: &str, smtputf8: bool) -> Result<String, String> {
    let address = strip_source_route(address);
    if address.is_empty() || address == "<>" {
        return Ok(String::new());
    }
    if address.len() > 254 {
        return Err("address is too long".into());
    }
    let Some((local, domain)) = address.rsplit_once('@') else {
        return Err("address must contain @".into());
    };
    if local.is_empty() || local.len() > 64 {
        return Err("invalid local part length".into());
    }
    if !smtputf8 && !local.is_ascii() {
        return Err("SMTPUTF8 is required for the local part".into());
    }
    let quoted = local.starts_with('"') && local.ends_with('"') && local.len() >= 2;
    if quoted {
        validate_quoted_local(&local[1..local.len() - 1])?;
    } else {
        validate_dot_atom(local, smtputf8)?;
    }
    let local = if quoted {
        local.to_string()
    } else {
        local.nfc().collect::<String>()
    };
    let domain = normalize_domain(domain, smtputf8)?;
    Ok(format!("{local}@{domain}"))
}

fn strip_source_route(address: &str) -> String {
    let address = address.trim();
    if !address.starts_with('@') {
        return address.to_string();
    }
    let mut in_quote = false;
    let mut escaped = false;
    let mut bracket_depth = 0usize;
    for (index, character) in address.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_quote {
            match character {
                '\\' => escaped = true,
                '"' => in_quote = false,
                _ => {}
            }
            continue;
        }
        match character {
            '"' => in_quote = true,
            '[' => bracket_depth += 1,
            ']' => bracket_depth = bracket_depth.saturating_sub(1),
            ':' if bracket_depth == 0 => return address[index + 1..].to_string(),
            _ => {}
        }
    }
    address.to_string()
}

fn validate_dot_atom(local: &str, smtputf8: bool) -> Result<(), String> {
    if local.starts_with('.') || local.ends_with('.') || local.contains("..") {
        return Err("invalid dot placement in local part".into());
    }
    if !local
        .chars()
        .all(|character| character == '.' || is_atext(character, smtputf8))
    {
        return Err("invalid character in local part".into());
    }
    Ok(())
}

fn is_atext(character: char, smtputf8: bool) -> bool {
    if character.is_ascii_alphanumeric() {
        return true;
    }
    if character.is_ascii() {
        return matches!(
            character,
            '!' | '#'
                | '$'
                | '%'
                | '&'
                | '\''
                | '*'
                | '+'
                | '-'
                | '/'
                | '='
                | '?'
                | '^'
                | '_'
                | '`'
                | '{'
                | '|'
                | '}'
                | '~'
        );
    }
    smtputf8 && !character.is_control() && !character.is_whitespace()
}

fn validate_quoted_local(inner: &str) -> Result<(), String> {
    let mut escaped = false;
    for character in inner.chars() {
        if escaped {
            if character == '\r' || character == '\n' || character.is_control() {
                return Err("invalid character in quoted local part".into());
            }
            escaped = false;
            continue;
        }
        match character {
            '\\' => escaped = true,
            '"' => return Err("invalid quote in quoted local part".into()),
            character if character == '\r' || character == '\n' => {
                return Err("invalid character in quoted local part".into());
            }
            character if character.is_control() => {
                return Err("invalid character in quoted local part".into());
            }
            _ => {}
        }
    }
    if escaped {
        return Err("trailing escape in quoted local part".into());
    }
    Ok(())
}

fn normalize_domain(domain: &str, smtputf8: bool) -> Result<String, String> {
    let domain = domain.trim_end_matches('.');
    if let Some(literal) = domain
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
    {
        return normalize_literal(literal);
    }
    if !smtputf8 && !domain.is_ascii() {
        return Err("SMTPUTF8 is required for the domain".into());
    }
    let ascii = idna::domain_to_ascii(domain).map_err(|_| "invalid IDNA domain")?;
    if ascii.is_empty() || ascii.len() > 253 {
        return Err("invalid domain length".into());
    }
    if ascii
        .split('.')
        .any(|label| label.is_empty() || label.len() > 63)
    {
        return Err("invalid domain label".into());
    }
    Ok(ascii)
}

fn normalize_literal(literal: &str) -> Result<String, String> {
    if let Some((tag, content)) = literal.split_once(':') {
        if tag.eq_ignore_ascii_case("IPv6") {
            content
                .parse::<Ipv6Addr>()
                .map_err(|_| "invalid IPv6 address literal")?;
            return Ok(format!("[IPv6:{content}]"));
        }
        if is_standardized_tag(tag) && is_general_literal_content(content) {
            return Ok(format!("[{tag}:{content}]"));
        }
        return Err("invalid general address literal".into());
    }
    literal
        .parse::<Ipv4Addr>()
        .map_err(|_| "invalid IPv4 address literal")?;
    Ok(format!("[{literal}]"))
}

fn is_standardized_tag(tag: &str) -> bool {
    !tag.is_empty()
        && tag.len() <= 63
        && tag
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

fn is_general_literal_content(content: &str) -> bool {
    !content.is_empty()
        && content
            .chars()
            .all(|character| character.is_ascii_graphic() && !matches!(character, '[' | '\\' | ']'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_idna_and_literals() {
        assert_eq!(
            validate_address("user@пример.рф", true).unwrap(),
            "user@xn--e1afmkfd.xn--p1ai"
        );
        assert!(validate_address("user@пример.рф", false).is_err());
        assert_eq!(
            validate_address("user@[127.0.0.1]", false).unwrap(),
            "user@[127.0.0.1]"
        );
        assert!(validate_address("user@[999.1.1.1]", false).is_err());
        assert_eq!(
            validate_address("@a,@b:user@example.com", false).unwrap(),
            "user@example.com"
        );
    }

    #[test]
    fn accepts_quoted_local_part_and_fqdn() {
        assert_eq!(
            validate_address("\"a b\"@example.com.", false).unwrap(),
            "\"a b\"@example.com"
        );
        assert_eq!(
            validate_address("\"a\\\"b\"@example.com", false).unwrap(),
            "\"a\\\"b\"@example.com"
        );
        assert_eq!(validate_address("<>", false).unwrap(), "");
    }

    #[test]
    fn normalizes_unicode_local_part() {
        assert_eq!(
            validate_address("e\u{301}@example.com", true).unwrap(),
            "\u{e9}@example.com"
        );
    }

    #[test]
    fn rejects_broken_addresses() {
        assert!(validate_address("user", false).is_err());
        assert!(validate_address("@example.com", false).is_err());
        assert!(validate_address("user@", false).is_err());
    }

    #[test]
    fn rejects_invalid_dot_atom_local_part() {
        for address in [
            "a..b@example.com",
            ".a@example.com",
            "a.@example.com",
            "a .b@example.com",
            "a(b)@example.com",
            "a<b@example.com",
        ] {
            assert!(
                validate_address(address, false).is_err(),
                "expected rejection for {address}"
            );
        }
        assert!(validate_address("a.b+c@example.com", false).is_ok());
    }

    #[test]
    fn strips_source_route_without_breaking_ipv6_literal() {
        assert_eq!(
            validate_address("@a,@b:user@[IPv6:2001:db8::1]", false).unwrap(),
            "user@[IPv6:2001:db8::1]"
        );
    }

    #[test]
    fn handles_general_address_literals() {
        assert_eq!(
            validate_address("user@[IPv6:2001:db8::1]", false).unwrap(),
            "user@[IPv6:2001:db8::1]"
        );
        assert_eq!(
            validate_address("user@[ipv6:2001:db8::1]", false).unwrap(),
            "user@[IPv6:2001:db8::1]"
        );
        assert_eq!(
            validate_address("user@[X-FOO:bar]", false).unwrap(),
            "user@[X-FOO:bar]"
        );
        assert!(validate_address("user@[IPv6:not-an-address]", false).is_err());
        assert!(validate_address("user@[X-FOO:bad\\content]", false).is_err());
    }
}
