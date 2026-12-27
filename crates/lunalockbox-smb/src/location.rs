use lunalockbox::{Error, Result};
use percent_encoding::percent_decode_str;
use url::Host;

/// An SMB share and optional vault folder, without credentials beyond a username.
pub struct Location {
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) share: String,
    pub(crate) folder: String,
    username: Option<String>,
}

impl Location {
    /// Parse a direct SMB URL with a required share and optional folder.
    /// The host may be an ASCII DNS name, IPv4 address or bracketed IPv6 address.
    pub fn parse(input: &str) -> Result<Self> {
        // Split the original path before any URL parser can normalize away dot segments.
        if input.len() > 8192
            || input.contains(['?', '#', '\\'])
            || input.chars().any(char::is_control)
        {
            return Err(Error::InvalidInput);
        }
        let (authority, path) = input
            .strip_prefix("smb://")
            .and_then(|s| s.split_once('/'))
            .ok_or(Error::InvalidInput)?;
        let (username, server) = match authority.split_once('@') {
            Some((user, server)) => {
                let name = decode(user)?;
                validate_username(&name)?;
                (Some(name), server)
            }
            None => (None, authority),
        };
        let (host, port) = endpoint(server)?;
        let mut parts = path
            .strip_suffix('/')
            .unwrap_or(path)
            .split('/')
            .map(component);
        let share = parts.next().ok_or(Error::InvalidInput)??;
        if share.eq_ignore_ascii_case("IPC$") {
            return Err(Error::InvalidInput);
        }
        let folder = parts.collect::<Result<Vec<_>>>()?.join("\\");
        Ok(Self {
            host,
            port,
            share,
            folder,
            username,
        })
    }

    /// Return the local NAS account supplied in the URL, if present.
    pub fn username(&self) -> Option<&str> {
        self.username.as_deref()
    }
}

fn endpoint(server: &str) -> Result<(String, u16)> {
    let (host, port) = match server.rsplit_once(':') {
        Some((host, port)) if !server.ends_with(']') => {
            let port = port
                .parse::<u16>()
                .ok()
                .filter(|&p| p != 0 && !port.starts_with('+'));
            (host, port.ok_or(Error::InvalidInput)?)
        }
        _ => (server, 445),
    };
    // URL parsers accept numeric shorthand and octal IPv4. Keep addresses unambiguous.
    let name = match Host::parse(host).map_err(|_| Error::InvalidInput)? {
        Host::Ipv6(ip) => format!("[{ip}]"),
        Host::Ipv4(ip) if ip.to_string() == host => host.to_owned(),
        Host::Domain(name) if name.eq_ignore_ascii_case(host) && valid_dns_name(&name) => name,
        _ => return Err(Error::InvalidInput),
    };
    Ok((name, port))
}

fn valid_dns_name(name: &str) -> bool {
    name.len() <= 253
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn decode(raw: &str) -> Result<String> {
    // percent_decode_str otherwise preserves malformed escapes literally.
    if raw.match_indices('%').any(|(i, _)| {
        raw.as_bytes()
            .get(i + 1..i + 3)
            .is_none_or(|digits| !digits.iter().all(u8::is_ascii_hexdigit))
    }) {
        return Err(Error::InvalidInput);
    }
    percent_decode_str(raw)
        .decode_utf8()
        .map(|s| s.into_owned())
        .map_err(|_| Error::InvalidInput)
}

fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.trim() == s
        && s.encode_utf16().count() <= 255
        && !s.contains(['/', '\\', ':', '*', '?', '"', '<', '>', '|'])
        && !s.chars().any(char::is_control)
}

pub(crate) fn validate_username(user: &str) -> Result<()> {
    if !valid_name(user) || user.contains(['@', ';']) {
        return Err(Error::InvalidInput);
    }
    Ok(())
}

fn component(raw: &str) -> Result<String> {
    let s = decode(raw)?;
    // Keep this a live share path. Samba can interpret @GMT- tokens as snapshots.
    if !valid_name(&s)
        || s.ends_with('.')
        || s.get(..5).is_some_and(|p| p.eq_ignore_ascii_case("@GMT-"))
    {
        return Err(Error::InvalidInput);
    }
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_share_root_and_decodes_components_once() {
        let root = Location::parse("smb://user@192.0.2.1/shared/").unwrap();
        assert_eq!(root.username(), Some("user"));
        assert_eq!((root.host.as_str(), root.port), ("192.0.2.1", 445));
        assert_eq!(root.share, "shared");
        assert!(root.folder.is_empty());
        let nested =
            Location::parse("smb://A%20B@NAS.example:1445/My%20Share/%C3%A9/%2520").unwrap();
        assert_eq!(nested.username(), Some("A B"));
        assert_eq!((nested.host.as_str(), nested.port), ("nas.example", 1445));
        assert_eq!(nested.share, "My Share");
        assert_eq!(nested.folder, "é\\%20");
        let ipv6 = Location::parse("smb://[::1]:1445/share").unwrap();
        assert_eq!(ipv6.username(), None);
        assert_eq!((ipv6.host.as_str(), ipv6.port), ("[::1]", 1445));
    }

    #[test]
    fn rejects_passwords_and_ambiguous_authorities() {
        for authority in [
            "user:pass@nas",
            "user:@nas",
            "user%3Apass@nas",
            "user@host@nas",
            "@nas",
            "u%00@nas",
            "u%5Cv@nas",
            "u%40v@nas",
            "domain;u@nas",
            "",
            "%6eas",
            "a..b",
            "a b",
            "nas:",
            "nas:+445",
            "nas:0",
            "nas:65536",
            "127.1",
            "0177.0.0.1",
            "2130706433",
            "::1",
            "nas\\evil",
            "nas\n",
        ] {
            assert!(Location::parse(&format!("smb://{authority}/share")).is_err());
        }
    }

    #[test]
    fn rejects_traversal_and_ambiguous_paths() {
        for path in [
            "",
            "/",
            "/share",
            "ipc$",
            "iPC%24/folder",
            "x//",
            "x//y",
            "x/../y",
            "x/%2e",
            "x/.%2E/y",
            "x/a%2fb",
            "x/a%5Cb",
            "x/a:b",
            "x/a%3Ab",
            "x/a.",
            "x/a%20",
            "x/%00",
            "x/%7f",
            "x/%ff",
            "x/%",
            "x/%1",
            "x/%g1",
            "x/a?b",
            "x/a#b",
            "x/a*",
            "x/@GMT-2026.01.01-00.00.00",
        ] {
            assert!(Location::parse(&format!("smb://nas/{path}")).is_err());
        }
        assert!(Location::parse("file://nas/share").is_err());
        assert!(Location::parse("smb://nas").is_err());
        assert!(Location::parse(&format!("smb://nas/{}", "a".repeat(256))).is_err());
    }
}
