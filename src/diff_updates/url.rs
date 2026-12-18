use std::net::Ipv6Addr;

use crate::errors::{DiffUpdateError, DiffUpdateErrorKind};

use super::DiffPath;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct CanonicalBaseUrl {
    prefix: String,
    directory: String,
    source: String,
}

impl CanonicalBaseUrl {
    pub(super) fn parse(value: &str) -> Result<Self, DiffUpdateError> {
        parse_base(value)
    }

    pub(super) fn canonical(&self) -> String {
        self.source.clone()
    }

    pub(super) fn resolve(&self, path: &DiffPath) -> Result<String, DiffUpdateError> {
        if path.is_absolute() {
            return Ok(CanonicalBaseUrl::parse(path.reference())?.canonical());
        }
        let reference = path.relative_reference();
        let merged = if reference.starts_with('/') {
            reference.to_owned()
        } else {
            format!("{}{}", self.directory, reference)
        };
        let normalized = normalize_path(&merged)?;
        Ok(format!("{}{}", self.prefix, normalized))
    }
}

fn parse_base(value: &str) -> Result<CanonicalBaseUrl, DiffUpdateError> {
    if value.is_empty()
        || !value.is_ascii()
        || value
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte == b' ')
    {
        return Err(invalid_url(value, "URL must be non-empty admitted ASCII"));
    }
    if value.contains(['?', '#', '\\', '%']) {
        return Err(invalid_url(
            value,
            "URL queries, fragments, backslashes, and percent escapes are unsupported",
        ));
    }
    let (scheme_text, remainder) = value
        .split_once("://")
        .ok_or_else(|| invalid_url(value, "URL must include an http or https authority"))?;
    if remainder.contains("://") {
        return Err(invalid_url(value, "URL contains a second scheme"));
    }
    let scheme = scheme_text.to_ascii_lowercase();
    if !matches!(scheme.as_str(), "http" | "https") {
        return Err(invalid_url(
            value,
            "only http and https resource URLs are admitted",
        ));
    }
    let slash = remainder.find('/').unwrap_or(remainder.len());
    let authority = &remainder[..slash];
    let path = if slash == remainder.len() {
        "/"
    } else {
        &remainder[slash..]
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(invalid_url(
            value,
            "URL authority is missing or contains user info",
        ));
    }
    let canonical_authority = canonical_authority(authority, value)?;
    let normalized_path = normalize_path(path)?;
    let directory = base_directory(&normalized_path);
    Ok(CanonicalBaseUrl {
        source: format!("{scheme}://{canonical_authority}{normalized_path}"),
        prefix: format!("{scheme}://{canonical_authority}"),
        directory: directory.to_owned(),
    })
}

fn canonical_authority(authority: &str, input: &str) -> Result<String, DiffUpdateError> {
    if authority.starts_with('[') {
        let close = authority
            .find(']')
            .ok_or_else(|| invalid_url(input, "IPv6 URL authority is missing `]`"))?;
        let address = authority[1..close]
            .parse::<Ipv6Addr>()
            .map_err(|_| invalid_url(input, "IPv6 URL host is invalid"))?;
        let suffix = &authority[close + 1..];
        let port =
            if suffix.is_empty() {
                None
            } else {
                Some(suffix.strip_prefix(':').ok_or_else(|| {
                    invalid_url(input, "IPv6 URL authority has an invalid suffix")
                })?)
            };
        return with_port(format!("[{address}]"), port, input);
    }
    if authority.matches(':').count() > 1 {
        return Err(invalid_url(input, "IPv6 URL hosts must use brackets"));
    }
    let (host, port) = authority
        .split_once(':')
        .map_or((authority, None), |(host, port)| (host, Some(port)));
    if host.is_empty()
        || !host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
    {
        return Err(invalid_url(
            input,
            "URL host is outside the admitted ASCII policy",
        ));
    }
    with_port(host.to_ascii_lowercase(), port, input)
}

fn with_port(host: String, port: Option<&str>, input: &str) -> Result<String, DiffUpdateError> {
    let Some(port) = port else {
        return Ok(host);
    };
    if port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(invalid_url(input, "URL port must be decimal"));
    }
    let parsed = port
        .parse::<u16>()
        .map_err(|_| invalid_url(input, "URL port is outside 1..=65535"))?;
    if parsed == 0 {
        return Err(invalid_url(input, "URL port must be non-zero"));
    }
    let scheme = input.get(..input.find(':').unwrap_or(0)).unwrap_or("");
    let default = scheme.eq_ignore_ascii_case("http") && parsed == 80
        || scheme.eq_ignore_ascii_case("https") && parsed == 443;
    if default {
        Ok(host)
    } else {
        Ok(format!("{host}:{parsed}"))
    }
}

fn normalize_path(path: &str) -> Result<String, DiffUpdateError> {
    if !path.starts_with('/') {
        return Err(DiffUpdateError::new(
            DiffUpdateErrorKind::InvalidUrl,
            "resolved URL path must be root-relative",
        ));
    }
    let trailing_directory = path.ends_with('/') || path.ends_with("/.") || path.ends_with("/..");
    let mut segments = Vec::new();
    for component in path.split('/') {
        match component {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            component => segments.push(component),
        }
    }
    let mut normalized = format!("/{}", segments.join("/"));
    if trailing_directory && normalized != "/" {
        normalized.push('/');
    }
    Ok(normalized)
}

fn base_directory(path: &str) -> &str {
    path.rfind('/').map_or("/", |slash| &path[..=slash])
}

fn invalid_url(url: &str, message: &str) -> DiffUpdateError {
    DiffUpdateError::new(
        DiffUpdateErrorKind::InvalidUrl,
        format!("{message}: `{url}`"),
    )
}
