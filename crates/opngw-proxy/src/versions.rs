//! Response headers of API versions (ADR-0028): `Api-Version` for every versioned route,
//! `Deprecation` (RFC 9745), `Sunset` (RFC 8594) and a `Link` to the migration documentation for
//! deprecated versions.

use http::{HeaderMap, HeaderName, HeaderValue};
use opngw_core::config::{RouteVersion, VersionStatus};

/// Request and response header naming the version.
pub static API_VERSION: HeaderName = HeaderName::from_static("api-version");
static DEPRECATION: HeaderName = HeaderName::from_static("deprecation");
static SUNSET: HeaderName = HeaderName::from_static("sunset");

/// An `api-version` query selector that is empty or appears more than once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AmbiguousVersion;

/// Reads the optional `api-version` query selector. It is reserved for version selection and may
/// appear once; duplicate or empty values are ambiguous and are rejected by the gateway.
///
/// # Errors
///
/// Returns [`AmbiguousVersion`] for an empty or repeated selector.
pub fn query_version(query: Option<&str>) -> Result<Option<String>, AmbiguousVersion> {
    let mut versions = query
        .into_iter()
        .flat_map(|query| url::form_urlencoded::parse(query.as_bytes()))
        .filter(|(key, _)| key == "api-version")
        .map(|(_, value)| value.into_owned());
    let Some(version) = versions.next() else {
        return Ok(None);
    };
    if version.trim().is_empty() || versions.next().is_some() {
        return Err(AmbiguousVersion);
    }
    Ok(Some(version.trim().to_owned()))
}

/// Removes the reserved selector before the customer's API receives the request.
#[must_use]
pub fn forwarded_query(query: Option<&str>) -> Option<String> {
    let query = query?;
    let pairs = url::form_urlencoded::parse(query.as_bytes())
        .filter(|(key, _)| key != "api-version")
        .collect::<Vec<_>>();
    if pairs.is_empty() {
        return None;
    }
    Some(
        url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(pairs)
            .finish(),
    )
}

/// Adds the version headers to a response.
pub fn insert_headers(version: &RouteVersion, headers: &mut HeaderMap) {
    if let Ok(name) = HeaderValue::from_str(&version.name) {
        headers.insert(API_VERSION.clone(), name);
    }
    if version.status != VersionStatus::Deprecated {
        return;
    }
    // RFC 9745: a structured-field date; without a known time the version is simply deprecated.
    let deprecation = version
        .deprecated_at
        .map_or_else(|| "@0".to_owned(), |at| format!("@{at}"));
    if let Ok(value) = HeaderValue::from_str(&deprecation) {
        headers.insert(DEPRECATION.clone(), value);
    }
    if let Some(value) = version
        .sunset_at
        .and_then(http_date)
        .and_then(|d| HeaderValue::from_str(&d).ok())
    {
        headers.insert(SUNSET.clone(), value);
    }
    if let Some(value) = version.link.as_ref().and_then(|l| {
        HeaderValue::from_str(&format!("<{l}>; rel=\"deprecation\"; type=\"text/html\"")).ok()
    }) {
        headers.append(http::header::LINK, value);
    }
}

/// An IMF-fixdate (RFC 9110 §5.6.7), e.g. `Sun, 06 Nov 1994 08:49:37 GMT`.
#[must_use]
pub fn http_date(unix: i64) -> Option<String> {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let days = unix.div_euclid(86_400);
    let secs = unix.rem_euclid(86_400);
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    if !(0..=9999).contains(&year) {
        return None;
    }
    let weekday = DAYS[usize::try_from(days.rem_euclid(7)).ok()?];
    let month_name = MONTHS[usize::try_from(month - 1).ok()?];
    Some(format!(
        "{weekday}, {day:02} {month_name} {year} {:02}:{:02}:{:02} GMT",
        secs / 3600,
        secs / 60 % 60,
        secs % 60
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imf_fixdate() {
        assert_eq!(
            http_date(784_111_777).unwrap(),
            "Sun, 06 Nov 1994 08:49:37 GMT"
        );
        assert_eq!(http_date(0).unwrap(), "Thu, 01 Jan 1970 00:00:00 GMT");
        assert_eq!(
            http_date(1_709_164_800).unwrap(),
            "Thu, 29 Feb 2024 00:00:00 GMT"
        );
    }

    #[test]
    fn deprecated_versions_announce_their_end() {
        let mut headers = HeaderMap::new();
        insert_headers(
            &RouteVersion {
                api: String::new(),
                name: "1".into(),
                status: VersionStatus::Deprecated,
                deprecated_at: Some(1_700_000_000),
                sunset_at: Some(1_735_689_600),
                link: Some("https://docs.example.com/migrate".into()),
            },
            &mut headers,
        );
        assert_eq!(headers["api-version"], "1");
        assert_eq!(headers["deprecation"], "@1700000000");
        assert_eq!(headers["sunset"], "Wed, 01 Jan 2025 00:00:00 GMT");
        assert_eq!(
            headers["link"],
            "<https://docs.example.com/migrate>; rel=\"deprecation\"; type=\"text/html\""
        );
        let mut stable = HeaderMap::new();
        insert_headers(
            &RouteVersion {
                api: String::new(),
                name: "2".into(),
                status: VersionStatus::Stable,
                deprecated_at: None,
                sunset_at: None,
                link: None,
            },
            &mut stable,
        );
        assert_eq!(stable.len(), 1);
    }
}
