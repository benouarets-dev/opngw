use super::*;

fn request<'a>(headers: &'a HeaderMap, auth: Option<Auth<'a>>) -> Request<'a> {
    Request {
        ip: "203.0.113.9".parse().unwrap(),
        method: "POST",
        host: "api.example.com",
        path: "/admin/users",
        version: "2",
        query: "q=a%20b+c&debug=1",
        headers,
        auth,
        geo: Geo {
            country: "DE",
            asn: 64_500,
            as_org: "Example Networks",
        },
        bot: Bot {
            score: 12,
            verified: "",
        },
        ja4: "t13d1516h2_8daaf6152771_e5627efa2ab1",
    }
}

fn headers() -> HeaderMap {
    let mut h = HeaderMap::new();
    h.insert("user-agent", "python-requests/2.31".parse().unwrap());
    h.insert("cookie", "session=abc; theme=dark".parse().unwrap());
    h.insert("content-length", "512".parse().unwrap());
    h.append("x-forwarded-for", "10.0.0.1".parse().unwrap());
    h.append("x-forwarded-for", "10.0.0.2".parse().unwrap());
    h
}

fn lists() -> Lists {
    Lists::from([
        ("countries".into(), vec!["DE".into(), "FR".into()]),
        ("asns".into(), vec!["64500".into()]),
        (
            "office".into(),
            vec!["198.51.100.0/24".into(), "2001:db8::/32".into()],
        ),
        ("blocked".into(), vec!["203.0.113.0/24".into()]),
    ])
}

fn eval_with(source: &str, auth: Option<Auth<'_>>) -> bool {
    let h = headers();
    Expression::compile(source, &lists())
        .unwrap_or_else(|e| panic!("{source}: {e}"))
        .matches(&request(&h, auth))
}

fn eval(source: &str) -> bool {
    eval_with(source, None)
}

#[test]
fn evaluates_fields_and_operators() {
    for (source, expected) in [
        (
            r#"http.path starts_with "/admin" and not ip.src in $office"#,
            true,
        ),
        (
            r#"http.path starts_with "/admin" and ip.src in $blocked"#,
            true,
        ),
        (
            r#"http.method == "GET" or http.host ends_with ".example.com""#,
            true,
        ),
        (r#"http.user_agent matches "(?i)curl|PYTHON""#, true),
        (
            r#"lower(http.header["User-Agent"]) contains "python""#,
            true,
        ),
        (
            r#"http.header["x-forwarded-for"] == "10.0.0.1, 10.0.0.2""#,
            true,
        ),
        (
            r#"http.cookie["theme"] == "dark" and http.cookie["missing"] == """#,
            true,
        ),
        (
            r#"http.arg["q"] == "a b c" and http.arg["debug"] in {"1", "true"}"#,
            true,
        ),
        (r#"url_decode(http.query) contains "a b""#, true),
        (r#"http.uri == "/admin/users?q=a%20b+c&debug=1""#, true),
        (
            "http.content_length > 256 and http.content_length <= 512",
            true,
        ),
        ("len(http.path) == 12", true),
        ("http.content_length in {1, 2, 512}", true),
        (
            r#"ip.src == "203.0.113.9" and ip.src != "203.0.113.10""#,
            true,
        ),
        (r#"ip.src in {"203.0.113.0/25"}"#, true),
        (r#"ip.src in {"203.0.113.128/25", "::/0"}"#, false),
        (r#"auth.method == "" and auth.subject == """#, true),
        (r#"ip.country in {"DE", "AT", "CH"}"#, true),
        (r#"ip.country == "US""#, false),
        ("ip.asn == 64500 and ip.asn in {64500, 64501}", true),
        (r#"ip.as_org contains "Example""#, true),
        ("not ip.country in $countries", false),
        ("ip.asn in $asns", true),
        ("bot.score < 30 and not bot.verified", true),
        (r#"bot.name == "" and tls.ja4 starts_with "t13d""#, true),
        ("bot.verified", false),
        (r#"api.version == "2" and api.version in {"1", "2"}"#, true),
        ("not (true and false) and not not true", true),
        (
            r#"http.path == "/admin/users" and (http.method == "GET" or http.method == "PUT")"#,
            false,
        ),
    ] {
        assert_eq!(eval(source), expected, "{source}");
    }
    let auth = Auth {
        method: "oauth",
        subject: "user-1",
        client_id: "web",
        key_id: "",
    };
    assert!(eval_with(
        r#"auth.method == "oauth" and auth.client_id == "web""#,
        Some(auth)
    ));
}

#[test]
fn reports_errors_with_positions() {
    for (source, pos, contains) in [
        (r#"http.pth == "/""#, 0, "unknown field http.pth"),
        ("http.path > 3", 10, "cannot apply > to string and int"),
        ("http.path", 0, "must be a condition"),
        (r#"http.path == "/" and"#, 20, "unexpected end"),
        (r#"http.header == "x""#, 0, "needs a key"),
        (r#"http.path["x"] == "y""#, 0, "takes no key"),
        ("ip.src in $nowhere", 7, "unknown list $nowhere"),
        (r#"ip.src in {"999.1.1.1"}"#, 11, "not an IP address"),
        (r#"http.path matches "(""#, 18, "invalid regex"),
        ("http.path matches http.host", 18, "string literal pattern"),
        (r#"upper(http.path) == "X""#, 0, "unknown function upper()"),
        (r#"http.path == "unterminated"#, 13, "unterminated string"),
        ("http.path = 1", 10, "expected =="),
        ("http.content_length in {\"a\"}", 24, "not an integer"),
        ("http.path in {}", 10, "empty set"),
        (r#"http.path == "/" )"#, 17, "unexpected input"),
    ] {
        let e = Expression::compile(source, &lists()).unwrap_err();
        assert_eq!(
            (e.pos, e.message.contains(contains)),
            (pos, true),
            "{source}: {e}"
        );
    }
}

#[test]
fn bounds_size_depth_and_regexes() {
    let long = format!(r#"http.path == "{}""#, "a".repeat(MAX_SOURCE));
    assert!(Expression::compile(&long, &lists()).is_err());
    let deep = format!("{}true{}", "(".repeat(40), ")".repeat(40));
    assert!(
        Expression::compile(&deep, &lists())
            .unwrap_err()
            .message
            .contains("nested deeper")
    );
    let many = vec![r#"http.path == "x""#; 200].join(" or ");
    assert!(
        Expression::compile(&many, &lists())
            .unwrap_err()
            .message
            .contains("more than")
    );
    let regexes = vec![r#"http.path matches "a""#; MAX_REGEXES + 1].join(" or ");
    assert!(
        Expression::compile(&regexes, &lists())
            .unwrap_err()
            .message
            .contains("regexes")
    );
    // Huge compiled regexes are rejected (linear-time engine, bounded memory).
    assert!(Expression::compile(r#"http.path matches "\w{1000}\w{1000}""#, &lists()).is_err());
}

#[test]
fn mapped_ipv6_clients_match_ipv4_networks() {
    let h = HeaderMap::new();
    let mut r = request(&h, None);
    r.ip = "::ffff:198.51.100.7".parse().unwrap();
    assert!(
        Expression::compile("ip.src in $office", &lists())
            .unwrap()
            .matches(&r)
    );
}

/// Cost of the CEL spike's rule (ADR-0019): `cargo test -p opngw-waf --release -- --ignored --nocapture`.
#[test]
#[ignore = "timing, run manually"]
fn timing_of_the_spike_rule() {
    let h = headers();
    let r = request(&h, None);
    let rule = r#"http.path starts_with "/admin" and not ip.src in $office and http.method == "POST" and http.user_agent matches "(?i)curl|python""#;
    let start = std::time::Instant::now();
    let expression = Expression::compile(rule, &lists()).unwrap();
    println!("compile: {:?}", start.elapsed());
    let n = 1_000_000;
    let start = std::time::Instant::now();
    let hits = (0..n).filter(|_| expression.matches(&r)).count();
    println!("eval: {:?} per request ({hits} hits)", start.elapsed() / n);
}

#[test]
fn knows_whether_authentication_is_needed() {
    let compile = |s: &str| Expression::compile(s, &lists()).unwrap();
    assert!(!compile(r#"http.path == "/""#).uses_auth());
    assert!(compile(r#"http.path == "/" and auth.method == "oauth""#).uses_auth());
    assert!(!compile(r#"http.path == "/""#).uses_geo());
    assert!(compile(r#"ip.country == "DE""#).uses_geo());
    assert!(compile("ip.asn > 0").uses_geo());
    assert!(ValueExpression::compile("ip.country").unwrap().uses_geo());
    assert!(compile("bot.score < 30").uses_bot());
    assert!(!compile(r#"tls.ja4 == """#).uses_bot());
}

#[test]
fn value_expressions_render_keys() {
    let h = headers();
    let r = request(&h, None);
    let render = |s: &str| ValueExpression::compile(s).unwrap().render(&r);
    assert_eq!(render("ip.src"), "203.0.113.9");
    assert_eq!(render(r#"http.arg["debug"]"#), "1");
    assert_eq!(render("http.content_length"), "512");
    assert_eq!(render("lower(http.method)"), "post");
    assert_eq!(render("ip.country"), "DE");
    assert_eq!(render("ip.asn"), "64500");
    assert!(
        ValueExpression::compile(r#"http.path == "/""#)
            .unwrap_err()
            .message
            .contains("not a condition")
    );
    assert!(
        ValueExpression::compile("auth.client_id")
            .unwrap()
            .uses_auth()
    );
}
