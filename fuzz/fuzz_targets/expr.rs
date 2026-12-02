//! Rule expressions come from tenants: parsing and compiling must never panic or exceed the
//! bounds, and compiled expressions must evaluate without panicking.
#![no_main]

use libfuzzer_sys::fuzz_target;
use opngw_waf::expr::{Expression, Lists, Request};

fuzz_target!(|source: &str| {
    let lists = Lists::from([(
        "ips".to_owned(),
        vec!["10.0.0.0/8".to_owned(), "::1".to_owned()],
    )]);
    if let Ok(expression) = Expression::compile(source, &lists) {
        let mut headers = http::HeaderMap::new();
        headers.insert("cookie", http::HeaderValue::from_static("a=1; b=%zz"));
        let request = Request {
            ip: "10.1.2.3".parse().unwrap(),
            method: "GET",
            host: "example.com",
            path: "/a%2Fb",
            version: "",
            query: "x=%41%&y=+",
            headers: &headers,
            auth: None,
            geo: opngw_waf::expr::Geo {
                country: "DE",
                asn: 64_500,
                as_org: "Example",
            },
            bot: opngw_waf::expr::Bot::default(),
            ja4: "t13d1516h2_8daaf6152771_e5627efa2ab1",
        };
        let _ = expression.matches(&request);
    }
});
