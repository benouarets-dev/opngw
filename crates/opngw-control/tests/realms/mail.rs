//! What goes through the mailbox, and the second factor (ADR-0049).

use std::time::Duration;

use opngw_control::store::{LinkKind, RealmStore};

use super::*;

/// The mail to `to`, once it arrives.
pub(super) async fn mail(h: &Harness, to: &str) -> opngw_control::mail::Message {
    for _ in 0..200 {
        if let Some(mail) = h.mails.take().into_iter().find(|m| m.to == to) {
            return mail;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("no mail to {to}");
}

/// Everything queued has arrived (or not) after this.
async fn no_mail(h: &Harness) {
    tokio::time::sleep(Duration::from_millis(150)).await;
    let kinds: Vec<&str> = h.mails.take().iter().map(|m| m.kind).collect();
    assert_eq!(kinds, Vec::<&str>::new());
}

/// The token of the link in a mail.
pub(super) fn token(mail: &opngw_control::mail::Message, path: &str) -> String {
    let start = format!("https://id.example.com{path}?token=");
    let at = mail.text.find(&start).unwrap() + start.len();
    mail.text[at..]
        .split_whitespace()
        .next()
        .unwrap()
        .to_owned()
}

/// The next mail of this kind does not have to wait.
async fn wait_out(s: &Setup, kind: LinkKind, email: &str) {
    s.h.store
        .delete_realm_links(s.realm.parse().unwrap(), kind, email, None, None)
        .await
        .unwrap();
}

async fn sign_in(browser: &mut Browser<'_>, email: &str, password: &str) -> Answer {
    browser
        .post(
            "/login/v1/password",
            json!({ "request": null, "email": email, "password": password }),
        )
        .await
}

#[tokio::test]
async fn realms_regain_access_by_mail() {
    let s = setup().await;
    let mut signed_in = join(&s, "ada@example.com").await;
    let invite = mail(&s.h, "ada@example.com").await;
    assert_eq!((invite.kind, invite.from_name.as_str()), ("invite", "Shop"));

    // The answer is the same for unknown accounts, and the next mail has to wait.
    let mut browser = Browser::new(&s.h.login, "id.example.com");
    for email in ["nobody@example.com", "ada@example.com", "ada@example.com"] {
        let answer = browser
            .post("/login/v1/reset", json!({ "email": email }))
            .await;
        assert_eq!(answer.status, StatusCode::NO_CONTENT);
    }
    let reset = mail(&s.h, "ada@example.com").await;
    assert_eq!(reset.kind, "reset");
    no_mail(&s.h).await;
    let token = token(&reset, "/reset");

    // Only on the own domain, and not for something else.
    realm(&s.h, "Other", "id.other.example").await;
    for (host, path) in [
        ("id.other.example", "/login/v1/reset"),
        ("id.example.com", "/login/v1/invitation"),
        ("id.example.com", "/login/v1/email"),
    ] {
        let mut other = Browser::new(&s.h.login, host);
        let answer = other.get(&format!("{path}?token={token}")).await;
        assert_eq!(answer.status, StatusCode::NOT_FOUND, "{path}");
    }

    let view = browser.get(&format!("/login/v1/reset?token={token}")).await;
    assert_eq!(view.body["email"], "ada@example.com");
    assert_eq!(view.body["passkey"], true);
    let weak = json!({ "token": token, "password": "short" });
    let answer = browser.post("/login/v1/reset/password", weak).await;
    assert_eq!(answer.status, StatusCode::UNPROCESSABLE_ENTITY);
    let new = "another horse battery";
    let body = json!({ "token": token, "password": new });
    let answer = browser.post("/login/v1/reset/password", body.clone()).await;
    assert_eq!(answer.status, StatusCode::NO_CONTENT);
    // Once only; sessions ended; the person is told.
    let again = browser.post("/login/v1/reset/password", body).await;
    assert_eq!(again.status, StatusCode::NOT_FOUND);
    let me = signed_in.get("/login/v1/me").await;
    assert_eq!(me.status, StatusCode::UNAUTHORIZED);
    assert_eq!(mail(&s.h, "ada@example.com").await.kind, "password_changed");
    let old = sign_in(&mut browser, "ada@example.com", PASSWORD).await;
    assert_eq!(old.status, StatusCode::UNAUTHORIZED);
    let right = sign_in(&mut browser, "ada@example.com", new).await;
    assert_eq!(right.status, StatusCode::OK);

    // Disabled people get nothing; an administrator can make a link too.
    let (_, users) = call(
        &s.h.app,
        "GET",
        &format!("{}/users", s.base),
        Some(&s.h.admin),
        None,
    )
    .await;
    let user = users["users"][0]["id"].as_str().unwrap().to_owned();
    let path = format!("{}/users/{user}", s.base);
    let made = create(&s.h, &format!("{path}/recovery"), json!({ "show": true })).await;
    assert!(
        made["link"]
            .as_str()
            .unwrap()
            .starts_with("https://id.example.com/reset?token=")
    );
    let sent = create(
        &s.h,
        &format!("{path}/recovery"),
        json!({ "language": "de" }),
    )
    .await;
    assert_eq!(
        (&sent["link"], &sent["mailed"]),
        (&Value::Null, &json!(true))
    );
    let german = mail(&s.h, "ada@example.com").await;
    assert_eq!(german.subject, "Wieder Zugang zu Customers");
    let token = super::mail::token(&german, "/reset");
    let (status, _) = call(
        &s.h.app,
        "PUT",
        &path,
        Some(&s.h.admin),
        Some(json!({ "display_name": "Ada", "disabled": true })),
    )
    .await;
    assert!(status.is_success());
    let answer = browser.get(&format!("/login/v1/reset?token={token}")).await;
    assert_eq!(answer.status, StatusCode::NOT_FOUND);
    wait_out(&s, LinkKind::Reset, "ada@example.com").await;
    browser
        .post("/login/v1/reset", json!({ "email": "ada@example.com" }))
        .await;
    no_mail(&s.h).await;
}

#[tokio::test]
async fn realms_accounts_by_sign_up_if_it_is_on() {
    let s = setup().await;
    let mut browser = Browser::new(&s.h.login, "id.example.com");
    let body = json!({ "email": "Bob@Example.com" });
    let off = browser.post("/login/v1/sign-up", body.clone()).await;
    assert_eq!(off.status, StatusCode::UNAUTHORIZED);
    let (status, _) = call(
        &s.h.app,
        "PUT",
        &s.base,
        Some(&s.h.admin),
        Some(json!({ "name": "Customers", "sign_up": true, "passwords": true })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Coming from an application, the mail has its name.
    let pending = browser.authorize(&s.web, &[]).await.location().1;
    let on = browser
        .post(
            "/login/v1/sign-up",
            json!({ "email": "Bob@Example.com", "request": pending["request"] }),
        )
        .await;
    assert_eq!(on.status, StatusCode::NO_CONTENT);
    let first = mail(&s.h, "bob@example.com").await;
    assert_eq!((first.kind, first.from_name.as_str()), ("sign_up", "Shop"));
    let token = token(&first, "/invitation");
    let joined = browser
        .post(
            "/login/v1/invitation/password",
            json!({ "token": token, "name": "Bob", "password": PASSWORD }),
        )
        .await;
    assert_eq!(joined.status, StatusCode::OK);
    let redirect = url::Url::parse(joined.body["redirect"].as_str().unwrap()).unwrap();
    assert_eq!(
        redirect.origin().ascii_serialization(),
        "https://app.example"
    );
    assert_eq!(redirect.path(), "/cb");
    let params: std::collections::HashMap<_, _> = redirect.query_pairs().collect();
    assert_eq!(params["state"], "s1");
    assert_eq!(params["iss"], "https://id.example.com");
    let tokens = browser.exchange(Some(&s.basic), &params["code"], &[]).await;
    assert_eq!(tokens.status, StatusCode::OK);
    let me = browser.get("/login/v1/me").await;
    assert_eq!(me.body["user"]["email_verified"], true);

    // An address with an account: same answer, the mail says so and has no token.
    wait_out(&s, LinkKind::SignUp, "bob@example.com").await;
    let again = browser.post("/login/v1/sign-up", body).await;
    assert_eq!(again.status, StatusCode::NO_CONTENT);
    let exists = mail(&s.h, "bob@example.com").await;
    assert_eq!(exists.kind, "exists");
    assert!(!exists.text.contains("token="));

    // The email still verifies the new account in a different browser, but cannot
    // complete the original browser's authorization request.
    let mut original = Browser::new(&s.h.login, "id.example.com");
    let pending = original.authorize(&s.web, &[]).await.location().1;
    let requested = original
        .post(
            "/login/v1/sign-up",
            json!({ "email": "eve@example.com", "request": pending["request"] }),
        )
        .await;
    assert_eq!(requested.status, StatusCode::NO_CONTENT);
    let letter = mail(&s.h, "eve@example.com").await;
    let mut other = Browser::new(&s.h.login, "id.example.com");
    let joined = other
        .post(
            "/login/v1/invitation/password",
            json!({
                "token": super::mail::token(&letter, "/invitation"),
                "name": "Eve",
                "password": PASSWORD
            }),
        )
        .await;
    assert_eq!(joined.status, StatusCode::OK);
    assert_eq!(joined.body["redirect"], "https://app.example/");
    let me = other.get("/login/v1/me").await;
    assert_eq!(me.body["user"]["email_verified"], true);
}

#[tokio::test]
async fn realms_addresses_change_after_confirmation() {
    let s = setup().await;
    let mut ada = join(&s, "ada@example.com").await;
    join(&s, "bob@example.com").await;
    no_mail_kinds(&s.h).await;
    // A taken address gets no mail, and the answer does not tell.
    for email in ["bob@example.com", "ada@new.example"] {
        let answer = ada
            .post("/login/v1/me/email", json!({ "email": email }))
            .await;
        assert_eq!(answer.status, StatusCode::NO_CONTENT);
    }
    let confirm = mail(&s.h, "ada@new.example").await;
    assert_eq!(confirm.kind, "email");
    let token = token(&confirm, "/email");
    let before = ada.get("/login/v1/me").await;
    assert_eq!(before.body["user"]["email"], "ada@example.com");
    // Opening the link changes nothing yet (mail scanners open links).
    let mut browser = Browser::new(&s.h.login, "id.example.com");
    let view = browser.get(&format!("/login/v1/email?token={token}")).await;
    assert_eq!(view.body["email"], "ada@new.example");
    let body = json!({ "token": token });
    let done = browser.post("/login/v1/email", body.clone()).await;
    assert_eq!(done.status, StatusCode::NO_CONTENT);
    let again = browser.post("/login/v1/email", body).await;
    assert_eq!(again.status, StatusCode::NOT_FOUND);
    let after = ada.get("/login/v1/me").await;
    assert_eq!(after.body["user"]["email"], "ada@new.example");
    assert_eq!(mail(&s.h, "ada@example.com").await.kind, "email_changed");
}

/// Drops the mails of the preparation.
async fn no_mail_kinds(h: &Harness) {
    tokio::time::sleep(Duration::from_millis(150)).await;
    h.mails.take();
}

fn code(secret: &str, offset: i64) -> String {
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    opngw_control::realm::totp::code(&base32(secret), now / 30 + offset)
}

#[tokio::test]
async fn realms_require_mfa_for_application_tokens() {
    let s = setup().await;
    let mut browser = join(&s, "ada@example.com").await;

    let (_, issued) = browser.authorize(&s.web, &[]).await.location();
    let weak_tokens = browser.exchange(Some(&s.basic), &issued["code"], &[]).await;
    assert_eq!(weak_tokens.status, StatusCode::OK);
    let (_, unspent) = browser.authorize(&s.web, &[]).await.location();

    for input in [
        json!({ "name": "Customers", "require_mfa": true }),
        json!({ "name": "Customers" }),
    ] {
        let (status, realm) = call(&s.h.app, "PUT", &s.base, Some(&s.h.admin), Some(input)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(realm["require_mfa"], true);
    }
    let old_code = browser
        .exchange(Some(&s.basic), &unspent["code"], &[])
        .await;
    assert_eq!(old_code.body["error"], "invalid_grant");
    let old_refresh = browser
        .form(
            "/oauth2/token",
            Some(&s.basic),
            &[
                ("grant_type", "refresh_token"),
                (
                    "refresh_token",
                    weak_tokens.body["refresh_token"].as_str().unwrap(),
                ),
            ],
        )
        .await;
    assert_eq!(old_refresh.body["error"], "invalid_grant");
    let (_, silent) = browser
        .authorize(&s.web, &[("prompt", "none")])
        .await
        .location();
    assert_eq!(silent["error"], "login_required");

    let (page, pending) = browser.authorize(&s.web, &[]).await.location();
    assert_eq!(page, "/sign-in");
    let expected = format!("/account?request={}", pending["request"]);
    let password = json!({
        "email": "ada@example.com", "password": PASSWORD, "request": pending["request"]
    });
    let first = browser.post("/login/v1/password", password.clone()).await;
    assert_eq!(first.body["redirect"], expected);
    let me = browser.get("/login/v1/me").await;
    assert_eq!(me.body["mfa"], "enroll");
    let resume = browser
        .post(
            "/login/v1/continue",
            json!({ "request": pending["request"] }),
        )
        .await;
    assert_eq!(resume.body["redirect"], expected);

    let started = browser.post("/login/v1/me/totp/start", json!({})).await;
    let secret = started.body["secret"].as_str().unwrap().to_owned();
    let enrolled = browser
        .post(
            "/login/v1/me/totp/finish",
            json!({ "code": code(&secret, 0) }),
        )
        .await;
    assert_eq!(enrolled.status, StatusCode::NO_CONTENT);
    let downgrade = browser.send("DELETE", "/login/v1/me/totp", &[], None).await;
    assert_eq!(downgrade.body["error"], "mfa_required");

    let next = browser.post("/login/v1/password", password).await;
    let done = browser
        .post(
            "/login/v1/totp",
            json!({ "ceremony_id": next.body["second_step"], "code": code(&secret, 1) }),
        )
        .await;
    let redirect = Url::parse(done.body["redirect"].as_str().unwrap()).unwrap();
    assert_eq!(redirect.path(), "/cb");
    let params: HashMap<_, _> = redirect.query_pairs().collect();
    assert_eq!(params["state"], "s1");
    let tokens = browser.exchange(Some(&s.basic), &params["code"], &[]).await;
    assert_eq!(tokens.status, StatusCode::OK);
    assert_eq!(
        claims(&tokens.body["id_token"])["amr"],
        json!(["pwd", "otp", "mfa"])
    );

    let recovery = browser.post("/login/v1/me/recovery-codes", json!({})).await;
    let mut recovering = Browser::new(&s.h.login, "id.example.com");
    let (_, request) = recovering.authorize(&s.web, &[]).await.location();
    let recovered = recovering
        .post(
            "/login/v1/recovery",
            json!({ "email": "ada@example.com", "request": request["request"],
                "code": recovery.body["codes"][0] }),
        )
        .await;
    assert_eq!(
        recovered.body["redirect"],
        format!("/account?request={}", request["request"])
    );
    let enrollment = recovering
        .post("/login/v1/me/passkeys/start", json!({ "name": "Recovery" }))
        .await;
    assert_eq!(enrollment.body["error"], "mfa_required");

    // Wrong codes count like wrong passwords and lock the account; a locked account takes no
    // code, not even a right one.
    for _ in 0..opngw_control::realm::password::MAX_FAILURES {
        let wrong = recovering
            .post(
                "/login/v1/recovery",
                json!({ "email": "ada@example.com", "code": "aaaa-bbbb-cccc-dddd" }),
            )
            .await;
        assert_eq!(wrong.status, StatusCode::UNAUTHORIZED);
    }
    let locked = recovering
        .post(
            "/login/v1/recovery",
            json!({ "email": "ada@example.com", "code": recovery.body["codes"][1] }),
        )
        .await;
    assert_eq!(locked.status, StatusCode::UNAUTHORIZED);
}

fn base32(text: &str) -> Vec<u8> {
    let mut bits = 0_u64;
    let mut have = 0;
    let mut out = Vec::new();
    for c in text.bytes() {
        let value = match c {
            b'A'..=b'Z' => c - b'A',
            _ => c - b'2' + 26,
        };
        bits = bits << 5 | u64::from(value);
        have += 5;
        if have >= 8 {
            have -= 8;
            out.push(u8::try_from(bits >> have & 0xff).unwrap());
        }
    }
    out
}

#[tokio::test]
async fn realms_second_factor_for_passwords() {
    let s = setup().await;
    let mut ada = join(&s, "ada@example.com").await;
    no_mail_kinds(&s.h).await;
    let started = ada.post("/login/v1/me/totp/start", json!({})).await;
    let secret = started.body["secret"].as_str().unwrap().to_owned();
    assert!(
        started.body["uri"]
            .as_str()
            .unwrap()
            .starts_with("otpauth://totp/Customers:ada@example.com?secret=")
    );
    // Not on before a code was entered.
    let wrong = ada
        .post("/login/v1/me/totp/finish", json!({ "code": "12345" }))
        .await;
    assert_eq!(wrong.status, StatusCode::UNPROCESSABLE_ENTITY);
    let mut browser = Browser::new(&s.h.login, "id.example.com");
    let without = sign_in(&mut browser, "ada@example.com", PASSWORD).await;
    assert_eq!(without.body["redirect"], "/account");
    let first = code(&secret, 0);
    let on = ada
        .post("/login/v1/me/totp/finish", json!({ "code": first }))
        .await;
    assert_eq!(on.status, StatusCode::NO_CONTENT);
    assert_eq!(mail(&s.h, "ada@example.com").await.kind, "totp_on");
    // It cannot be replaced without switching it off.
    let replace = ada.post("/login/v1/me/totp/start", json!({})).await;
    assert_eq!(replace.status, StatusCode::CONFLICT);

    // Now the password alone is not enough, and a code works once.
    let mut browser = Browser::new(&s.h.login, "id.example.com");
    let needs = sign_in(&mut browser, "ada@example.com", PASSWORD).await;
    assert_eq!(needs.status, StatusCode::OK);
    assert!(needs.body.get("redirect").is_none());
    assert!(browser.cookies.is_empty());
    let step = needs.body["second_step"].as_str().unwrap().to_owned();
    let second = |code: &str| json!({ "ceremony_id": step, "code": code });
    for bad in [first.as_str(), "000", ""] {
        let answer = browser.post("/login/v1/totp", second(bad)).await;
        assert_eq!(answer.body["error"], "sign_in_failed", "{bad}");
    }
    // Not on another domain.
    realm(&s.h, "Other", "id.other.example").await;
    let next = code(&secret, 1);
    let mut other = Browser::new(&s.h.login, "id.other.example");
    let answer = other.post("/login/v1/totp", second(&next)).await;
    assert_eq!(answer.body["error"], "start_again");
    let answer = browser.post("/login/v1/totp", second(&next)).await;
    assert_eq!(answer.body["redirect"], "/account", "{}", answer.body);
    let me = browser.get("/login/v1/me").await;
    assert_eq!(me.body["user"]["totp"], true);
    assert!(
        me.body["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x["method"] == "password_totp" && x["current"] == true)
    );
    let used = browser.post("/login/v1/totp", second(&next)).await;
    assert_eq!(used.body["error"], "start_again");

    // A reset by mail does not get past it.
    browser
        .post("/login/v1/reset", json!({ "email": "ada@example.com" }))
        .await;
    let reset = mail(&s.h, "ada@example.com").await;
    let token = token(&reset, "/reset");
    let view = browser.get(&format!("/login/v1/reset?token={token}")).await;
    assert_eq!(view.body["passkey"], false);
    let passkey = browser
        .post("/login/v1/reset/passkey/start", json!({ "token": token }))
        .await;
    assert_eq!(passkey.status, StatusCode::UNAUTHORIZED);
    let new = "another horse battery";
    let body = json!({ "token": token, "password": new });
    browser.post("/login/v1/reset/password", body).await;
    let needs = sign_in(&mut browser, "ada@example.com", new).await;
    assert!(needs.body["second_step"].is_string());

    // Wrong codes lock like wrong passwords.
    let step = needs.body["second_step"].as_str().unwrap().to_owned();
    for _ in 0..10 {
        let body = json!({ "ceremony_id": step, "code": "1" });
        browser.post("/login/v1/totp", body).await;
    }
    let body = json!({ "ceremony_id": step, "code": "1" });
    let answer = browser.post("/login/v1/totp", body).await;
    assert_eq!(answer.body["error"], "start_again");
    let locked = sign_in(&mut browser, "ada@example.com", new).await;
    assert_eq!(locked.status, StatusCode::UNAUTHORIZED);

    // An administrator can remove it.
    let (_, users) = call(
        &s.h.app,
        "GET",
        &format!("{}/users", s.base),
        Some(&s.h.admin),
        None,
    )
    .await;
    assert_eq!(users["users"][0]["totp"], true);
    let path = format!(
        "{}/users/{}/totp",
        s.base,
        users["users"][0]["id"].as_str().unwrap()
    );
    let (status, _) = call(&s.h.app, "DELETE", &path, Some(&s.h.admin), None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
}
