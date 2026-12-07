//! The translator, checked by running its SQL on SQLite with the analytics database's schema.

use serde_json::{Value, json};
use sqlx::sqlite::SqlitePoolOptions;
use sqlx::{Row as _, SqlitePool, TypeInfo as _, ValueRef as _};

use super::*;

/// 2024-01-01 00:00:00 UTC.
const T0: i64 = 1_704_067_200;

async fn pool() -> SqlitePool {
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    for statement in crate::analytics_engine::SCHEMA {
        sqlx::query(statement).execute(&pool).await.unwrap();
    }
    // dataset, seconds after T0, index, blob1, blob2, double1, double2
    let rows: [(&str, i64, &str, &str, &str, f64, f64); 7] = [
        ("weather", 0, "berlin", "sunny", "de", 20.0, 1.0),
        ("weather", 60, "berlin", "rain", "de", 10.0, 2.0),
        ("weather", 330, "paris", "sunny", "fr", 25.0, 1.0),
        ("weather", 3600, "paris", "rain", "fr", 15.0, 3.0),
        ("weather", 86_400, "rome", "sunny", "it", 30.0, 1.0),
        ("weather", 40 * 86_400, "rome", "o'clock", "it", 5.0, 1.0),
        ("other", 0, "x", "y", "z", 99.0, 9.0),
    ];
    for (dataset, at, index, b1, b2, d1, d2) in rows {
        sqlx::query(
            "INSERT INTO data_points (dataset, timestamp, index1, blob1, blob2, double1, double2) \
             VALUES (?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(dataset)
        .bind((T0 + at) * 1000 + 123)
        .bind(index)
        .bind(b1)
        .bind(b2)
        .bind(d1)
        .bind(d2)
        .execute(&pool)
        .await
        .unwrap();
    }
    pool
}

fn known(name: &str) -> bool {
    matches!(name, "weather" | "other" | "empty")
}

async fn run(pool: &SqlitePool, text: &str) -> String {
    run_page(pool, text, None).await
}

async fn run_page(pool: &SqlitePool, text: &str, page: Option<(u64, u64)>) -> String {
    let plan =
        translate(text, T0 + 100 * 86_400, page, &known).unwrap_or_else(|e| panic!("{text}: {e}"));
    let Plan::Query {
        sql,
        params,
        columns,
        total,
        rust_order,
        format,
    } = plan
    else {
        panic!("not a query");
    };
    let mut q = sqlx::query(sqlx::AssertSqlSafe(sql.clone()));
    for p in &params {
        q = match p {
            Value::String(s) => q.bind(s.clone()),
            Value::Number(n) if n.is_i64() => q.bind(n.as_i64().unwrap()),
            Value::Number(n) if n.is_u64() => q.bind(i64::try_from(n.as_u64().unwrap()).unwrap()),
            Value::Number(n) => q.bind(n.as_f64().unwrap()),
            other => panic!("parameter {other}"),
        };
    }
    let rows = q
        .fetch_all(pool)
        .await
        .unwrap_or_else(|e| panic!("{text}\n{sql}\n{params:?}\n{e}"));
    let raw: Vec<Vec<Value>> = rows
        .iter()
        .map(|row| {
            (0..row.len())
                .map(|i| {
                    let value = row.try_get_raw(i).unwrap();
                    if value.is_null() {
                        return Value::Null;
                    }
                    match value.type_info().name() {
                        "INTEGER" => json!(row.get::<i64, _>(i)),
                        "REAL" => json!(row.get::<f64, _>(i)),
                        _ => json!(row.get::<String, _>(i)),
                    }
                })
                .collect()
        })
        .collect();
    finish(&columns, total, rust_order, format, raw).unwrap().0
}

fn data(body: &str) -> Value {
    serde_json::from_str::<Value>(body).unwrap()["data"].clone()
}

fn error(text: &str) -> String {
    translate(text, T0, None, &known).unwrap_err().message
}

#[tokio::test]
async fn counts_sums_and_groups() {
    let pool = pool().await;
    let body = run(
        &pool,
        "SELECT index1 AS city, count() AS n, sum(double1) AS total, avg(double1) AS mean, \
         max(blob1) FROM weather GROUP BY city ORDER BY city",
    )
    .await;
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        v["meta"],
        json!([
            {"name": "city", "type": "String"},
            {"name": "n", "type": "UInt64"},
            {"name": "total", "type": "Float64"},
            {"name": "mean", "type": "Float64"},
            {"name": "max(blob1)", "type": "String"},
        ])
    );
    assert_eq!(
        v["data"][0],
        json!({"city": "berlin", "n": "2", "total": 30, "mean": 15, "max(blob1)": "sunny"})
    );
    assert_eq!(v["rows"], json!(3));
    assert_eq!(v["rows_before_limit_at_least"], json!(3));
}

#[tokio::test]
async fn filters_times_and_intervals() {
    let pool = pool().await;
    let body = run(
        &pool,
        "SELECT toStartOfInterval(timestamp, INTERVAL '5' MINUTE) AS t, count() AS n \
         FROM weather WHERE timestamp >= '2024-01-01 00:00:00' AND timestamp < toDateTime('2024-01-02') \
         GROUP BY t ORDER BY t",
    )
    .await;
    assert_eq!(
        data(&body),
        json!([
            {"t": "2024-01-01 00:00:00", "n": "2"},
            {"t": "2024-01-01 00:05:00", "n": "1"},
            {"t": "2024-01-01 01:00:00", "n": "1"},
        ])
    );
    // now() is 100 days after T0; the last 70 days hold one point.
    let body = run(
        &pool,
        "SELECT count() AS n FROM weather WHERE timestamp > now() - INTERVAL '70' DAY",
    )
    .await;
    assert_eq!(data(&body), json!([{"n": "1"}]));
    let body = run(
        &pool,
        "SELECT count() AS n FROM weather WHERE timestamp > now() - INTERVAL 3 MONTH",
    )
    .await;
    assert_eq!(data(&body), json!([{"n": "1"}]));
    let body = run(
        &pool,
        "SELECT toStartOfMonth(timestamp) AS m, toStartOfWeek(timestamp) AS w, toYear(timestamp) AS y, \
         toDayOfWeek(timestamp) AS dow, toUnixTimestamp(timestamp) AS u, timestamp \
         FROM weather WHERE index1 = 'berlin' ORDER BY timestamp LIMIT 1",
    )
    .await;
    assert_eq!(
        data(&body),
        // 2024-01-01 was a Monday.
        json!([{"m": "2024-01-01", "w": "2024-01-01", "y": 2024, "dow": 1, "u": T0, "timestamp": "2024-01-01 00:00:00"}])
    );
    let body = run(
        &pool,
        "SELECT toStartOfInterval(timestamp, INTERVAL '1' MONTH) AS m, count() AS n FROM weather GROUP BY m ORDER BY m",
    )
    .await;
    assert_eq!(
        data(&body),
        json!([{"m": "2024-01-01 00:00:00", "n": "5"}, {"m": "2024-02-01 00:00:00", "n": "1"}])
    );
}

#[tokio::test]
async fn quantiles_and_arg_max_are_computed() {
    let pool = pool().await;
    let body = run(
        &pool,
        "SELECT blob2 AS country, quantileExactWeighted(0.5)(double1, _sample_interval) AS median, \
         argMax(blob1, double1) AS warmest FROM weather GROUP BY country ORDER BY median DESC",
    )
    .await;
    assert_eq!(
        data(&body),
        json!([
            {"country": "fr", "median": 15, "warmest": "sunny"},
            {"country": "de", "median": 10, "warmest": "sunny"},
            {"country": "it", "median": 5, "warmest": "sunny"},
        ])
    );
    let body = run(
        &pool,
        "SELECT quantileWeighted(0.5, double1, double2) AS q FROM weather",
    )
    .await;
    // Weighted values: 5×1, 10×2, 15×3, 20×1, 25×1, 30×1 → half of 9 is reached at 15.
    assert_eq!(data(&body), json!([{"q": 15}]));
}

#[tokio::test]
async fn formats_paging_and_conditionals() {
    let pool = pool().await;
    let body = run(
        &pool,
        "SELECT blob1, intDiv(double1, 4) AS d, countIf(double1 > 10) FROM weather \
         WHERE blob1 IN ('sunny', 'o''clock') AND blob1 NOT LIKE 'r%' GROUP BY blob1, d \
         ORDER BY blob1, d LIMIT 2 FORMAT JSONEachRow",
    )
    .await;
    assert_eq!(
        body,
        "{\"blob1\":\"o'clock\",\"d\":\"1\",\"countIf(double1 > 10)\":\"0\"}\n\
         {\"blob1\":\"sunny\",\"d\":\"5\",\"countIf(double1 > 10)\":\"1\"}\n"
    );
    let body = run(
        &pool,
        "SELECT index1, double1 FROM weather ORDER BY double1 DESC LIMIT 2 FORMAT TabSeparated",
    )
    .await;
    assert_eq!(body, "rome\t30\nparis\t25\n");
    let body = run_page(
        &pool,
        "SELECT double1 FROM weather ORDER BY double1",
        Some((2, 2)),
    )
    .await;
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["data"], json!([{"double1": 15}, {"double1": 20}]));
    assert_eq!(v["rows_before_limit_at_least"], json!(6));
    // A query's own LIMIT wins over the console's page.
    let body = run_page(
        &pool,
        "SELECT double1 FROM weather ORDER BY double1 LIMIT 1",
        Some((2, 2)),
    )
    .await;
    assert_eq!(data(&body), json!([{"double1": 5}]));
    let body = run(&pool, "SELECT 'Hello Workers Analytics Engine' AS message").await;
    assert_eq!(
        data(&body),
        json!([{"message": "Hello Workers Analytics Engine"}])
    );
    let body = run(
        &pool,
        "SELECT if(double1 > 20, 'hot', 'cold') AS feel, count() AS n FROM weather GROUP BY feel HAVING n > 1 ORDER BY 1",
    )
    .await;
    assert_eq!(
        data(&body),
        json!([{"feel": "cold", "n": "4"}, {"feel": "hot", "n": "2"}])
    );
}

#[tokio::test]
async fn like_is_case_sensitive_and_literal() {
    let pool = pool().await;
    let body = run(
        &pool,
        "SELECT count() AS n FROM weather WHERE blob1 LIKE 'SUN%'",
    )
    .await;
    assert_eq!(data(&body), json!([{"n": "0"}]));
    let body = run(
        &pool,
        "SELECT count() AS n FROM weather WHERE blob1 ILIKE 'SUN%'",
    )
    .await;
    assert_eq!(data(&body), json!([{"n": "3"}]));
    let body = run(
        &pool,
        "SELECT count() AS n FROM weather WHERE blob1 LIKE 'o''clo_k'",
    )
    .await;
    assert_eq!(data(&body), json!([{"n": "1"}]));
}

#[test]
fn user_text_never_reaches_the_sql() {
    let plan = translate(
        "SELECT blob1 FROM weather WHERE blob1 = 'x''); DROP TABLE data_points; --'",
        T0,
        None,
        &known,
    )
    .unwrap();
    let Plan::Query { sql, params, .. } = plan else {
        panic!()
    };
    assert!(!sql.contains("DROP"));
    assert!(params.contains(&json!("x'); DROP TABLE data_points; --")));
}

#[test]
fn refuses_what_is_not_supported() {
    assert!(error("DELETE FROM weather").contains("only SELECT and SHOW"));
    assert!(error("SELECT * FROM weather").contains("SELECT *"));
    assert!(error("SELECT blob1 FROM missing").contains("unknown table missing"));
    assert!(error("SELECT blob21 FROM weather").contains("unknown column blob21"));
    assert!(error("SELECT blob1 FROM weather JOIN other").contains("JOIN"));
    assert!(error("SELECT blob1 FROM (SELECT 1)").contains("subqueries"));
    assert!(error("SELECT sqlite_version()").contains("unsupported function sqlite_version"));
    assert!(error("SELECT blob1 FROM weather UNION SELECT blob1 FROM other").contains("UNION"));
    assert!(error("SELECT toHour(timestamp, 'Europe/Berlin') FROM weather").contains("UTC"));
    assert!(error("SELECT count() FROM weather WHERE count() > 1").contains("HAVING"));
    assert!(error("SELECT quantile(0.5)(double1) * 2 FROM weather").contains("whole column"));
    assert!(error("SELECT blob1 FROM weather FORMAT CSV").contains("unknown format"));
    assert!(error("SELECT blob1 FROM weather LIMIT 1 BY blob1").contains("LIMIT BY"));
    assert!(error("").contains("empty"));
    assert!(error("SELECT 'x").contains("position 8"));
    assert!(error("SELECT a AS b, b AS a FROM weather").contains("refers to itself"));
}

#[test]
fn show_statements() {
    assert!(matches!(
        translate("SHOW TABLES FORMAT JSONEachRow", T0, None, &known).unwrap(),
        Plan::ShowTables(Format::JsonEachRow)
    ));
    let Plan::Fixed { rows, .. } = translate("show timezone", T0, None, &known).unwrap() else {
        panic!()
    };
    assert_eq!(rows, vec![vec![json!("Etc/UTC")]]);
}

#[test]
fn quantile_levels_and_weights() {
    let collected = json!("[[1,1],[2,1],[3,1],[4,1]]");
    assert_eq!(compute(&Post::Quantile(0.5), &collected), json!(2.0));
    assert_eq!(compute(&Post::Quantile(1.0), &collected), json!(4.0));
    assert_eq!(compute(&Post::Quantile(0.0), &collected), json!(1.0));
    assert_eq!(compute(&Post::Quantile(0.5), &json!("[]")), Value::Null);
    assert_eq!(
        compute(&Post::Arg(false), &json!("[[3,\"c\"],[1,\"a\"],[2,\"b\"]]")),
        json!("a")
    );
}

#[test]
fn times_parse_and_print() {
    assert_eq!(parse_time("2024-01-01 00:00:00"), Some(T0));
    assert_eq!(parse_time("2024-01-01T00:00:00Z"), Some(T0));
    assert_eq!(parse_time("2024-01-01"), Some(T0));
    assert_eq!(parse_time("yesterday"), None);
    assert_eq!(format_time(T0 + 3661, false), "2024-01-01 01:01:01");
    assert_eq!(format_time(T0, true), "2024-01-01");
    assert_eq!(glob("50%_off*[x]"), "50*?off[*][[]x]");
}

/// A time text that carries parameters and repeats in the SQL (months) binds them again in order,
/// and parameters after it keep their places.
#[tokio::test]
async fn repeated_time_expressions_keep_their_parameters_in_order() {
    let pool = pool().await;
    let body = run(
        &pool,
        "SELECT toStartOfMonth(toDateTime('2024-03-15 10:00:00')) AS m, \
         toStartOfInterval(toDateTime('2024-03-15 10:07:00'), INTERVAL '5' MINUTE) AS f, \
         count() AS n FROM weather WHERE index1 = 'rome' GROUP BY m, f",
    )
    .await;
    assert_eq!(
        data(&body),
        json!([{"m": "2024-03-01", "f": "2024-03-15 10:05:00", "n": "2"}])
    );
}
