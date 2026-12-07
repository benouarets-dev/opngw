//! The files a sink receives (ADR-0159 §4): NDJSON (optionally gzip) or Parquet.

use std::io::Write as _;
use std::sync::Arc;

use arrow_array::RecordBatch;
use parquet::arrow::ArrowWriter;
use parquet::basic::{Compression, GzipLevel};
use parquet::file::properties::WriterProperties;
use serde_json::{Map, Value, json};

use super::schema::{self, Field, Ids};

/// Rows per Arrow batch while encoding.
const BATCH: usize = 8192;

/// How a sink writes its files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Format {
    Json {
        gzip: bool,
        unix_millis: bool,
        decimal_strings: bool,
    },
    Parquet {
        /// `uncompressed`, `snappy`, `gzip`, `zstd` (written as snappy) or `lz4`.
        compression: String,
        row_group_bytes: Option<u64>,
    },
}

impl Format {
    /// The format of a sink's `format` object (Parquet with zstd when absent, Wrangler's
    /// default).
    #[must_use]
    pub fn of(format: Option<&Value>) -> Self {
        let get = |k: &str| format.and_then(|f| f.get(k)).and_then(Value::as_str);
        if get("type") == Some("json") {
            Self::Json {
                gzip: get("compression") == Some("gzip"),
                unix_millis: get("timestamp_format") == Some("unix_millis"),
                decimal_strings: get("decimal_encoding") == Some("string"),
            }
        } else {
            Self::Parquet {
                compression: get("compression").unwrap_or("zstd").to_owned(),
                row_group_bytes: format
                    .and_then(|f| f.get("row_group_bytes"))
                    .and_then(Value::as_u64)
                    .filter(|b| *b > 0),
            }
        }
    }

    /// The format a sink's files are actually written in, as its API reports it, with a warning
    /// for each configured setting that is written differently (ADR-0159 §4): Parquet's `zstd`
    /// has no pure-Rust encoder here and is written as snappy, and an `r2_data_catalog` sink
    /// always writes snappy Parquet (Iceberg data files).
    #[must_use]
    pub fn written(kind: &str, format: Option<&Value>) -> (Value, Vec<String>) {
        let configured = format
            .filter(|f| !f.is_null())
            .and_then(|f| f.get("compression"))
            .and_then(Value::as_str);
        let mut warnings = Vec::new();
        if matches!(kind, "r2_data_catalog" | "basin_catalog") {
            let json = format.and_then(|f| f.get("type")).and_then(Value::as_str) == Some("json");
            if json {
                warnings
                    .push("json not supported for catalog sinks, written as parquet".to_owned());
            }
            if let Some(c) = configured.filter(|c| *c != "snappy") {
                warnings.push(format!("{c} not supported, written as snappy"));
            }
            return (
                json!({ "type": "parquet", "compression": "snappy" }),
                warnings,
            );
        }
        let Some(mut view) = format.filter(|f| f.is_object()).cloned() else {
            return (
                json!({ "type": "parquet", "compression": "snappy" }),
                warnings,
            );
        };
        if view.get("type").and_then(Value::as_str) == Some("parquet")
            && matches!(configured, None | Some("zstd"))
        {
            if configured == Some("zstd") {
                warnings.push("zstd not supported, written as snappy".to_owned());
            }
            view["compression"] = json!("snappy");
        }
        (view, warnings)
    }

    /// Checks a sink's `format` object.
    ///
    /// # Errors
    ///
    /// An unknown type or compression.
    pub fn check(format: &Value) -> Result<(), String> {
        let get = |k: &str| format.get(k).and_then(Value::as_str);
        match get("type") {
            Some("json") => match get("compression") {
                None | Some("uncompressed" | "gzip") => Ok(()),
                Some(c) => Err(format!("JSON files are uncompressed or gzip, not {c:?}")),
            },
            Some("parquet") => match get("compression") {
                None | Some("uncompressed" | "snappy" | "gzip" | "zstd" | "lz4") => Ok(()),
                Some(c) => Err(format!("unknown Parquet compression {c:?}")),
            },
            other => Err(format!(
                "format.type must be json or parquet, not {other:?}"
            )),
        }
    }

    /// The file name extension.
    #[must_use]
    pub const fn extension(&self) -> &'static str {
        match self {
            Self::Json { gzip: true, .. } => "json.gz",
            Self::Json { .. } => "json",
            Self::Parquet { .. } => "parquet",
        }
    }

    /// The content type of the files.
    #[must_use]
    pub const fn content_type(&self) -> &'static str {
        match self {
            Self::Json { gzip: true, .. } => "application/gzip",
            Self::Json { .. } => "application/x-ndjson",
            Self::Parquet { .. } => "application/vnd.apache.parquet",
        }
    }
}

/// Writes rows as one file; `ids`: Parquet columns carry these Iceberg field ids (by path, see
/// [`schema::arrow`]).
///
/// # Errors
///
/// Encoding failed.
pub fn write(
    format: &Format,
    fields: &[Field],
    rows: &[Map<String, Value>],
    ids: Option<&Ids>,
) -> Result<Vec<u8>, String> {
    match format {
        Format::Json {
            gzip,
            unix_millis,
            decimal_strings,
        } => {
            let mut out = Vec::new();
            for row in rows {
                let mut object = Map::new();
                for f in fields {
                    let v = row.get(f.name()).unwrap_or(&Value::Null);
                    object.insert(
                        f.name().to_owned(),
                        schema::for_json(f, v, *unix_millis, *decimal_strings),
                    );
                }
                serde_json::to_writer(&mut out, &object).map_err(|e| e.to_string())?;
                out.push(b'\n');
            }
            if *gzip {
                let mut encoder =
                    flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
                encoder.write_all(&out).map_err(|e| e.to_string())?;
                encoder.finish().map_err(|e| e.to_string())
            } else {
                Ok(out)
            }
        }
        Format::Parquet {
            compression,
            row_group_bytes,
        } => parquet(fields, rows, compression, *row_group_bytes, ids),
    }
}

/// The Parquet codec of a sink's compression; `zstd` has no pure-Rust encoder in the parquet
/// crate and is written as snappy (ADR-0159 §4).
fn codec(compression: &str) -> Compression {
    match compression {
        "uncompressed" => Compression::UNCOMPRESSED,
        "gzip" => Compression::GZIP(GzipLevel::default()),
        "lz4" => Compression::LZ4_RAW,
        _ => Compression::SNAPPY,
    }
}

/// Arrow record batches of canonical rows.
///
/// # Errors
///
/// A value did not decode.
pub fn batches(
    fields: &[Field],
    rows: &[Map<String, Value>],
    ids: Option<&Ids>,
) -> Result<(Arc<arrow_schema::Schema>, Vec<RecordBatch>), String> {
    let schema = Arc::new(schema::arrow(fields, ids));
    let mut decoder = arrow_json::ReaderBuilder::new(Arc::clone(&schema))
        .with_batch_size(BATCH)
        .build_decoder()
        .map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for chunk in rows.chunks(BATCH) {
        let values: Vec<Value> = chunk
            .iter()
            .map(|row| {
                Value::Object(
                    fields
                        .iter()
                        .map(|f| {
                            (
                                f.name().to_owned(),
                                schema::for_arrow(f, row.get(f.name()).unwrap_or(&Value::Null)),
                            )
                        })
                        .collect(),
                )
            })
            .collect();
        decoder.serialize(&values).map_err(|e| e.to_string())?;
        if let Some(batch) = decoder.flush().map_err(|e| e.to_string())? {
            out.push(batch);
        }
    }
    Ok((schema, out))
}

fn parquet(
    fields: &[Field],
    rows: &[Map<String, Value>],
    compression: &str,
    row_group_bytes: Option<u64>,
    ids: Option<&Ids>,
) -> Result<Vec<u8>, String> {
    let (schema, batches) = batches(fields, rows, ids)?;
    let mut props = WriterProperties::builder()
        .set_compression(codec(compression))
        .set_created_by(format!("opngw {}", env!("CARGO_PKG_VERSION")));
    if let Some(bytes) = row_group_bytes.and_then(|b| usize::try_from(b).ok()) {
        props = props.set_max_row_group_bytes(Some(bytes.max(1024 * 1024)));
    }
    let mut out = Vec::new();
    let mut writer =
        ArrowWriter::try_new(&mut out, schema, Some(props.build())).map_err(|e| e.to_string())?;
    for batch in &batches {
        writer.write(batch).map_err(|e| e.to_string())?;
    }
    writer.close().map_err(|e| e.to_string())?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
    use serde_json::json;

    use super::*;

    #[test]
    fn sinks_report_the_codec_they_write() {
        let (format, warnings) = Format::written(
            "r2",
            Some(&json!({ "type": "parquet", "compression": "zstd" })),
        );
        assert_eq!(
            format,
            json!({ "type": "parquet", "compression": "snappy" })
        );
        assert_eq!(
            warnings,
            vec!["zstd not supported, written as snappy".to_owned()]
        );
        let (format, warnings) = Format::written(
            "r2",
            Some(&json!({ "type": "parquet", "compression": "gzip" })),
        );
        assert_eq!(format, json!({ "type": "parquet", "compression": "gzip" }));
        assert_eq!(warnings, Vec::<String>::new());
        let (format, warnings) = Format::written("r2", None);
        assert_eq!(
            format,
            json!({ "type": "parquet", "compression": "snappy" })
        );
        assert_eq!(warnings, Vec::<String>::new());
        let (format, warnings) = Format::written(
            "r2_data_catalog",
            Some(&json!({ "type": "parquet", "compression": "zstd" })),
        );
        assert_eq!(
            format,
            json!({ "type": "parquet", "compression": "snappy" })
        );
        assert_eq!(
            warnings,
            vec!["zstd not supported, written as snappy".to_owned()]
        );
        let (_, warnings) = Format::written("r2_data_catalog", None);
        assert_eq!(warnings, Vec::<String>::new());
    }

    fn fields() -> Vec<Field> {
        serde_json::from_value(json!([
            { "name": "id", "type": "int64", "required": true },
            { "name": "at", "type": "timestamp" },
            { "name": "price", "type": "decimal128", "precision": 10, "scale": 2 },
            { "name": "tags", "type": "list", "items": { "type": "string" } },
            { "name": "geo", "type": "struct", "fields": [{ "name": "lat", "type": "float64" }] },
            { "name": "raw", "type": "binary" },
            { "name": "extra", "type": "json" }
        ]))
        .unwrap()
    }

    fn rows() -> Vec<Map<String, Value>> {
        vec![
            json!({ "id": 1, "at": 1_796_637_600_000_i64, "price": "12.50", "tags": ["a", "b"],
                    "geo": { "lat": 1.5 }, "raw": "AAE=", "extra": { "k": [1] } }),
            json!({ "id": 2, "at": null, "price": null, "tags": null, "geo": null, "raw": null,
                    "extra": null }),
        ]
        .into_iter()
        .map(|v| v.as_object().unwrap().clone())
        .collect()
    }

    #[test]
    fn parquet_files_read_back() {
        for compression in ["uncompressed", "snappy", "gzip", "zstd", "lz4"] {
            let format = Format::Parquet {
                compression: compression.into(),
                row_group_bytes: None,
            };
            let ids = schema::Ids::from([("id".to_owned(), 1)]);
            let bytes = write(&format, &fields(), &rows(), Some(&ids)).unwrap();
            assert_eq!(&bytes[..4], b"PAR1");
            let reader = ParquetRecordBatchReaderBuilder::try_new(Bytes::from(bytes))
                .unwrap()
                .build()
                .unwrap();
            let batches: Vec<RecordBatch> = reader.map(Result::unwrap).collect();
            assert_eq!(batches.iter().map(RecordBatch::num_rows).sum::<usize>(), 2);
            assert_eq!(batches[0].num_columns(), 7);
        }
    }

    #[test]
    fn json_files_follow_the_format() {
        let format = Format::of(Some(&json!({ "type": "json" })));
        let text = String::from_utf8(write(&format, &fields(), &rows(), None).unwrap()).unwrap();
        let first: Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
        assert_eq!(first["at"], json!("2026-12-07T10:00:00Z"));
        assert_eq!(first["price"], json!(12.5));
        assert_eq!(first["extra"], json!({ "k": [1] }));
        let gz = Format::of(Some(&json!({ "type": "json", "compression": "gzip" })));
        assert_eq!(gz.extension(), "json.gz");
        let bytes = write(&gz, &fields(), &rows(), None).unwrap();
        assert_eq!(&bytes[..2], &[0x1f, 0x8b]);
        assert!(Format::check(&json!({ "type": "csv" })).is_err());
        assert!(Format::check(&json!({ "type": "parquet", "compression": "zstd" })).is_ok());
    }
}
