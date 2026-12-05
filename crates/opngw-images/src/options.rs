//! Cloudflare's transformation options (ADR-0131 §1), from the URL form
//! (`width=100,fit=cover,…`) and from the binding's JSON (`{"width": 100, "fit": "cover"}`).
//! Both forms become a JSON object first and share one parser, so they accept the same names,
//! aliases, ranges and defaults.

use serde_json::{Map, Value};

use crate::{Error, Rgba};

/// Most characters of URL options.
pub const MAX_URL_OPTIONS: usize = 1000;

/// How the image fits the requested box.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Fit {
    #[default]
    ScaleDown,
    Contain,
    Cover,
    Crop,
    AspectCrop,
    Pad,
    Squeeze,
    ScaleUp,
}

/// Output format; `Auto` follows the client's `Accept` header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Auto,
    Avif,
    Webp,
    Jpeg,
    BaselineJpeg,
    Png,
    Gif,
    Json,
}

impl Format {
    /// The MIME type of an encoded format (`None` for `auto`).
    #[must_use]
    pub fn mime(self) -> Option<&'static str> {
        Some(match self {
            Self::Auto => return None,
            Self::Avif => "image/avif",
            Self::Webp => "image/webp",
            Self::Jpeg | Self::BaselineJpeg => "image/jpeg",
            Self::Png => "image/png",
            Self::Gif => "image/gif",
            Self::Json => "application/json",
        })
    }

    /// A format by Cloudflare's name or by MIME type (the binding's `output.format`).
    ///
    /// # Errors
    ///
    /// 9401 for an unknown name, 9432 for raw pixel outputs (`rgb`, `rgba`).
    pub fn parse(name: &str) -> Result<Self, Error> {
        Ok(match name.to_ascii_lowercase().as_str() {
            "auto" => Self::Auto,
            "avif" | "image/avif" => Self::Avif,
            "webp" | "image/webp" => Self::Webp,
            "jpeg" | "jpg" | "image/jpeg" | "image/jpg" => Self::Jpeg,
            "baseline-jpeg" => Self::BaselineJpeg,
            "png" | "image/png" => Self::Png,
            "gif" | "image/gif" => Self::Gif,
            "json" | "application/json" => Self::Json,
            "rgb" | "rgba" => {
                return Err(Error::new(
                    9432,
                    format!("output format {name} is not supported"),
                ));
            }
            _ => return Err(Error::invalid(format!("unknown format {name}"))),
        })
    }
}

/// Requested width.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Width {
    Px(u32),
    /// `width=auto`: the client hint (`Sec-CH-Width`/`Width`) or the source's width.
    Auto,
}

/// Rectangle to cut off before anything else (`trim`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Trim {
    pub top: u32,
    pub right: u32,
    pub bottom: u32,
    pub left: u32,
    pub width: Option<u32>,
    pub height: Option<u32>,
}

/// A border added after resizing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Border {
    pub color: Rgba,
    pub top: u32,
    pub right: u32,
    pub bottom: u32,
    pub left: u32,
}

/// One transformation: Cloudflare's options with their defaults.
#[allow(clippy::struct_excessive_bools)] // Cloudflare's flags, one field each
#[derive(Debug, Clone, PartialEq)]
pub struct Transform {
    pub width: Option<Width>,
    pub height: Option<u32>,
    pub dpr: f32,
    pub fit: Fit,
    /// Focal point, 0–1 on both axes (centre by default; `auto` and `face` are the centre).
    pub gravity: (f32, f32),
    pub quality: Option<u8>,
    pub format: Option<Format>,
    pub anim: Option<bool>,
    pub background: Option<Rgba>,
    pub blur: f32,
    pub sharpen: f32,
    pub brightness: f32,
    pub contrast: f32,
    pub gamma: f32,
    pub saturation: f32,
    pub rotate: u16,
    pub flip_h: bool,
    pub flip_v: bool,
    pub trim: Option<Trim>,
    pub border: Option<Border>,
    pub compression_fast: bool,
    pub onerror_redirect: bool,
}

impl Default for Transform {
    fn default() -> Self {
        Self {
            width: None,
            height: None,
            dpr: 1.0,
            fit: Fit::default(),
            gravity: (0.5, 0.5),
            quality: None,
            format: None,
            anim: None,
            background: None,
            blur: 0.0,
            sharpen: 0.0,
            brightness: 1.0,
            contrast: 1.0,
            gamma: 1.0,
            saturation: 1.0,
            rotate: 0,
            flip_h: false,
            flip_v: false,
            trim: None,
            border: None,
            compression_fast: false,
            onerror_redirect: false,
        }
    }
}

impl Transform {
    /// Whether the transformation changes the pixels (format and quality aside).
    #[must_use]
    pub fn changes_pixels(&self) -> bool {
        let neutral = Self::default();
        self.width.is_some()
            || self.height.is_some()
            || self.blur > 0.0
            || self.sharpen > 0.0
            || (self.brightness - 1.0).abs() > f32::EPSILON
            || (self.contrast - 1.0).abs() > f32::EPSILON
            || !(self.gamma == 0.0 || (self.gamma - 1.0).abs() < f32::EPSILON)
            || (self.saturation - 1.0).abs() > f32::EPSILON
            || self.rotate != neutral.rotate
            || self.flip_h
            || self.flip_v
            || self.trim.is_some()
            || self.border.is_some()
    }

    /// Parses the options segment of `/cdn-cgi/image/<options>/<source>`.
    ///
    /// # Errors
    ///
    /// 9401 for malformed or invalid options.
    pub fn parse_url(options: &str) -> Result<Self, Error> {
        if options.len() > MAX_URL_OPTIONS {
            return Err(Error::invalid("too many options"));
        }
        let decoded = percent_encoding::percent_decode_str(options)
            .decode_utf8()
            .map_err(|_| Error::invalid("options are not UTF-8"))?;
        let map = parse_group(&decoded)?;
        if map.is_empty() {
            return Err(Error::invalid("at least one option is required"));
        }
        Self::from_json(&map, true)
    }

    /// Parses the binding's transformation object (`transform({...})`).
    ///
    /// # Errors
    ///
    /// 9401 for invalid options.
    pub fn from_json(map: &Map<String, Value>, url: bool) -> Result<Self, Error> {
        let mut t = Self::default();
        for (key, value) in map {
            let key = match key.as_str() {
                "w" => "width",
                "h" => "height",
                "q" => "quality",
                "f" => "format",
                "g" => "gravity",
                other => other,
            };
            match key {
                "width" => {
                    t.width = if value.as_str() == Some("auto") {
                        Some(Width::Auto)
                    } else {
                        Some(Width::Px(dimension(value, "width")?))
                    };
                }
                "height" => t.height = Some(dimension(value, "height")?),
                "dpr" => t.dpr = ranged(value, "dpr", 0.1, 10.0)? as f32,
                "fit" => t.fit = fit(value)?,
                "gravity" => t.gravity = gravity(value)?,
                "quality" => t.quality = Some(quality(value)?),
                "format" => {
                    t.format = Some(Format::parse(
                        value
                            .as_str()
                            .ok_or_else(|| Error::invalid("format must be a string"))?,
                    )?);
                }
                "anim" => t.anim = Some(boolean(value, "anim")?),
                "background" => t.background = Some(color(value)?),
                "blur" => t.blur = ranged(value, "blur", 0.0, 250.0)? as f32,
                "sharpen" => t.sharpen = ranged(value, "sharpen", 0.0, 10.0)? as f32,
                "brightness" => t.brightness = ranged(value, "brightness", 0.0, 10.0)? as f32,
                "contrast" => t.contrast = ranged(value, "contrast", 0.0, 10.0)? as f32,
                "gamma" => t.gamma = ranged(value, "gamma", 0.0, 10.0)? as f32,
                "saturation" => t.saturation = ranged(value, "saturation", 0.0, 10.0)? as f32,
                "rotate" => {
                    let r = number(value, "rotate")?;
                    t.rotate = match r as i64 {
                        0 | 360 => 0,
                        90 | -270 => 90,
                        180 | -180 => 180,
                        270 | -90 => 270,
                        _ => return Err(Error::invalid("rotate must be 90, 180 or 270")),
                    };
                }
                "flip" => match value.as_str() {
                    Some("h") => t.flip_h = true,
                    Some("v") => t.flip_v = true,
                    Some("hv" | "vh") => {
                        t.flip_h = true;
                        t.flip_v = true;
                    }
                    _ => return Err(Error::invalid("flip must be h, v or hv")),
                },
                "trim" => t.trim = Some(trim(value)?),
                "border" => t.border = Some(border(value)?),
                "compression" => match value.as_str() {
                    Some("fast") => t.compression_fast = true,
                    _ => return Err(Error::invalid("compression must be fast")),
                },
                "metadata" => match value.as_str() {
                    Some("keep" | "copyright" | "none") => {}
                    _ => return Err(Error::invalid("metadata must be keep, copyright or none")),
                },
                "onerror" if url => match value.as_str() {
                    Some("redirect") => t.onerror_redirect = true,
                    _ => return Err(Error::invalid("onerror must be redirect")),
                },
                "segment" | "zoom" | "upscale" | "draw" | "face-zoom" => {
                    return Err(Error::invalid(format!(
                        "{key} is not supported by opngw (ADR-0131)"
                    )));
                }
                // Unknown options are ignored, as Cloudflare does.
                _ => {}
            }
        }
        Ok(t)
    }
}

/// The binding's `output({...})`.
#[derive(Debug, Clone, PartialEq)]
pub struct Output {
    pub format: Format,
    pub quality: Option<u8>,
    pub anim: Option<bool>,
    pub background: Option<Rgba>,
}

impl Output {
    /// Parses the binding's output object; `format` is required.
    ///
    /// # Errors
    ///
    /// 9401 for invalid values, 9432 for a missing format.
    pub fn from_json(map: &Map<String, Value>) -> Result<Self, Error> {
        let format = map
            .get("format")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::new(9432, "output format is required"))?;
        Ok(Self {
            format: Format::parse(format)?,
            quality: map.get("quality").map(quality).transpose()?,
            anim: map.get("anim").map(|v| boolean(v, "anim")).transpose()?,
            background: map.get("background").map(color).transpose()?,
        })
    }

    /// The output of a URL transformation: its own format, quality and background.
    #[must_use]
    pub fn of(t: &Transform) -> Self {
        Self {
            format: t.format.unwrap_or(Format::Auto),
            quality: t.quality,
            anim: t.anim,
            background: t.background,
        }
    }
}

/// `a=1,b=(c=2,d=3)` into an object; nested groups become objects.
fn parse_group(s: &str) -> Result<Map<String, Value>, Error> {
    let mut map = Map::new();
    for part in split_top(s)? {
        if part.is_empty() {
            continue;
        }
        let (key, value) = part
            .split_once('=')
            .ok_or_else(|| Error::invalid(format!("option {part} has no value")))?;
        let key = key.trim();
        let value = value.trim();
        let value = if let Some(inner) = value.strip_prefix('(').and_then(|v| v.strip_suffix(')')) {
            Value::Object(parse_group(inner)?)
        } else {
            Value::String(value.to_owned())
        };
        // `trim.top=10` and the like.
        if let Some((outer, inner)) = key.split_once('.') {
            let entry = map
                .entry(outer.to_owned())
                .or_insert_with(|| Value::Object(Map::new()));
            if let Value::Object(nested) = entry {
                nested.insert(inner.to_owned(), value);
            }
        } else {
            map.insert(key.to_owned(), value);
        }
    }
    Ok(map)
}

/// Splits at commas outside parentheses.
fn split_top(s: &str) -> Result<Vec<&str>, Error> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut start = 0;
    for (i, c) in s.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth = depth
                    .checked_sub(1)
                    .ok_or_else(|| Error::invalid("unbalanced parentheses"))?;
            }
            ',' if depth == 0 => {
                parts.push(&s[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    if depth != 0 {
        return Err(Error::invalid("unbalanced parentheses"));
    }
    parts.push(&s[start..]);
    Ok(parts)
}

fn number(value: &Value, name: &str) -> Result<f64, Error> {
    let n = match value {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.trim().parse::<f64>().ok(),
        _ => None,
    };
    n.filter(|n| n.is_finite())
        .ok_or_else(|| Error::invalid(format!("{name} must be a number")))
}

fn ranged(value: &Value, name: &str, min: f64, max: f64) -> Result<f64, Error> {
    let n = number(value, name)?;
    if n < min || n > max {
        return Err(Error::invalid(format!(
            "{name} must be between {min} and {max}"
        )));
    }
    Ok(n)
}

fn dimension(value: &Value, name: &str) -> Result<u32, Error> {
    let n = number(value, name)?;
    if n < 1.0 {
        return Err(Error::invalid(format!("{name} must be a positive number")));
    }
    Ok(n.min(f64::from(crate::MAX_SIDE)).round() as u32)
}

fn boolean(value: &Value, name: &str) -> Result<bool, Error> {
    match value {
        Value::Bool(b) => Ok(*b),
        Value::String(s) if s == "true" || s == "1" => Ok(true),
        Value::String(s) if s == "false" || s == "0" => Ok(false),
        _ => Err(Error::invalid(format!("{name} must be true or false"))),
    }
}

fn quality(value: &Value) -> Result<u8, Error> {
    if let Some(name) = value.as_str() {
        match name {
            "high" => return Ok(90),
            "medium-high" => return Ok(75),
            "medium-low" => return Ok(55),
            "low" => return Ok(35),
            _ => {}
        }
    }
    // `quality: {quality, slow-connection-quality}`-like objects: the first value.
    if let Value::Object(map) = value
        && let Some(q) = map.get("quality").or_else(|| map.get("q"))
    {
        return quality(q);
    }
    Ok(ranged(value, "quality", 1.0, 100.0)?.round() as u8)
}

fn fit(value: &Value) -> Result<Fit, Error> {
    Ok(match value.as_str() {
        Some("scale-down") => Fit::ScaleDown,
        Some("contain") => Fit::Contain,
        Some("cover") => Fit::Cover,
        Some("crop") => Fit::Crop,
        Some("aspect-crop") => Fit::AspectCrop,
        Some("pad") => Fit::Pad,
        Some("squeeze") => Fit::Squeeze,
        Some("scale-up") => Fit::ScaleUp,
        _ => {
            return Err(Error::invalid(
                "fit must be scale-down, contain, cover, crop, aspect-crop, pad, squeeze or scale-up",
            ));
        }
    })
}

fn gravity(value: &Value) -> Result<(f32, f32), Error> {
    let unit = |v: &Value, n: &str| -> Result<f32, Error> { Ok(ranged(v, n, 0.0, 1.0)? as f32) };
    match value {
        Value::String(s) => match s.as_str() {
            "auto" | "face" | "center" | "centre" => Ok((0.5, 0.5)),
            "left" => Ok((0.0, 0.5)),
            "right" => Ok((1.0, 0.5)),
            "top" => Ok((0.5, 0.0)),
            "bottom" => Ok((0.5, 1.0)),
            other => {
                let (x, y) = other
                    .split_once('x')
                    .ok_or_else(|| Error::invalid("gravity must be a side, auto or XxY"))?;
                Ok((
                    unit(&Value::String(x.to_owned()), "gravity x")?,
                    unit(&Value::String(y.to_owned()), "gravity y")?,
                ))
            }
        },
        Value::Object(map) => {
            if let Some(mode) = map.get("mode").and_then(Value::as_str)
                && mode != "remainder"
            {
                return Err(Error::invalid("gravity mode must be remainder"));
            }
            let x = map.get("x").map_or(Ok(0.5), |v| unit(v, "gravity x"))?;
            let y = map.get("y").map_or(Ok(0.5), |v| unit(v, "gravity y"))?;
            Ok((x, y))
        }
        _ => Err(Error::invalid("gravity must be a side, auto or XxY")),
    }
}

fn trim(value: &Value) -> Result<Trim, Error> {
    let px = |v: Option<&Value>, n: &str| -> Result<u32, Error> {
        v.map_or(Ok(0), |v| Ok(ranged(v, n, 0.0, 100_000.0)?.round() as u32))
    };
    match value {
        // URL form: `trim=top;right;bottom;left`.
        Value::String(s) => {
            let parts: Vec<&str> = s.split(';').collect();
            if parts.len() != 4 {
                return Err(Error::invalid("trim must be top;right;bottom;left"));
            }
            let v = |i: usize, n: &str| px(Some(&Value::String(parts[i].to_owned())), n);
            Ok(Trim {
                top: v(0, "trim top")?,
                right: v(1, "trim right")?,
                bottom: v(2, "trim bottom")?,
                left: v(3, "trim left")?,
                width: None,
                height: None,
            })
        }
        Value::Object(map) => Ok(Trim {
            top: px(map.get("top"), "trim top")?,
            right: px(map.get("right"), "trim right")?,
            bottom: px(map.get("bottom"), "trim bottom")?,
            left: px(map.get("left"), "trim left")?,
            width: map
                .get("width")
                .map(|v| dimension(v, "trim width"))
                .transpose()?,
            height: map
                .get("height")
                .map(|v| dimension(v, "trim height"))
                .transpose()?,
        }),
        _ => Err(Error::invalid("trim must be an object")),
    }
}

fn border(value: &Value) -> Result<Border, Error> {
    let Value::Object(map) = value else {
        return Err(Error::invalid("border must be an object"));
    };
    let side = |k: &str| -> Result<Option<u32>, Error> {
        map.get(k)
            .map(|v| Ok(ranged(v, "border", 0.0, 10_000.0)?.round() as u32))
            .transpose()
    };
    let all = side("width")?.unwrap_or(0);
    Ok(Border {
        color: map
            .get("color")
            .map(color)
            .transpose()?
            .unwrap_or([0, 0, 0, 255]),
        top: side("top")?.unwrap_or(all),
        right: side("right")?.unwrap_or(all),
        bottom: side("bottom")?.unwrap_or(all),
        left: side("left")?.unwrap_or(all),
    })
}

/// A CSS colour: `#rgb`, `#rrggbb`, `#rrggbbaa`, `rgb()`, `rgba()` or a basic name.
///
/// # Errors
///
/// 9401 for anything else.
pub fn color(value: &Value) -> Result<Rgba, Error> {
    let s = value
        .as_str()
        .ok_or_else(|| Error::invalid("colour must be a string"))?
        .trim()
        .to_ascii_lowercase();
    let bad = || Error::invalid(format!("invalid colour {s}"));
    if let Some(hex) = s.strip_prefix('#') {
        let h = |i: usize, n: usize| u8::from_str_radix(&hex[i..i + n], 16).map_err(|_| bad());
        return match hex.len() {
            3 => Ok([h(0, 1)? * 17, h(1, 1)? * 17, h(2, 1)? * 17, 255]),
            6 => Ok([h(0, 2)?, h(2, 2)?, h(4, 2)?, 255]),
            8 => Ok([h(0, 2)?, h(2, 2)?, h(4, 2)?, h(6, 2)?]),
            _ => Err(bad()),
        };
    }
    if let Some(inner) = s
        .strip_prefix("rgba(")
        .or_else(|| s.strip_prefix("rgb("))
        .and_then(|r| r.strip_suffix(')'))
    {
        let parts: Vec<&str> = inner.split(',').map(str::trim).collect();
        if parts.len() != 3 && parts.len() != 4 {
            return Err(bad());
        }
        let c = |p: &str| p.parse::<u8>().map_err(|_| bad());
        let a = match parts.get(3) {
            Some(a) => {
                let a: f32 = a.parse().map_err(|_| bad())?;
                if !(0.0..=1.0).contains(&a) {
                    return Err(bad());
                }
                (a * 255.0).round() as u8
            }
            None => 255,
        };
        return Ok([c(parts[0])?, c(parts[1])?, c(parts[2])?, a]);
    }
    Ok(match s.as_str() {
        "white" => [255, 255, 255, 255],
        "black" => [0, 0, 0, 255],
        "red" => [255, 0, 0, 255],
        "green" => [0, 128, 0, 255],
        "lime" => [0, 255, 0, 255],
        "blue" => [0, 0, 255, 255],
        "yellow" => [255, 255, 0, 255],
        "gray" | "grey" => [128, 128, 128, 255],
        "silver" => [192, 192, 192, 255],
        "orange" => [255, 165, 0, 255],
        "purple" => [128, 0, 128, 255],
        "transparent" => [0, 0, 0, 0],
        _ => return Err(bad()),
    })
}
