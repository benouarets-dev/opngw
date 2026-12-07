//! Image transformations like Cloudflare Images (ADR-0131 §1): the gateway's
//! `/cdn-cgi/image/<options>/<source>` and the control plane's `images` binding both call
//! [`info`] and [`process`]. Pure Rust: decoders JPEG, PNG, GIF, WebP, BMP, TIFF, ICO; encoders
//! JPEG, PNG, GIF, WebP and AVIF. Errors carry Cloudflare's numeric codes.

#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss,
    clippy::cast_possible_wrap,
    clippy::cast_lossless,
    clippy::many_single_char_names,
    clippy::similar_names
)]

mod options;
mod pixels;

use std::io::Cursor;

use image::codecs::avif::AvifEncoder;
use image::codecs::gif::GifEncoder;
use image::codecs::jpeg::JpegEncoder;
use image::codecs::png::PngEncoder;
use image::{DynamicImage, ImageDecoder, ImageFormat, ImageReader, Limits, RgbaImage};
use serde_json::json;

pub use options::{Border, Fit, Format, MAX_URL_OPTIONS, Output, Transform, Trim, Width, color};

/// An RGBA colour.
pub type Rgba = [u8; 4];

/// Largest input in bytes (Cloudflare's 100 MB).
pub const MAX_INPUT: usize = 100 * 1000 * 1000;
/// Most pixels of an input (Cloudflare's 100 megapixels).
pub const MAX_PIXELS: u64 = 100_000_000;
/// Largest side of an output.
pub const MAX_SIDE: u32 = 12_000;
/// Default quality.
pub const DEFAULT_QUALITY: u8 = 85;

/// A failed transformation: Cloudflare's code (9401 …) and a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error {
    pub code: u16,
    pub message: String,
}

impl Error {
    /// An error with a code.
    #[must_use]
    pub fn new(code: u16, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    /// 9401: invalid options.
    #[must_use]
    pub fn invalid(message: impl Into<String>) -> Self {
        Self::new(9401, message)
    }

    /// The HTTP status of the bindings RPC for this code.
    #[must_use]
    pub fn status(&self) -> u16 {
        match self.code {
            9401 | 9432 => 400,
            9402 | 9413 => 413,
            9520 => 415,
            9412 | 9523 => 422,
            9529 => 504,
            _ => 500,
        }
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for Error {}

/// What `info()` answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Info {
    pub format: &'static str,
    pub file_size: usize,
    /// `None` for SVG.
    pub dimensions: Option<(u32, u32)>,
}

impl Info {
    /// Cloudflare's shape: `{format, fileSize, width, height}` (SVG: `{format}`).
    #[must_use]
    pub fn to_json(&self) -> serde_json::Value {
        match self.dimensions {
            Some((width, height)) => json!({
                "format": self.format,
                "fileSize": self.file_size,
                "width": width,
                "height": height,
            }),
            None => json!({ "format": self.format }),
        }
    }
}

/// An overlay (`draw()` of the binding).
#[derive(Debug, Clone)]
pub struct Draw<'a> {
    pub input: &'a [u8],
    pub transforms: Vec<Transform>,
    pub opacity: f32,
    /// `true`, `"x"` or `"y"` as (x, y).
    pub repeat: (bool, bool),
    pub top: Option<i64>,
    pub left: Option<i64>,
    pub bottom: Option<i64>,
    pub right: Option<i64>,
}

/// One call: input, transformations in order, overlays and the output.
#[derive(Debug, Clone)]
pub struct Request<'a> {
    pub input: &'a [u8],
    pub transforms: Vec<Transform>,
    pub draws: Vec<Draw<'a>>,
    pub output: Output,
    /// The client's `Accept` header (for `format: auto`).
    pub accept: Option<&'a str>,
    /// The client's width hint (`Sec-CH-Width`/`Width`, for `width=auto`).
    pub width_hint: Option<u32>,
}

/// The answer.
#[derive(Debug, Clone)]
pub struct Processed {
    pub body: Vec<u8>,
    pub content_type: &'static str,
    pub width: u32,
    pub height: u32,
    /// `Warning: cf-images 299 "<reason>"` values.
    pub warnings: Vec<&'static str>,
    /// Whether `Vary: Accept` applies (`format: auto`).
    pub vary_accept: bool,
    pub quality: u8,
}

fn is_svg(bytes: &[u8]) -> bool {
    let head = &bytes[..bytes.len().min(1024)];
    let text = String::from_utf8_lossy(head);
    let text = text.trim_start_matches('\u{feff}').trim_start();
    (text.starts_with("<?xml") || text.starts_with("<svg") || text.starts_with("<!--"))
        && text.contains("<svg")
}

fn sniff(bytes: &[u8]) -> Result<ImageFormat, Error> {
    if bytes.len() > MAX_INPUT {
        return Err(Error::new(9402, "image is larger than 100 MB"));
    }
    let format = image::guess_format(bytes)
        .map_err(|_| Error::new(9520, "image format is not supported"))?;
    match format {
        ImageFormat::Jpeg
        | ImageFormat::Png
        | ImageFormat::Gif
        | ImageFormat::WebP
        | ImageFormat::Bmp
        | ImageFormat::Tiff
        | ImageFormat::Ico
        | ImageFormat::Avif => Ok(format),
        _ => Err(Error::new(9520, "image format is not supported")),
    }
}

fn mime_of(format: ImageFormat) -> &'static str {
    match format {
        ImageFormat::Jpeg => "image/jpeg",
        ImageFormat::Png => "image/png",
        ImageFormat::Gif => "image/gif",
        ImageFormat::WebP => "image/webp",
        ImageFormat::Bmp => "image/bmp",
        ImageFormat::Tiff => "image/tiff",
        ImageFormat::Ico => "image/x-icon",
        ImageFormat::Avif => "image/avif",
        _ => "application/octet-stream",
    }
}

fn reader(bytes: &[u8], format: ImageFormat) -> ImageReader<Cursor<&[u8]>> {
    let mut reader = ImageReader::with_format(Cursor::new(bytes), format);
    let mut limits = Limits::default();
    limits.max_alloc = Some(1 << 30);
    reader.limits(limits);
    reader
}

/// Format, size and dimensions of an image without decoding its pixels.
///
/// # Errors
///
/// 9402 (too large), 9520 (format), 9523 (unreadable).
pub fn info(bytes: &[u8]) -> Result<Info, Error> {
    if is_svg(bytes) {
        return Ok(Info {
            format: "image/svg+xml",
            file_size: bytes.len(),
            dimensions: None,
        });
    }
    let format = sniff(bytes)?;
    let dimensions = if format == ImageFormat::Avif {
        let probe = zenavif::detect::probe(bytes)
            .map_err(|e| Error::new(9523, format!("cannot read the image: {e}")))?;
        (probe.width, probe.height)
    } else {
        reader(bytes, format)
            .into_decoder()
            .map_err(|e| Error::new(9523, format!("cannot read the image: {e}")))?
            .dimensions()
    };
    Ok(Info {
        format: mime_of(format),
        file_size: bytes.len(),
        dimensions: Some(dimensions),
    })
}

/// Decodes an image (its first frame), applying the EXIF orientation.
fn decode(bytes: &[u8]) -> Result<(DynamicImage, ImageFormat), Error> {
    let format = sniff(bytes)?;
    if format == ImageFormat::Avif {
        return Ok((decode_avif(bytes)?, format));
    }
    let mut decoder = reader(bytes, format)
        .into_decoder()
        .map_err(|e| Error::new(9523, format!("cannot read the image: {e}")))?;
    let (w, h) = decoder.dimensions();
    if u64::from(w) * u64::from(h) > MAX_PIXELS {
        return Err(Error::new(9413, "image is larger than 100 megapixels"));
    }
    let orientation = decoder.orientation().ok();
    let mut image = DynamicImage::from_decoder(decoder)
        .map_err(|e| Error::new(9523, format!("cannot decode the image: {e}")))?;
    if let Some(o) = orientation {
        image.apply_orientation(o);
    }
    Ok((image, format))
}

/// Decodes an AVIF image (its first frame) with rav1d's safe Rust port (`zenavif`), bounded
/// to [`MAX_PIXELS`] before any pixel is allocated.
fn decode_avif(bytes: &[u8]) -> Result<DynamicImage, Error> {
    use zenavif::PixelBuffer;
    use zenpixels::PixelFormat;

    let probe = zenavif::detect::probe(bytes)
        .map_err(|e| Error::new(9523, format!("cannot read the image: {e}")))?;
    if u64::from(probe.width) * u64::from(probe.height) > MAX_PIXELS {
        return Err(Error::new(9413, "image is larger than 100 megapixels"));
    }
    let config = zenavif::DecoderConfig::new()
        .threads(1)
        .prefer_8bit(true)
        .frame_size_limit(u32::try_from(MAX_PIXELS).unwrap_or(u32::MAX));
    let buffer: PixelBuffer = zenavif::decode_with(bytes, &config, &zenavif::Unstoppable)
        .map_err(|e| Error::new(9523, format!("cannot decode the image: {e}")))?;
    let (w, h) = (buffer.width(), buffer.height());
    let format = buffer.descriptor().format;
    let bytes = buffer.copy_to_contiguous_bytes();
    let wide = |b: &[u8]| -> Vec<u16> {
        b.as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_ne_bytes(*c))
            .collect()
    };
    let image = match format {
        PixelFormat::Rgb8 => image::RgbImage::from_raw(w, h, bytes).map(DynamicImage::ImageRgb8),
        PixelFormat::Rgba8 => image::RgbaImage::from_raw(w, h, bytes).map(DynamicImage::ImageRgba8),
        PixelFormat::Rgb16 => {
            image::ImageBuffer::from_raw(w, h, wide(&bytes)).map(DynamicImage::ImageRgb16)
        }
        PixelFormat::Rgba16 => {
            image::ImageBuffer::from_raw(w, h, wide(&bytes)).map(DynamicImage::ImageRgba16)
        }
        _ => None,
    };
    image.ok_or_else(|| Error::new(9523, "cannot decode the image: unexpected pixel layout"))
}

/// Runs a transformation request.
///
/// # Errors
///
/// Cloudflare's codes: 9401 options, 9402/9413 size, 9520 format, 9523 decoding.
pub fn process(request: &Request<'_>) -> Result<Processed, Error> {
    if is_svg(request.input) {
        // SVG is passed through unchanged, as Cloudflare does.
        return Ok(Processed {
            body: request.input.to_vec(),
            content_type: "image/svg+xml",
            width: 0,
            height: 0,
            warnings: Vec::new(),
            vary_accept: false,
            quality: 0,
        });
    }
    let (decoded, source) = decode(request.input)?;
    let (orig_w, orig_h) = (decoded.width(), decoded.height());
    let has_alpha = decoded.color().has_alpha();
    let output = &request.output;
    let quality = output.quality.unwrap_or(DEFAULT_QUALITY);

    if output.format == Format::Json {
        let mut image = decoded.to_rgba8();
        for t in &request.transforms {
            image = pixels::apply(image, t, request.width_hint, output.background)?;
        }
        let body = json!({
            "width": image.width(),
            "height": image.height(),
            "original": {
                "file_size": request.input.len(),
                "width": orig_w,
                "height": orig_h,
                "format": mime_of(source),
            },
        });
        return Ok(Processed {
            body: body.to_string().into_bytes(),
            content_type: "application/json",
            width: image.width(),
            height: image.height(),
            warnings: Vec::new(),
            vary_accept: false,
            quality,
        });
    }

    let vary_accept = output.format == Format::Auto;
    let target = match output.format {
        Format::Auto => auto_format(request.accept, source, has_alpha),
        other => other,
    };

    // Nothing to change and the same format: the original bytes (keeps animations).
    let untouched = request.transforms.iter().all(|t| !t.changes_pixels())
        && request.draws.is_empty()
        && output.quality.is_none()
        && Some(target.mime().unwrap_or_default()) == Some(mime_of(source));
    if untouched {
        return Ok(Processed {
            body: request.input.to_vec(),
            content_type: mime_of(source),
            width: orig_w,
            height: orig_h,
            warnings: Vec::new(),
            vary_accept,
            quality,
        });
    }

    let mut image = decoded.to_rgba8();
    drop(decoded);
    for t in &request.transforms {
        image = pixels::apply(image, t, request.width_hint, output.background)?;
    }
    for draw in &request.draws {
        let (overlay, _) = decode(draw.input)?;
        let mut overlay = overlay.to_rgba8();
        for t in &draw.transforms {
            overlay = pixels::apply(overlay, t, None, None)?;
        }
        pixels::draw(&mut image, &overlay, draw);
    }

    let fast = request.transforms.iter().any(|t| t.compression_fast);
    let body = encode(&image, target, quality, output.background, fast)?;
    Ok(Processed {
        content_type: target.mime().unwrap_or("image/jpeg"),
        width: image.width(),
        height: image.height(),
        body,
        warnings: Vec::new(),
        vary_accept,
        quality,
    })
}

/// `format: auto` (ADR-0131 §1).
fn auto_format(accept: Option<&str>, source: ImageFormat, has_alpha: bool) -> Format {
    let accept = accept.unwrap_or_default();
    if accept.contains("image/avif") {
        return Format::Avif;
    }
    if has_alpha && accept.contains("image/webp") {
        return Format::Webp;
    }
    match source {
        ImageFormat::Jpeg => Format::Jpeg,
        ImageFormat::Gif if !has_alpha => Format::Gif,
        _ if has_alpha => Format::Png,
        ImageFormat::Png => Format::Png,
        _ => Format::Jpeg,
    }
}

fn encode(
    image: &RgbaImage,
    format: Format,
    quality: u8,
    background: Option<Rgba>,
    fast: bool,
) -> Result<Vec<u8>, Error> {
    let failed = |e: image::ImageError| Error::new(9523, format!("cannot encode the image: {e}"));
    let mut out = Vec::new();
    match format {
        Format::Jpeg | Format::BaselineJpeg | Format::Auto | Format::Json => {
            let flat = pixels::flatten(image, background.unwrap_or([255, 255, 255, 255]));
            let q = if fast { quality.min(80) } else { quality };
            JpegEncoder::new_with_quality(&mut out, q)
                .encode_image(&flat)
                .map_err(failed)?;
        }
        Format::Png => {
            image
                .write_with_encoder(PngEncoder::new(&mut out))
                .map_err(failed)?;
        }
        Format::Gif => {
            let mut encoder = GifEncoder::new(&mut out);
            encoder
                .encode(
                    image.as_raw(),
                    image.width(),
                    image.height(),
                    image::ExtendedColorType::Rgba8,
                )
                .map_err(failed)?;
        }
        Format::Webp => {
            // Lossy VP8 (with an alpha plane when needed) like Cloudflare; quality 100 stays
            // lossless (ADR-0131 addendum 2026-12-07).
            // Opaque images go in as RGB, so the file gets no alpha plane.
            let (w, h) = (image.width(), image.height());
            let opaque = image.pixels().all(|p| p[3] == u8::MAX);
            let rgb: Vec<u8>;
            let (pixels, layout) = if opaque {
                rgb = image
                    .as_raw()
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .flat_map(|p| [p[0], p[1], p[2]])
                    .collect();
                (rgb.as_slice(), zenwebp::PixelLayout::Rgb8)
            } else {
                (image.as_raw().as_slice(), zenwebp::PixelLayout::Rgba8)
            };
            let method = if fast { 0 } else { 4 };
            let encoded = if quality >= 100 {
                let config = zenwebp::LosslessConfig::new().with_method(method);
                zenwebp::EncodeRequest::lossless(&config, pixels, layout, w, h).encode()
            } else {
                let config = zenwebp::LossyConfig::new()
                    .with_quality(f32::from(quality))
                    .with_method(method);
                zenwebp::EncodeRequest::lossy(&config, pixels, layout, w, h).encode()
            };
            out = encoded.map_err(|e| Error::new(9523, format!("cannot encode the image: {e}")))?;
        }
        Format::Avif => {
            let speed = if fast { 10 } else { 8 };
            image
                .write_with_encoder(AvifEncoder::new_with_speed_quality(
                    &mut out, speed, quality,
                ))
                .map_err(failed)?;
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests;
