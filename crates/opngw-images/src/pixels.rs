//! The pixel pipeline of one transformation, in Cloudflare's order: trim, flip, rotate, resize
//! (fit, gravity, dpr), colour adjustments, blur, sharpen, border; and overlays.

use image::imageops::{self, FilterType};
use image::{Rgb, RgbImage, Rgba as Px, RgbaImage};

use crate::{Draw, Error, Fit, MAX_SIDE, Rgba, Transform, Width};

const WHITE: Rgba = [255, 255, 255, 255];

/// Applies one transformation.
pub(crate) fn apply(
    mut image: RgbaImage,
    t: &Transform,
    width_hint: Option<u32>,
    background: Option<Rgba>,
) -> Result<RgbaImage, Error> {
    if let Some(trim) = t.trim {
        image = trim_image(&image, trim)?;
    }
    if t.flip_h {
        imageops::flip_horizontal_in_place(&mut image);
    }
    if t.flip_v {
        imageops::flip_vertical_in_place(&mut image);
    }
    image = match t.rotate {
        90 => imageops::rotate90(&image),
        180 => imageops::rotate180(&image),
        270 => imageops::rotate270(&image),
        _ => image,
    };
    image = resize(
        image,
        t,
        width_hint,
        t.background.or(background).unwrap_or(WHITE),
    );
    adjust(&mut image, t);
    if t.blur > 0.0 {
        image = imageops::fast_blur(&image, t.blur / 2.0);
    }
    if t.sharpen > 0.0 {
        image = imageops::unsharpen(&image, 0.5 + t.sharpen * 0.15, 0);
    }
    if let Some(b) = t.border {
        let w = (image.width() + b.left + b.right).min(MAX_SIDE);
        let h = (image.height() + b.top + b.bottom).min(MAX_SIDE);
        let mut canvas = RgbaImage::from_pixel(w, h, Px(b.color));
        imageops::replace(&mut canvas, &image, i64::from(b.left), i64::from(b.top));
        image = canvas;
    }
    Ok(image)
}

fn trim_image(image: &RgbaImage, trim: crate::Trim) -> Result<RgbaImage, Error> {
    let (w, h) = image.dimensions();
    let x = trim.left.min(w.saturating_sub(1));
    let y = trim.top.min(h.saturating_sub(1));
    let rest_w = w.saturating_sub(x).saturating_sub(trim.right);
    let rest_h = h.saturating_sub(y).saturating_sub(trim.bottom);
    let cw = trim.width.map_or(rest_w, |tw| tw.min(w - x));
    let ch = trim.height.map_or(rest_h, |th| th.min(h - y));
    if cw == 0 || ch == 0 {
        return Err(Error::invalid("trim removes the whole image"));
    }
    Ok(imageops::crop_imm(image, x, y, cw, ch).to_image())
}

fn scaled(n: u32, s: f64) -> u32 {
    ((f64::from(n) * s).round() as u32).clamp(1, MAX_SIDE)
}

fn resize_to(image: &RgbaImage, w: u32, h: u32) -> RgbaImage {
    if image.dimensions() == (w, h) {
        image.clone()
    } else {
        imageops::resize(image, w, h, FilterType::CatmullRom)
    }
}

/// Crops `image` to `w`×`h` around the focal point.
fn crop_at(image: &RgbaImage, w: u32, h: u32, gravity: (f32, f32)) -> RgbaImage {
    let (iw, ih) = image.dimensions();
    let w = w.min(iw);
    let h = h.min(ih);
    let x = (f64::from(iw - w) * f64::from(gravity.0)).round() as u32;
    let y = (f64::from(ih - h) * f64::from(gravity.1)).round() as u32;
    imageops::crop_imm(image, x, y, w, h).to_image()
}

fn resize(image: RgbaImage, t: &Transform, width_hint: Option<u32>, background: Rgba) -> RgbaImage {
    let (sw, sh) = image.dimensions();
    let dpr = f64::from(t.dpr);
    let width = t.width.map(|w| match w {
        Width::Px(px) => px,
        Width::Auto => width_hint.unwrap_or(sw),
    });
    let tw = width.map(|w| scaled(w, dpr));
    let th = t.height.map(|h| scaled(h, dpr));
    let (tw, th) = match (tw, th) {
        (None, None) => return image,
        (Some(w), None) => (w, scaled(sh, f64::from(w) / f64::from(sw))),
        (None, Some(h)) => (scaled(sw, f64::from(h) / f64::from(sh)), h),
        (Some(w), Some(h)) => (w, h),
    };
    let fx = f64::from(tw) / f64::from(sw);
    let fy = f64::from(th) / f64::from(sh);
    let contain = fx.min(fy);
    let cover = fx.max(fy);
    match t.fit {
        Fit::Squeeze => resize_to(&image, tw, th),
        Fit::Contain => resize_to(&image, scaled(sw, contain), scaled(sh, contain)),
        Fit::ScaleDown => {
            let s = contain.min(1.0);
            resize_to(&image, scaled(sw, s), scaled(sh, s))
        }
        Fit::ScaleUp => {
            let s = contain.max(1.0);
            resize_to(&image, scaled(sw, s), scaled(sh, s))
        }
        Fit::Cover => {
            let r = resize_to(&image, scaled(sw, cover), scaled(sh, cover));
            crop_at(&r, tw, th, t.gravity)
        }
        Fit::Crop => {
            if sw <= tw && sh <= th {
                image
            } else {
                let s = cover.min(1.0);
                let r = resize_to(&image, scaled(sw, s), scaled(sh, s));
                crop_at(&r, tw, th, t.gravity)
            }
        }
        Fit::AspectCrop => {
            let aspect = f64::from(tw) / f64::from(th);
            let (cw, ch) = if f64::from(sw) / f64::from(sh) > aspect {
                ((f64::from(sh) * aspect).round().max(1.0) as u32, sh)
            } else {
                (sw, (f64::from(sw) / aspect).round().max(1.0) as u32)
            };
            let c = crop_at(&image, cw, ch, t.gravity);
            let s = (f64::from(tw) / f64::from(cw)).min(1.0);
            resize_to(&c, scaled(cw, s), scaled(ch, s))
        }
        Fit::Pad => {
            let r = resize_to(&image, scaled(sw, contain), scaled(sh, contain));
            let mut canvas = RgbaImage::from_pixel(tw, th, Px(background));
            let x = (f64::from(tw - r.width().min(tw)) * f64::from(t.gravity.0)).round() as i64;
            let y = (f64::from(th - r.height().min(th)) * f64::from(t.gravity.1)).round() as i64;
            imageops::overlay(&mut canvas, &r, x, y);
            canvas
        }
    }
}

/// Brightness, contrast and gamma (one table) and saturation.
fn adjust(image: &mut RgbaImage, t: &Transform) {
    let gamma = if t.gamma > 0.0 { t.gamma } else { 1.0 };
    let tone = (t.brightness - 1.0).abs() > f32::EPSILON
        || (t.contrast - 1.0).abs() > f32::EPSILON
        || (gamma - 1.0).abs() > f32::EPSILON;
    if tone {
        let mut table = [0u8; 256];
        for (i, v) in table.iter_mut().enumerate() {
            let mut f = i as f32 / 255.0 * t.brightness;
            f = (f - 0.5) * t.contrast + 0.5;
            f = f.clamp(0.0, 1.0).powf(1.0 / gamma);
            *v = (f * 255.0).round().clamp(0.0, 255.0) as u8;
        }
        for p in image.pixels_mut() {
            for c in &mut p.0[..3] {
                *c = table[*c as usize];
            }
        }
    }
    if (t.saturation - 1.0).abs() > f32::EPSILON {
        for p in image.pixels_mut() {
            let [r, g, b, _] = p.0;
            let luma = 0.2126 * f32::from(r) + 0.7152 * f32::from(g) + 0.0722 * f32::from(b);
            for c in &mut p.0[..3] {
                let v = luma + (f32::from(*c) - luma) * t.saturation;
                *c = v.round().clamp(0.0, 255.0) as u8;
            }
        }
    }
}

/// Draws an overlay onto the image.
pub(crate) fn draw(image: &mut RgbaImage, overlay: &RgbaImage, d: &Draw<'_>) {
    let mut overlay = overlay.clone();
    let opacity = d.opacity.clamp(0.0, 1.0);
    if opacity < 1.0 {
        for p in overlay.pixels_mut() {
            p.0[3] = (f32::from(p.0[3]) * opacity).round() as u8;
        }
    }
    let (w, h) = (i64::from(image.width()), i64::from(image.height()));
    let (ow, oh) = (i64::from(overlay.width()), i64::from(overlay.height()));
    let x = match (d.left, d.right) {
        (Some(l), _) => l,
        (None, Some(r)) => w - ow - r,
        (None, None) => (w - ow) / 2,
    };
    let y = match (d.top, d.bottom) {
        (Some(t), _) => t,
        (None, Some(b)) => h - oh - b,
        (None, None) => (h - oh) / 2,
    };
    let xs: Vec<i64> = if d.repeat.0 && ow > 0 {
        let start = x.rem_euclid(ow) - ow;
        (start..w).step_by(ow as usize).collect()
    } else {
        vec![x]
    };
    let ys: Vec<i64> = if d.repeat.1 && oh > 0 {
        let start = y.rem_euclid(oh) - oh;
        (start..h).step_by(oh as usize).collect()
    } else {
        vec![y]
    };
    for &yy in &ys {
        for &xx in &xs {
            imageops::overlay(image, &overlay, xx, yy);
        }
    }
}

/// Blends the image over a background (for formats without alpha).
pub(crate) fn flatten(image: &RgbaImage, background: Rgba) -> RgbImage {
    let mut out = RgbImage::new(image.width(), image.height());
    for (o, p) in out.pixels_mut().zip(image.pixels()) {
        let a = u32::from(p.0[3]);
        let mix = |c: u8, b: u8| ((u32::from(c) * a + u32::from(b) * (255 - a) + 127) / 255) as u8;
        *o = Rgb([
            mix(p.0[0], background[0]),
            mix(p.0[1], background[1]),
            mix(p.0[2], background[2]),
        ]);
    }
    out
}
