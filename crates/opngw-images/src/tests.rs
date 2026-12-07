#![allow(clippy::unwrap_used, clippy::expect_used)]

use image::codecs::png::PngEncoder;
use image::{ImageEncoder, RgbaImage};
use serde_json::json;

use super::*;

fn png(w: u32, h: u32, alpha: u8) -> Vec<u8> {
    let image = RgbaImage::from_fn(w, h, |x, y| {
        image::Rgba([
            ((x * 37 + y * 91) % 256) as u8,
            ((x * y) % 256) as u8,
            90,
            alpha,
        ])
    });
    let mut out = Vec::new();
    PngEncoder::new(&mut out)
        .write_image(image.as_raw(), w, h, image::ExtendedColorType::Rgba8)
        .unwrap();
    out
}

fn run(input: &[u8], options: &str, accept: Option<&str>) -> Result<Processed, Error> {
    let t = Transform::parse_url(options)?;
    process(&Request {
        input,
        output: Output::of(&t),
        transforms: vec![t],
        draws: Vec::new(),
        accept,
        width_hint: None,
    })
}

fn dims(p: &Processed) -> (u32, u32) {
    let i = info(&p.body).unwrap();
    i.dimensions.unwrap()
}

#[test]
fn url_options_aliases_and_groups() {
    let t = Transform::parse_url("w=100,h=50,q=70,f=webp,g=0.25x1,fit=cover,background=%23ff0000,trim=1;2;3;4,border=(color=red,width=2)").unwrap();
    assert_eq!(t.width, Some(Width::Px(100)));
    assert_eq!(t.height, Some(50));
    assert_eq!(t.quality, Some(70));
    assert_eq!(t.format, Some(Format::Webp));
    assert_eq!(t.gravity, (0.25, 1.0));
    assert_eq!(t.fit, Fit::Cover);
    assert_eq!(t.background, Some([255, 0, 0, 255]));
    assert_eq!(t.trim.unwrap().right, 2);
    assert_eq!(t.border.unwrap().left, 2);
    assert!(Transform::parse_url("").is_err());
    assert_eq!(Transform::parse_url("fit=wide").unwrap_err().code, 9401);
    assert_eq!(Transform::parse_url("blur=300").unwrap_err().code, 9401);
    assert_eq!(
        Transform::parse_url("segment=foreground").unwrap_err().code,
        9401
    );
    assert_eq!(
        Transform::parse_url("quality=low").unwrap().quality,
        Some(35)
    );
    // Unknown options are ignored.
    assert!(Transform::parse_url("width=10,whatever=1").is_ok());
}

#[test]
fn binding_json_options() {
    let map = json!({"width": 64, "gravity": {"x": 0.1, "y": 0.9}, "rotate": 90, "flip": "hv", "trim": {"top": 2, "width": 10}});
    let t = Transform::from_json(map.as_object().unwrap(), false).unwrap();
    assert_eq!(t.rotate, 90);
    assert!(t.flip_h && t.flip_v);
    assert_eq!(t.gravity, (0.1, 0.9));
    assert_eq!(t.trim.unwrap().width, Some(10));
    let out = Output::from_json(
        json!({"format": "image/avif", "quality": 50})
            .as_object()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(out.format, Format::Avif);
    assert_eq!(
        Output::from_json(json!({}).as_object().unwrap())
            .unwrap_err()
            .code,
        9432
    );
    assert_eq!(Format::parse("rgba").unwrap_err().code, 9432);
}

#[test]
fn info_reads_dimensions_and_svg() {
    let i = info(&png(30, 20, 255)).unwrap();
    assert_eq!(i.format, "image/png");
    assert_eq!(i.dimensions, Some((30, 20)));
    assert_eq!(i.to_json()["fileSize"], json!(i.file_size));
    let svg = info(b"<svg xmlns='http://www.w3.org/2000/svg'/>").unwrap();
    assert_eq!(svg.to_json(), json!({"format": "image/svg+xml"}));
    assert_eq!(info(b"hello world").unwrap_err().code, 9520);
}

#[test]
fn fits() {
    let src = png(200, 100, 255);
    let p = run(&src, "width=100,format=png", None).unwrap();
    assert_eq!(dims(&p), (100, 50));
    // scale-down never enlarges.
    assert_eq!(
        dims(&run(&src, "width=400,format=png", None).unwrap()),
        (200, 100)
    );
    assert_eq!(
        dims(&run(&src, "width=400,fit=contain,format=png", None).unwrap()),
        (400, 200)
    );
    assert_eq!(
        dims(&run(&src, "width=50,height=50,fit=cover,format=png", None).unwrap()),
        (50, 50)
    );
    assert_eq!(
        dims(&run(&src, "width=50,height=50,fit=contain,format=png", None).unwrap()),
        (50, 25)
    );
    assert_eq!(
        dims(&run(&src, "width=50,height=50,fit=pad,format=png", None).unwrap()),
        (50, 50)
    );
    assert_eq!(
        dims(&run(&src, "width=50,height=50,fit=squeeze,format=png", None).unwrap()),
        (50, 50)
    );
    assert_eq!(
        dims(&run(&src, "width=300,height=300,fit=crop,format=png", None).unwrap()),
        (200, 100)
    );
    assert_eq!(
        dims(
            &run(
                &src,
                "width=100,height=100,fit=aspect-crop,format=png",
                None
            )
            .unwrap()
        ),
        (100, 100)
    );
    assert_eq!(
        dims(&run(&src, "width=50,dpr=2,format=png", None).unwrap()),
        (100, 50)
    );
    assert_eq!(
        dims(&run(&src, "rotate=90,format=png", None).unwrap()),
        (100, 200)
    );
    assert_eq!(
        dims(&run(&src, "border=(width=5),format=png", None).unwrap()),
        (210, 110)
    );
    assert_eq!(
        dims(&run(&src, "trim=10;20;10;20,format=png", None).unwrap()),
        (160, 80)
    );
}

#[test]
fn formats_and_auto() {
    let opaque = png(40, 40, 255);
    let jpeg = run(&opaque, "format=jpeg,quality=60", None).unwrap();
    assert_eq!(jpeg.content_type, "image/jpeg");
    assert_eq!(info(&jpeg.body).unwrap().format, "image/jpeg");
    let avif = run(
        &opaque,
        "width=20,format=auto",
        Some("image/avif,image/webp,*/*"),
    )
    .unwrap();
    assert_eq!(avif.content_type, "image/avif");
    assert!(avif.vary_accept);
    let transparent = png(40, 40, 100);
    let webp = run(&transparent, "width=20,format=auto", Some("image/webp")).unwrap();
    assert_eq!(webp.content_type, "image/webp");
    let plain = run(&transparent, "width=20,format=auto", None).unwrap();
    assert_eq!(plain.content_type, "image/png");
    let gif = run(&opaque, "width=10,format=gif", None).unwrap();
    assert_eq!(gif.content_type, "image/gif");
    // Nothing to do: the original bytes.
    let same = run(&opaque, "format=png", None).unwrap();
    assert_eq!(same.body, opaque);
    let json = run(&opaque, "width=10,format=json", None).unwrap();
    let v: serde_json::Value = serde_json::from_slice(&json.body).unwrap();
    assert_eq!(
        v,
        json!({"width": 10, "height": 10, "original": {"file_size": opaque.len(), "width": 40, "height": 40, "format": "image/png"}})
    );
}

#[test]
fn adjustments_and_draws() {
    let src = png(20, 20, 255);
    for o in [
        "blur=5",
        "sharpen=3",
        "brightness=1.5",
        "contrast=0.5",
        "gamma=2",
        "saturation=0",
        "flip=hv",
    ] {
        let p = run(&src, &format!("{o},format=png"), None).unwrap();
        assert_ne!(p.body, src, "{o} left the image unchanged");
    }
    let overlay = png(4, 4, 255);
    let p = process(&Request {
        input: &src,
        transforms: Vec::new(),
        draws: vec![Draw {
            input: &overlay,
            transforms: Vec::new(),
            opacity: 0.5,
            repeat: (true, false),
            top: Some(1),
            left: None,
            bottom: None,
            right: Some(0),
        }],
        output: Output {
            format: Format::Png,
            quality: None,
            anim: None,
            background: None,
        },
        accept: None,
        width_hint: None,
    })
    .unwrap();
    assert_eq!(dims(&p), (20, 20));
}

#[test]
fn limits() {
    let err = process(&Request {
        input: &vec![0u8; MAX_INPUT + 1],
        transforms: Vec::new(),
        draws: Vec::new(),
        output: Output {
            format: Format::Png,
            quality: None,
            anim: None,
            background: None,
        },
        accept: None,
        width_hint: None,
    })
    .unwrap_err();
    assert_eq!(err.code, 9402);
    assert_eq!(err.status(), 413);
    assert_eq!(color(&json!("#abc")).unwrap(), [0xaa, 0xbb, 0xcc, 255]);
    assert_eq!(color(&json!("rgba(1,2,3,0)")).unwrap(), [1, 2, 3, 0]);
}

/// ADR-0131 addendum 2026-12-07: AVIF input, decoded in safe Rust (rav1d's port).
#[test]
fn avif_input_is_read_resized_and_passed_through() {
    let avif = run(&png(48, 32, 200), "format=avif,quality=90", None)
        .unwrap()
        .body;
    let i = info(&avif).unwrap();
    assert_eq!((i.format, i.dimensions), ("image/avif", Some((48, 32))));
    // Resized into PNG (the source has transparency and the client takes no AVIF).
    let out = run(&avif, "width=24", Some("image/png")).unwrap();
    assert_eq!(out.content_type, "image/png");
    assert_eq!((out.width, out.height), (24, 16));
    let decoded = image::load_from_memory(&out.body).unwrap().to_rgba8();
    let alpha = decoded.get_pixel(12, 8)[3];
    assert!((190..=210).contains(&alpha), "alpha {alpha}");
    // Nothing to change: the AVIF itself.
    let same = run(&avif, "format=avif", None).unwrap();
    assert_eq!(same.body, avif);
    // Not an AVIF after all.
    let mut broken = avif.clone();
    broken.truncate(broken.len() / 2);
    assert_eq!(run(&broken, "width=10", None).unwrap_err().code, 9523);
}

/// The RIFF chunk after the header: `VP8 ` lossy, `VP8L` lossless, `VP8X` extended.
fn webp_chunk(body: &[u8]) -> &[u8] {
    assert_eq!(&body[..4], b"RIFF");
    assert_eq!(&body[8..12], b"WEBP");
    &body[12..16]
}

#[test]
fn webp_output_is_lossy_below_quality_100() {
    let opaque = png(120, 90, 255);
    let low = run(&opaque, "format=webp,quality=50", None).unwrap();
    assert_eq!(low.content_type, "image/webp");
    assert_eq!(low.warnings, Vec::<&str>::new());
    assert_eq!(webp_chunk(&low.body), b"VP8 ");
    let fast = run(&opaque, "format=webp,quality=50,compression=fast", None).unwrap();
    assert_eq!(webp_chunk(&fast.body), b"VP8 ");
    let lossless = run(&opaque, "format=webp,quality=100", None).unwrap();
    assert_eq!(webp_chunk(&lossless.body), b"VP8L");
    assert!(low.body.len() < lossless.body.len());
    let decoded = decode(&lossless.body).unwrap().0.to_rgba8();
    let source = decode(&opaque).unwrap().0.to_rgba8();
    assert_eq!(decoded.as_raw(), source.as_raw());

    // Transparency survives lossy encoding as an alpha plane.
    let transparent = png(60, 40, 100);
    let lossy = run(&transparent, "format=webp,quality=75", None).unwrap();
    assert_eq!(webp_chunk(&lossy.body), b"VP8X");
    let decoded = decode(&lossy.body).unwrap().0.to_rgba8();
    assert_eq!((decoded.width(), decoded.height()), (60, 40));
    assert!(decoded.pixels().all(|p| p[3] == 100));
    assert_eq!(info(&lossy.body).unwrap().format, "image/webp");
}
