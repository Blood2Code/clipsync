//! Pasteboard image <-> what goes on the wire: lossless WebP (screenshots shrink a lot), JPEG only if even that is over
//! the limit, plus a tiny JPEG preview for the clip card.

use crate::blob::ImageMeta;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use image::codecs::jpeg::JpegEncoder;
use image::codecs::webp::WebPEncoder;
use image::{ExtendedColorType, ImageEncoder, RgbaImage};

/// Largest image sent (before encryption), as agreed for all clients.
pub const MAX_IMAGE_BYTES: usize = 10 * 1024 * 1024;
const THUMB_SIDE: u32 = 240;

pub struct Prepared {
    pub bytes: Vec<u8>,
    /// Everything but the blob id, which the caller picks
    pub meta: ImageMeta,
}

fn rgb_jpeg(img: &RgbaImage, quality: u8) -> Vec<u8> {
    let rgb = image::DynamicImage::ImageRgba8(img.clone()).to_rgb8();
    let mut out = Vec::new();
    JpegEncoder::new_with_quality(&mut out, quality)
        .write_image(rgb.as_raw(), rgb.width(), rgb.height(), ExtendedColorType::Rgb8)
        .expect("encoding to memory");
    out
}

pub fn prepare(img: &RgbaImage) -> Result<Prepared, String> {
    let (w, h) = img.dimensions();
    let mut bytes = Vec::new();
    WebPEncoder::new_lossless(&mut bytes)
        .write_image(img.as_raw(), w, h, ExtendedColorType::Rgba8)
        .map_err(|e| format!("could not encode the image: {e}"))?;
    let mut mime = "image/webp";
    if bytes.len() > MAX_IMAGE_BYTES {
        bytes = rgb_jpeg(img, 85);
        mime = "image/jpeg";
        if bytes.len() > MAX_IMAGE_BYTES {
            return Err("the image is larger than 10 MB even after compression".into());
        }
    }
    let scale = (THUMB_SIDE as f32 / w.max(h) as f32).min(1.0);
    let thumb = image::imageops::resize(
        img,
        ((w as f32 * scale).round() as u32).max(1),
        ((h as f32 * scale).round() as u32).max(1),
        image::imageops::FilterType::Triangle,
    );
    Ok(Prepared {
        meta: ImageMeta {
            blob: String::new(),
            mime: mime.into(),
            w,
            h,
            size: bytes.len() as u64,
            thumb: Some(STANDARD.encode(rgb_jpeg(&thumb, 70))),
            thumb_mime: Some("image/jpeg".into()),
        },
        bytes,
    })
}

/// Any supported image format (what other devices send) to RGBA for the pasteboard.
pub fn decode(bytes: &[u8]) -> Result<RgbaImage, String> {
    image::load_from_memory(bytes).map(|i| i.to_rgba8()).map_err(|e| format!("could not read the image: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn screenshot_like() -> RgbaImage {
        RgbaImage::from_fn(640, 400, |x, y| image::Rgba([(x / 40 * 20) as u8, (y / 50 * 30) as u8, 200, 255]))
    }

    #[test]
    fn lossless_webp_round_trips_exactly_and_is_small() {
        let img = screenshot_like();
        let p = prepare(&img).unwrap();
        assert_eq!(p.meta.mime, "image/webp");
        assert!(p.bytes.len() < img.as_raw().len() / 10, "{} bytes", p.bytes.len());
        assert_eq!(decode(&p.bytes).unwrap().as_raw(), img.as_raw());
        assert_eq!((p.meta.w, p.meta.h), (640, 400));
    }

    #[test]
    fn preview_is_small_and_a_jpeg() {
        let p = prepare(&screenshot_like()).unwrap();
        let thumb = STANDARD.decode(p.meta.thumb.unwrap()).unwrap();
        let t = decode(&thumb).unwrap();
        assert!(t.width().max(t.height()) <= THUMB_SIDE);
        assert!(thumb.len() < 20_000);
    }
}
