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

/// Hard limits for what we are willing to decode, whatever another device (or a tampered server) announces.
const MAX_SIDE: u32 = 16_384;
const MAX_PIXELS: u64 = 64_000_000; // x4 bytes of RGBA = 256 MB at most
const MAX_DECODE_ALLOC: u64 = 512 * 1024 * 1024;

/// Decodes what an image clip announced. The format comes from the validated `mime` (not from sniffing the bytes), the
/// decoder runs with explicit limits, and the result must have exactly the announced dimensions.
pub fn decode(bytes: &[u8], mime: &str, w: u32, h: u32) -> Result<RgbaImage, String> {
    let format = match mime {
        "image/webp" => image::ImageFormat::WebP,
        "image/jpeg" => image::ImageFormat::Jpeg,
        "image/png" => image::ImageFormat::Png,
        "image/gif" => image::ImageFormat::Gif,
        _ => return Err("unsupported image type".into()),
    };
    if w == 0 || h == 0 || w > MAX_SIDE || h > MAX_SIDE || (w as u64) * (h as u64) > MAX_PIXELS {
        return Err("the image is too large to open".into());
    }
    let mut reader = image::ImageReader::with_format(std::io::Cursor::new(bytes), format);
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(MAX_SIDE);
    limits.max_image_height = Some(MAX_SIDE);
    limits.max_alloc = Some(MAX_DECODE_ALLOC);
    reader.limits(limits);
    // the real dimensions are read from the header first: a tiny file that claims a huge canvas never gets decoded
    let decoder = reader.into_decoder().map_err(|e| format!("could not read the image: {e}"))?;
    if image::ImageDecoder::dimensions(&decoder) != (w, h) {
        return Err("the image does not match its description".into());
    }
    Ok(image::DynamicImage::from_decoder(decoder).map_err(|e| format!("could not read the image: {e}"))?.to_rgba8())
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
        assert_eq!(decode(&p.bytes, "image/webp", 640, 400).unwrap().as_raw(), img.as_raw());
        assert!(decode(&p.bytes, "image/webp", 641, 400).is_err(), "announced size must match");
        assert!(decode(&p.bytes, "image/png", 640, 400).is_err(), "format comes from the announcement, not from sniffing");
        assert!(decode(&p.bytes, "image/webp", 100_000, 100_000).is_err(), "absurd dimensions are refused before decoding");
        assert_eq!((p.meta.w, p.meta.h), (640, 400));
    }

    #[test]
    fn preview_is_small_and_a_jpeg() {
        let p = prepare(&screenshot_like()).unwrap();
        let thumb = STANDARD.decode(p.meta.thumb.unwrap()).unwrap();
        let t = decode(&thumb, "image/jpeg", p.meta.w.min(240).max(1), (p.meta.h as f32 * (240.0 / p.meta.w.max(p.meta.h) as f32).min(1.0)).round() as u32).unwrap();
        assert!(t.width().max(t.height()) <= THUMB_SIDE);
        assert!(thumb.len() < 20_000);
    }
}
