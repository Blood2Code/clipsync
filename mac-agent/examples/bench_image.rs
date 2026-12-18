//! Rough timing of the image path (compress, encrypt, decrypt, decode). Run: cargo run --release --example bench_image
use clipsync_agent::{blob, image as img};
use std::time::Instant;

fn main() {
    let key = [7u8; 32];
    // photo-like: smooth gradients plus noise, 3840x2160 (4K); screenshot-like: flat areas and text-ish edges
    let mut seed = 12345u32;
    let mut noise = move || { seed = seed.wrapping_mul(1664525).wrapping_add(1013904223); (seed >> 24) as u8 };
    let photo = image::RgbaImage::from_fn(3840, 2160, |x, y| image::Rgba([(x / 15) as u8 ^ (noise() & 7), (y / 9) as u8 ^ (noise() & 7), ((x + y) / 20) as u8 ^ (noise() & 7), 255]));
    let shot = image::RgbaImage::from_fn(3840, 2160, |x, y| if (x / 40 + y / 40) % 7 == 0 { image::Rgba([30, 30, 30, 255]) } else { image::Rgba([245, 245, 245, 255]) });
    for (name, im) in [("photo-like 4K", &photo), ("screenshot-like 4K", &shot)] {
        let raw = im.as_raw().len();
        let t = Instant::now();
        let p = img::prepare(im).unwrap();
        let t_prep = t.elapsed();
        let t = Instant::now();
        let sealed = blob::seal(&key, "123e4567-e89b-12d3-a456-426614174000", &p.bytes);
        let t_seal = t.elapsed();
        let t = Instant::now();
        let opened = blob::open(&key, "123e4567-e89b-12d3-a456-426614174000", &sealed).unwrap();
        let t_open = t.elapsed();
        let t = Instant::now();
        let _ = img::decode(&opened, &p.meta.mime, p.meta.w, p.meta.h).unwrap();
        let t_dec = t.elapsed();
        println!("{name}: raw {:.1} MB -> {} {:.2} MB | compress {:?} | encrypt {:?} | decrypt {:?} | decode {:?}",
            raw as f64 / 1e6, p.meta.mime, p.bytes.len() as f64 / 1e6, t_prep, t_seal, t_open, t_dec);
    }
}
