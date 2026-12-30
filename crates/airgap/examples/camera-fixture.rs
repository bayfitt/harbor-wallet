//! Test-only luminance fixture for Android Emulator's imagefile camera.
//! This is a public BIP173 test program. Never send funds to it.
use qrcode::{Color, QrCode};
use std::io::{self, Write};
fn main() -> io::Result<()> {
    let code = QrCode::new(b"bitcoin:tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx?amount=0.00001234")
        .unwrap();
    let mut bytes = vec![255u8; 1280 * 960];
    // Leave enough margin for the emulator's center-cropped Camera2 preview.
    // The full source image is 4:3, while the portrait preview crops it to a
    // narrower field of view before decoding.
    let border = 4;
    let modules = code.width() + 2 * border;
    let scale = 420 / modules;
    let side = scale * modules;
    // The emulator imagefile camera exposes the upper-left 640x480 crop.
    // Keep the full quiet-zone-padded QR inside that region for Camera2.
    let x0 = 80;
    let y0 = 20;
    debug_assert!(x0 + side <= 640 && y0 + side <= 480);
    for y in 0..code.width() {
        for x in 0..code.width() {
            if code[(x, y)] == Color::Dark {
                for r in 0..scale {
                    let start = (y0 + scale * (y + border) + r) * 1280 + x0 + scale * (x + border);
                    bytes[start..start + scale].fill(0);
                }
            }
        }
    }
    let mut out = io::stdout().lock();
    out.write_all(b"P5\n1280 960\n255\n")?;
    out.write_all(&bytes)
}
