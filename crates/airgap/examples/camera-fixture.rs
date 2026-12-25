//! Test-only luminance fixture for Android Emulator's imagefile camera.
//! This is a public BIP173 test program. Never send funds to it.
use qrcode::{Color, QrCode};
use std::io::{self, Write};
fn main() -> io::Result<()> {
    let code = QrCode::new(b"bitcoin:tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx?amount=0.00001234")
        .unwrap();
    let mut bytes = vec![255u8; 1280 * 960];
    let scale = 720 / code.width();
    let x0 = (1280 - scale * code.width()) / 2;
    let y0 = (960 - scale * code.width()) / 2;
    for y in 0..code.width() {
        for x in 0..code.width() {
            if code[(x, y)] == Color::Dark {
                for r in 0..scale {
                    let start = (y0 + scale * y + r) * 1280 + x0 + scale * x;
                    bytes[start..start + scale].fill(0);
                }
            }
        }
    }
    let mut out = io::stdout().lock();
    out.write_all(b"P5\n1280 960\n255\n")?;
    out.write_all(&bytes)
}
