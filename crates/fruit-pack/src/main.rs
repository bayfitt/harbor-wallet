//! Package the two black-backed sprite atlases for the Android resource
//! compiler and for Slint. Run 'cargo run -p fruit-pack -- --check' in CI.
//! No network, image editor, font or runtime extraction is required.
#![forbid(unsafe_code)]
use std::{
    fs,
    io::{Cursor, Result},
    path::{Path, PathBuf},
};
type Cell = (&'static str, usize, usize, usize, usize);

// Label, left, top, width and height of each sprite in the source.
const GITHUB: &[Cell] = &[
    ("restore", 20, 84, 370, 404),
    ("search", 395, 88, 359, 402),
    ("folderplus", 768, 97, 387, 386),
    ("settings", 1158, 85, 370, 409),
    ("send", 12, 530, 396, 370),
    ("save", 416, 535, 337, 356),
    ("folder", 772, 558, 403, 331),
    ("plus", 1181, 545, 339, 344),
];
const HARBOR: &[Cell] = &[
    ("home", 37, 47, 248, 237),
    ("receive", 324, 40, 226, 244),
    ("coins", 581, 42, 234, 247),
    ("shield", 857, 34, 238, 258),
    ("key", 1137, 45, 236, 236),
    ("back", 41, 325, 253, 214),
    ("right", 346, 318, 182, 228),
    ("radio", 570, 323, 258, 223),
    ("scan", 859, 320, 229, 219),
    ("lock", 1146, 308, 204, 240),
    ("copy", 50, 573, 218, 229),
    ("info", 370, 573, 126, 230),
    ("alert", 573, 574, 250, 227),
    ("check", 855, 590, 242, 208),
    ("block", 1137, 568, 226, 238),
    ("card", 54, 834, 206, 243),
    ("eye", 302, 857, 259, 195),
    ("external", 585, 840, 224, 229),
    ("people", 836, 860, 267, 200),
    ("mark", 1125, 822, 246, 257),
];
fn package(root: &Path, file: &str, cells: &[Cell], check: bool) -> Result<()> {
    let view = root.join("crates/view");
    let source = fs::read(view.join("art").join(file))?;
    let mut reader = png::Decoder::new(Cursor::new(source)).read_info().unwrap();
    let mut pixels = vec![0; reader.output_buffer_size().unwrap()];
    let info = reader.next_frame(&mut pixels).unwrap();
    assert_eq!(info.color_type, png::ColorType::Rgb);
    let stride = info.width as usize;
    for &(name, x, y, w, h) in cells {
        assert!(x + w <= stride && y + h <= info.height as usize);
        let side = w.max(h);
        let mut image = vec![0u8; 4 * side * side];
        let mut colored = 0;
        for row in 0..h {
            for col in 0..w {
                let n = 3 * ((y + row) * stride + x + col);
                let p = &pixels[n..n + 3];
                // The black matte is the sprite's transparent padding.
                if p.iter().any(|c| *c > 12) {
                    let offset = ((row + (side - h) / 2) * side + col + (side - w) / 2) * 4;
                    image[offset..offset + 3].copy_from_slice(p);
                    image[offset + 3] = 255;
                    colored += 1;
                }
            }
        }
        assert!(colored > side * side / 6, "empty sprite {name}");
        let mut bytes = Vec::new();
        {
            let mut enc = png::Encoder::new(&mut bytes, side as u32, side as u32);
            enc.set_depth(png::BitDepth::Eight);
            enc.set_color(png::ColorType::Rgba);
            let mut writer = enc.write_header().unwrap();
            writer.write_image_data(&image).unwrap();
        }
        let mut output = vec![view.join("assets/fruit").join(format!("{name}.png"))];
        if name == "mark" {
            output.push(root.join("android/res/drawable-nodpi/lighthouse.png"))
        }
        for path in output {
            if check {
                assert!(fs::read(&path)? == bytes, "repack {}", path.display());
            } else {
                fs::create_dir_all(path.parent().unwrap())?;
                fs::write(path, &bytes)?;
            }
        }
    }
    Ok(())
}
fn main() -> Result<()> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let check = std::env::args().nth(1).as_deref() == Some("--check");
    package(&root, "fruit-skin-variations.png", GITHUB, check)?;
    package(&root, "harbor-fruit.png", HARBOR, check)?;
    println!(
        "Checked {} Fruit sprites and the Android lighthouse.",
        GITHUB.len() + HARBOR.len()
    );
    Ok(())
}
