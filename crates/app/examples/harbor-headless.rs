//! Exercise Harbor's real wallet controller and Slint renderer on a headless Linux host.
use harbor::{Controller, Effect};
use std::{
    fs::{self, File},
    io::{self, BufWriter, Write},
    path::Path,
};
use wallet_view::{Mode, Page, View, action};

// Public BIP39 test vector. Only its public account is imported into Harbor.
const WORDS: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
const PASSWORD: &str = "Disposable headless wallet 2026";
const WIDTH: u32 = 390;
const HEIGHT: u32 = 790;

fn require(condition: bool, message: &str) -> io::Result<()> {
    if condition {
        Ok(())
    } else {
        Err(io::Error::other(message))
    }
}

fn write_frame(view: &mut View, page: Page, path: &Path) -> io::Result<()> {
    view.show(page, true);
    let pixels = view
        .render()
        .ok_or_else(|| io::Error::other("Harbor did not render a frame"))?;
    let mut image = BufWriter::new(File::create(path)?);
    write!(image, "P6\n{WIDTH} {HEIGHT}\n255\n")?;
    for pixel in pixels {
        image.write_all(&[pixel.r, pixel.g, pixel.b])?;
    }
    image.flush()
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args_os().skip(1);
    let destination = args.next().ok_or("Usage: harbor-headless NEW_OUTPUT_DIR")?;
    require(
        args.next().is_none(),
        "Only one output directory is accepted",
    )?;
    require(
        harbor_net::NAME == "testnet4",
        "Build the headless fixture with --features testnet4",
    )?;

    let destination = Path::new(&destination);
    fs::create_dir(destination)?;
    let root = tempfile::tempdir()?;
    let mut controller = Controller::new(root.path());
    let mut view = View::new().map_err(io::Error::other)?;
    require(view.resize(WIDTH, HEIGHT, 1.0), "Unsupported view size")?;
    require(
        controller.page().mode == Mode::Welcome,
        "Expected the Welcome screen",
    )?;
    write_frame(
        &mut view,
        controller.page(),
        &destination.join("01-welcome.ppm"),
    )?;

    let descriptor = wallet_keys::restore_mnemonic(WORDS, "")?
        .account()
        .descriptor(0)?;
    require(
        matches!(controller.act(22), Effect::Prompt { .. }),
        "Watch-only import did not prompt for a public descriptor",
    )?;
    controller.answer(&descriptor);
    require(
        matches!(controller.act(action::SECONDARY), Effect::Prompt { .. }),
        "Watch-only import did not prompt for a password",
    )?;
    require(
        matches!(controller.answer(PASSWORD), Effect::Prompt { .. }),
        "Watch-only import did not prompt for password confirmation",
    )?;
    controller.answer(PASSWORD);
    require(
        controller.page().mode == Mode::Home,
        "Watch-only wallet was not opened",
    )?;
    write_frame(
        &mut view,
        controller.page(),
        &destination.join("02-wallet.ppm"),
    )?;

    controller.act(action::RECEIVE);
    let receive = controller.page();
    require(
        receive.mode == Mode::Receive
            && receive.value.starts_with("tb1q")
            && receive.qr.as_deref() == Some(receive.value.as_str()),
        "Receive screen did not pair the Testnet4 address and QR",
    )?;
    let first = receive.value.clone();
    write_frame(&mut view, receive, &destination.join("03-receive.ppm"))?;

    controller.act(action::SECONDARY);
    let next = controller.page().value;
    require(
        first != next && next.starts_with("tb1q"),
        "Receive address did not advance",
    )?;
    controller.lock();
    require(!controller.page().unlocked, "Wallet remained unlocked")?;

    let report = serde_json::json!({
        "network": harbor_net::NAME,
        "watch_only_import": true,
        "receive_address": first,
        "receive_qr_matches_address": true,
        "address_advances": true,
        "lock_confirmed": true
    });
    fs::write(
        destination.join("report.json"),
        serde_json::to_vec_pretty(&report)?,
    )?;
    println!("{report}");
    Ok(())
}
