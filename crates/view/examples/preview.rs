use std::io::Write;
use wallet_view::{Icon, Mode, Page, View};
fn main() -> Result<(), String> {
    let mut a = std::env::args().skip(1);
    let name = a.next().unwrap_or_default();
    let width = a.next().and_then(|x| x.parse::<u32>().ok()).unwrap_or(390);
    let height = a.next().and_then(|x| x.parse::<u32>().ok()).unwrap_or(790);
    let mut view = View::new()?;
    assert!(view.resize(width, height, 1.0));
    let p = match name.as_str() {
        "home" => {
            let mut p = Page {
                mode: Mode::Home,
                tab: Some(0),
                unlocked: true,
                value: "0 sats".into(),
                caption: "Blocks only · Not synced".into(),
                section: "Wallet activity".into(),
                ..Default::default()
            };
            p.row(35, Icon::Wifi, "Sync now", "Wi-Fi only · Manual", "", 0);
            p.row(
                52,
                Icon::Block,
                "Internal node",
                "No transaction relay",
                "",
                0,
            );
            p.row(
                0,
                Icon::Info,
                "No transactions yet",
                "Receive Testnet4 coins using a new address.",
                "",
                0,
            );
            p
        }
        "receive" => {
            let s = "tb1qexampleaddresstestonl5vxg7h8qd3vmg9jpxd";
            Page {
                mode: Mode::Receive,
                tab: Some(1),
                heading: "Receive".into(),
                value: s.into(),
                qr: Some(s.into()),
                primary: "Copy address".into(),
                primary_icon: Some(Icon::Copy),
                secondary: "New address".into(),
                caption: "Testnet4 only. Verify this address on your signing device.".into(),
                unlocked: true,
                ..Default::default()
            }
        }
        _ => Page::welcome(),
    };
    view.show(p, true);
    let pixels = view.render().ok_or("No redraw")?;
    let mut data = format!("P6\n{width} {height}\n255\n").into_bytes();
    for p in pixels {
        data.extend([p.r, p.g, p.b]);
    }
    std::io::stdout()
        .write_all(&data)
        .map_err(|e| e.to_string())
}
