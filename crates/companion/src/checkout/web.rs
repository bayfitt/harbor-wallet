use std::fmt::Write as _;

use qrcode::{Color, QrCode};
use serde::Serialize;

use crate::{CompanionError, Result};

use super::store::btc_amount;
use super::{Invoice, Status, Store};

type Body = (u16, &'static str, Vec<u8>);
const CHECKOUT_FRUIT: &[u8] = include_bytes!("../../../view/assets/fruit/coins.png");

#[derive(Serialize)]
pub(super) struct InvoiceView<'a> {
    id: &'a str,
    address: &'a str,
    network: &'static str,
    amount_sats: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    display_fiat: Option<&'a str>,
    expires_at: u64,
    status: &'static str,
    observed_sats: Option<u64>,
    confirmed_sats: Option<u64>,
    payment_uri: Option<String>,
}

fn view(invoice: &Invoice, now: u64, freshness: Option<u64>) -> InvoiceView<'_> {
    let fresh = invoice.observation.as_ref().filter(|observation| {
        freshness.is_some_and(|seconds| {
            observation.updated_at <= now && now - observation.updated_at <= seconds
        })
    });
    let status = match fresh {
        Some(_) => match invoice.status(now) {
            Status::Awaiting => "awaiting",
            Status::Partial => "partial",
            Status::Processing => "processing",
            Status::Settled => "settled",
            Status::Expired => "expired",
        },
        None => "checking",
    };
    let remaining = invoice
        .amount_sats
        .saturating_sub(fresh.map_or(0, |observed| observed.observed_sats));
    let payment_uri = (now < invoice.expires_at && remaining > 0 && fresh.is_some())
        .then(|| invoice.uri_for_amount(remaining));
    InvoiceView {
        id: &invoice.id,
        address: &invoice.address,
        network: harbor_net::NAME,
        amount_sats: invoice.amount_sats,
        display_fiat: invoice.display_fiat.as_deref(),
        expires_at: invoice.expires_at,
        status,
        observed_sats: fresh.map(|observation| observation.observed_sats),
        confirmed_sats: fresh.map(|observation| observation.confirmed_sats),
        payment_uri,
    }
}

pub(super) fn route(
    store: &Store,
    path: &str,
    now: u64,
    freshness: Option<u64>,
) -> Result<Option<Body>> {
    if path == "/assets/checkout-fruit.png" {
        return Ok(Some((200, "image/png", CHECKOUT_FRUIT.to_vec())));
    }
    if path == "/healthz" {
        let status = serde_json::json!({
            "checkout": "ready",
            "network": harbor_net::NAME,
            "payment_source_ready": freshness.is_some(),
        });
        return Ok(Some((
            200,
            "application/json",
            serde_json::to_vec(&status)?,
        )));
    }
    let Some(path) = path.strip_prefix("/invoice/") else {
        return Ok(None);
    };
    let (id, page) = path.split_once('/').unwrap_or((path, ""));
    if id.len() != 32
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return Ok(None);
    }
    let Some(invoice) = store.invoice(id)? else {
        return Ok(None);
    };
    let view = view(&invoice, now, freshness);
    match page {
        "" => Ok(Some((
            200,
            "text/html; charset=utf-8",
            html(&view, now).into_bytes(),
        ))),
        "status.json" => Ok(Some((200, "application/json", serde_json::to_vec(&view)?))),
        "qr.svg" => view
            .payment_uri
            .as_deref()
            .map(|uri| Ok((200, "image/svg+xml", qr(uri)?.into_bytes())))
            .transpose(),
        _ => Ok(None),
    }
}

fn qr(uri: &str) -> Result<String> {
    let code = QrCode::new(uri.as_bytes())
        .map_err(|_| CompanionError::Invalid("invoice cannot fit a QR code".into()))?;
    let size = code.width() + 8;
    let mut svg = format!(
        r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {size} {size}" shape-rendering="crispEdges"><path fill="white" d="M0 0h{size}v{size}H0z"/><path fill="black" d=""#
    );
    for y in 0..code.width() {
        for x in 0..code.width() {
            if code[(x, y)] == Color::Dark {
                write!(svg, "M{} {}h1v1h-1z", x + 4, y + 4)
                    .map_err(|_| CompanionError::Invalid("could not render invoice QR".into()))?;
            }
        }
    }
    svg.push_str(r#""/></svg>"#);
    Ok(svg)
}

fn html(view: &InvoiceView<'_>, now: u64) -> String {
    let status = match view.status {
        "settled" => "Payment confirmed",
        "processing" => "Payment seen · waiting for confirmation",
        "partial" => "Partial payment received",
        "expired" => "Invoice expired",
        "awaiting" => "Waiting for payment",
        _ => "Checking payment status",
    };
    let amount = btc_amount(view.amount_sats);
    let sats = view.amount_sats;
    let id = view.id;
    let address = view.address;
    let network = harbor_net::BADGE;
    let fiat = view
        .display_fiat
        .map_or_else(String::new, |amount| format!("<p>{amount}</p>"));
    let mut body = format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Harbor Checkout</title><style>
:root{{color-scheme:dark;font:1rem system-ui,sans-serif;background:#000;color:#fff}}
body{{margin:0;padding:1.25rem;display:grid;justify-items:center}}
main{{width:min(100%,28rem);margin-top:clamp(1rem,6vh,4rem)}}
header{{display:flex;align-items:center;justify-content:space-between;gap:1rem;border-bottom:1px solid #404040;padding-bottom:1rem}}
small,p{{color:#d4d4d4;line-height:1.5}}
header strong{{display:flex;align-items:center;gap:.75rem;font-size:1.15rem}}
.fruit{{width:clamp(5.5rem,28vw,7.5rem);height:auto;aspect-ratio:1;flex:none;object-fit:contain}}
h1{{font-size:clamp(2rem,9vw,3rem);margin:1.4rem 0 0;overflow-wrap:anywhere}}
.status{{padding:.7rem 1rem;border-radius:.65rem;background:#200040;color:#fff;font-weight:650}}
.status[data-state=settled]{{color:#70ff9b}}
.status[data-state=expired]{{color:#ff7070}}
.status[data-state=processing],.status[data-state=partial]{{color:#ffcd42}}
.qr{{display:block;width:min(100%,20rem);height:auto;margin:1.15rem auto;background:#fff;border-radius:.55rem}}
a{{display:grid;place-items:center;box-sizing:border-box;min-height:3.5rem;text-align:center;border-radius:.65rem;padding:.75rem;font-weight:700;color:#000;background:#ffaa33;text-decoration:none}}
a.secondary{{background:#151515;color:#f7f7f7;margin-top:.65rem}}
a:focus-visible,input:focus-visible{{outline:.2rem solid #fff;outline-offset:.15rem}}
label{{display:block;margin-top:1rem;font-size:.9rem;color:#d3d3d3}}
input{{box-sizing:border-box;width:100%;border:1px solid #686868;background:#121212;color:#fff;border-radius:.5rem;padding:.65rem;font:inherit;margin:.35rem 0 .8rem}}
@media(max-width:450px){{
body{{padding:1rem}}
main{{margin-top:.25rem}}
header{{padding-bottom:.65rem}}
h1{{margin-top:1rem}}
p{{margin:.45rem 0}}
.status{{margin:.7rem 0}}
.qr{{margin:.65rem auto}}
}}
</style></head><body><main><header><strong><img class="fruit" src="/assets/checkout-fruit.png" alt="">Harbor Checkout</strong>
<small>{network}</small></header><h1>{amount} BTC</h1><p>{sats} sats</p>{fiat}
<p class="status" data-state="{}" role="status">{status}</p>"#,
        view.status,
    );
    if let Some(received) = view.observed_sats.filter(|value| *value > 0) {
        let _ = write!(body, "<p>{received} sats seen</p>");
    }
    if let Some(uri) = &view.payment_uri {
        let _ = write!(
            body,
            r#"<img class="qr" src="/invoice/{id}/qr.svg" alt="Bitcoin payment QR code">
<a href="{uri}">Open Bitcoin wallet</a>
<label for="destination">Bitcoin address</label><input id="destination" value="{address}" readonly>
<p>Payment request expires in {} minutes.</p>"#,
            view.expires_at.saturating_sub(now).div_ceil(60)
        );
    } else if now >= view.expires_at && matches!(view.status, "checking" | "partial") {
        body.push_str("<p>The payment request has expired.</p>");
    } else if view.status == "checking" {
        body.push_str("<p>Refresh to check recent payments.</p>");
    }
    let _ = write!(
        body,
        r#"<a class="secondary" href="/invoice/{id}">Refresh status</a></main></body></html>"#
    );
    body
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checkout::Observation;

    #[test]
    fn exact_amount_and_cached_status_do_not_overstate_payment() {
        let invoice = Invoice {
            id: "ab".repeat(16),
            address: "synthetic-fixture".into(),
            amount_sats: 12_345,
            display_fiat: None,
            created_at: 100,
            expires_at: 1_000,
            observation: Some(Observation {
                observed_sats: 2_345,
                confirmed_sats: 2_345,
                updated_at: 200,
                tip_height: 1,
            }),
        };
        let fresh = view(&invoice, 210, Some(60));
        assert_eq!(fresh.status, "partial");
        assert_eq!(
            fresh.payment_uri.as_deref(),
            Some("bitcoin:synthetic-fixture?amount=0.0001")
        );
        let stale = view(&invoice, 900, Some(60));
        assert_eq!(stale.status, "checking");
        assert_eq!(stale.confirmed_sats, None);
        assert!(stale.payment_uri.is_none());
        assert_eq!(btc_amount(u64::MAX), "184467440737.09551615");
    }

    #[test]
    fn emitted_svg_decodes_to_exact_payment_uri() {
        let uri = "bitcoin:bcrt1qs7ey8f2s64u7g2kjsmahfalg9emrqalw7g04fz?amount=0.00000123";
        let svg = qr(uri).expect("payment URI QR");
        let ("0", dimensions) = svg
            .split_once("viewBox=\"0 ")
            .unwrap()
            .1
            .split_once(' ')
            .unwrap()
        else {
            panic!("expected viewBox with top and left at zero");
        };
        let size: usize = dimensions.split_once(' ').unwrap().0.parse().unwrap();
        let (_, path) = svg.split_once("path fill=\"black\" d=\"").unwrap();
        let modules = path.split_once('"').unwrap().0;
        let mut cells = vec![255; size * size];
        for module in modules.split('M').skip(1) {
            let (x, y) = module
                .strip_suffix("h1v1h-1z")
                .unwrap()
                .split_once(' ')
                .unwrap();
            let x: usize = x.parse().unwrap();
            let y: usize = y.parse().unwrap();
            assert!((4..size - 4).contains(&x));
            assert!((4..size - 4).contains(&y));
            cells[y * size + x] = 0;
        }
        let scale = 6;
        let mut image =
            rqrr::PreparedImage::prepare_from_greyscale(size * scale, size * scale, |x, y| {
                cells[(y / scale) * size + x / scale]
            });
        let grids = image.detect_grids();
        assert_eq!(grids.len(), 1);
        assert_eq!(grids[0].decode().unwrap().1, uri);
    }
}
