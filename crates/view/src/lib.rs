//! Shared software-rendered Rust interface. Android provides the surface,
//! text input, intents, lifecycle and system network state.
#![deny(unsafe_code)]
use qrcode::{Color, QrCode};
use slint::platform::{
    self, Platform, PointerEventButton, WindowAdapter, WindowEvent,
    software_renderer::{MinimalSoftwareWindow, RepaintBufferType},
};
use slint::{
    ComponentHandle, Image, ModelRc, PhysicalSize, PlatformError, Rgb8Pixel, SharedPixelBuffer,
};
use std::{cell::RefCell, rc::Rc};
use zeroize::Zeroize;

slint::slint! { #[edition = "1.19"] export { WalletWindow, Item } from "src/window.slint"; }

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Mode {
    #[default]
    Page,
    Welcome,
    Home,
    Receive,
    Backup,
    Warning,
}

#[repr(i32)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Icon {
    #[default]
    Home,
    Receive,
    Send,
    Coins,
    Settings,
    Back,
    Next,
    Shield,
    Key,
    Restore,
    Wifi,
    Scan,
    Lock,
    Copy,
    Info,
    Alert,
    Check,
    Block,
    Card,
    Folder,
    Plus,
    Eye,
    External,
    People,
    Tower,
    Save,
    Search,
    FolderPlus,
}

pub mod action {
    pub const BACK: i32 = 1;
    pub const LOCK: i32 = 2;
    pub const PRIMARY: i32 = 3;
    pub const SECONDARY: i32 = 4;
    pub const HOME: i32 = 10;
    pub const RECEIVE: i32 = 11;
    pub const SEND: i32 = 12;
    pub const COINS: i32 = 13;
    pub const SETTINGS: i32 = 14;
}

#[derive(Default)]
pub struct Page {
    pub mode: Mode,
    pub tab: Option<i32>,
    pub back: bool,
    pub unlocked: bool,
    pub heading: String,
    pub intro: String,
    pub message: String,
    pub banner: String,
    pub value: String,
    pub caption: String,
    pub section: String,
    pub items: Vec<Item>,
    pub primary: String,
    pub secondary: String,
    pub primary_icon: Option<Icon>,
    pub secondary_icon: Option<Icon>,
    pub qr: Option<String>,
    pub busy: bool,
}
impl Page {
    fn clear_transient_inputs(&mut self) {
        self.value.zeroize();
        self.qr.zeroize();
    }

    pub fn row(
        &mut self,
        action: i32,
        glyph: Icon,
        label: impl AsRef<str>,
        note: impl AsRef<str>,
        tail: impl AsRef<str>,
        state: i32,
    ) {
        self.items.push(Item {
            action,
            glyph: glyph as i32,
            label: label.as_ref().into(),
            note: note.as_ref().into(),
            tail: tail.as_ref().into(),
            state,
        });
    }
    pub fn welcome() -> Self {
        let mut page = Self {
            mode: Mode::Welcome,
            heading: "Your wallet, your keys".into(),
            intro: if harbor_net::MAINNET {
                "Mainnet uses real bitcoin. Create a dedicated wallet. Sign on this phone or connect a separate hardware signer."
                    .into()
            } else {
                format!(
                    "Create a wallet on this phone or connect a hardware signer. Use {} coins only.",
                    harbor_net::LABEL
                )
            },
            ..Default::default()
        };
        page.row(
            20,
            Icon::Plus,
            "Create a single-signature wallet",
            "Sign on this phone · BIP39 default",
            "",
            0,
        );
        page.row(
            21,
            Icon::Restore,
            "Restore a wallet",
            "Use a dedicated recovery phrase",
            "",
            0,
        );
        page.row(
            22,
            Icon::Card,
            "Hardware or watch-only",
            "Import a descriptor or account key",
            "",
            0,
        );
        page.row(
            26,
            Icon::Key,
            "Electrum seed",
            "Native SegWit · Optional",
            "",
            0,
        );
        page.row(
            27,
            Icon::People,
            "Multisig",
            "Independent cosigners · PSBT",
            "",
            0,
        );
        page
    }
}

struct Backend(Rc<MinimalSoftwareWindow>);
impl Platform for Backend {
    fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, PlatformError> {
        Ok(self.0.clone())
    }
}

pub struct View {
    window: Rc<MinimalSoftwareWindow>,
    ui: WalletWindow,
    actions: Rc<RefCell<Vec<i32>>>,
    buffer: Vec<Rgb8Pixel>,
    size: PhysicalSize,
    scale: f32,
}

impl View {
    pub fn new() -> Result<Self, String> {
        let window = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
        platform::set_platform(Box::new(Backend(window.clone()))).map_err(|e| format!("{e:?}"))?;
        let ui = WalletWindow::new().map_err(|e| e.to_string())?;
        ui.set_network_badge(harbor_net::BADGE.into());
        ui.set_mainnet(harbor_net::MAINNET);
        let actions = Rc::new(RefCell::new(Vec::new()));
        let output = actions.clone();
        ui.on_activate(move |id| {
            if id > 0 {
                output.borrow_mut().push(id);
            }
        });
        ui.show().map_err(|e| e.to_string())?;
        Ok(Self {
            window,
            ui,
            actions,
            buffer: vec![],
            size: PhysicalSize::new(0, 0),
            scale: 1.0,
        })
    }
    pub fn resize(&mut self, width: u32, height: u32, scale: f32) -> bool {
        if width == 0
            || height == 0
            || u64::from(width) * u64::from(height) > 10_000_000
            || !scale.is_finite()
            || !(0.5..=8.0).contains(&scale)
        {
            return false;
        }
        let size = PhysicalSize::new(width, height);
        if self.size == size && self.scale == scale {
            return true;
        }
        self.size = size;
        self.scale = scale;
        self.buffer
            .resize(width as usize * height as usize, Rgb8Pixel::default());
        self.window.dispatch_event(WindowEvent::ScaleFactorChanged {
            scale_factor: scale,
        });
        self.window.set_size(size);
        self.window.request_redraw();
        true
    }
    pub fn show(&self, mut p: Page, reset_scroll: bool) {
        let w = &self.ui;
        let value_length = p.value.len() as i32;
        let value = p.value.as_str().into();
        let code = p.qr.as_deref().and_then(qr_image).unwrap_or_default();
        p.clear_transient_inputs();
        w.set_mode(p.mode as i32);
        w.set_selected(p.tab.unwrap_or(-1));
        w.set_back(p.back);
        w.set_locked(!p.unlocked);
        w.set_busy(p.busy);
        w.set_heading(p.heading.into());
        w.set_intro(p.intro.into());
        w.set_message(p.message.into());
        w.set_banner(p.banner.into());
        w.set_value_length(value_length);
        w.set_value(value);
        w.set_caption(p.caption.into());
        w.set_section(p.section.into());
        w.set_primary(p.primary.into());
        w.set_secondary(p.secondary.into());
        w.set_primary_glyph(p.primary_icon.map_or(-1, |x| x as i32));
        w.set_secondary_glyph(p.secondary_icon.map_or(-1, |x| x as i32));
        w.set_code(code);
        w.set_items(ModelRc::from(p.items.as_slice()));
        if reset_scroll {
            w.invoke_top();
        }
        self.window.request_redraw();
    }
    pub fn touch(&self, action: i32, x: f32, y: f32) -> Vec<i32> {
        if !x.is_finite() || !y.is_finite() {
            return vec![];
        }
        let position = slint::LogicalPosition::new(x / self.scale, y / self.scale);
        let button = PointerEventButton::Left;
        let event = match action {
            0 => WindowEvent::PointerPressed { position, button },
            1 => WindowEvent::PointerReleased { position, button },
            2 => WindowEvent::PointerMoved { position },
            _ => WindowEvent::PointerExited,
        };
        platform::update_timers_and_animations();
        self.window.dispatch_event(event);
        std::mem::take(&mut *self.actions.borrow_mut())
    }
    pub fn render(&mut self) -> Option<&[Rgb8Pixel]> {
        if self.buffer.is_empty() {
            return None;
        }
        platform::update_timers_and_animations();
        self.window
            .draw_if_needed(|renderer| {
                renderer.render(&mut self.buffer, self.size.width as usize);
            })
            .then_some(&self.buffer)
    }
    pub fn argb(&mut self, dest: &mut Vec<i32>) -> bool {
        if let Some(pixels) = self.render() {
            dest.clear();
            dest.extend(
                pixels
                    .iter()
                    .map(|x| i32::from_be_bytes([255, x.r, x.g, x.b])),
            );
            true
        } else {
            false
        }
    }
    pub fn animating(&self) -> bool {
        self.window.has_active_animations()
    }
    pub fn clear(&mut self) {
        self.show(Page::default(), true);
        self.buffer.fill(Rgb8Pixel::default());
    }
}

/// Four full light modules on each side. Never interpolate QR data.
fn qr_image(text: &str) -> Option<Image> {
    let qr = QrCode::new(text.as_bytes()).ok()?;
    let n = qr.width();
    let side = n + 8;
    let mut buffer = SharedPixelBuffer::<Rgb8Pixel>::new(side as u32, side as u32);
    for (i, pixel) in buffer.make_mut_slice().iter_mut().enumerate() {
        let (x, y) = (i % side, i / side);
        *pixel = if (4..n + 4).contains(&x)
            && (4..n + 4).contains(&y)
            && qr[(x - 4, y - 4)] == Color::Dark
        {
            Rgb8Pixel::new(10, 35, 33)
        } else {
            Rgb8Pixel::new(255, 255, 255)
        }
    }
    Some(Image::from_rgb8(buffer))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn welcome_names_the_local_single_signature_phone_signer() {
        let page = Page::welcome();
        let create = page
            .items
            .iter()
            .find(|item| item.action == 20)
            .expect("single-signature wallet action");

        assert_eq!(create.label, "Create a single-signature wallet");
        assert_eq!(create.note, "Sign on this phone · BIP39 default");
        if harbor_net::MAINNET {
            assert!(page.intro.contains("Sign on this phone"));
        }
    }

    #[test]
    fn wallet_password_qr_payload_is_renderable() {
        let payload = "harbor-unlock:v1:00112233445566778899aabbccddeeff";
        assert!(qr_image(payload).is_some());
        assert!(qr_image(&"x".repeat(8192)).is_none());
    }

    #[test]
    fn page_clears_transient_secret_inputs_after_render_preparation() {
        let mut page = Page {
            value: "test-only-password".into(),
            qr: Some("test-only-qr".into()),
            ..Page::default()
        };

        page.clear_transient_inputs();

        assert!(page.value.is_empty());
        assert!(page.qr.is_none());
    }

    #[test]
    fn large_icons_keep_primary_actions_reachable_on_a_narrow_screen() {
        let mut view = View::new().expect("initialize software renderer");
        assert!(view.resize(320, 720, 1.0));
        view.show(
            Page {
                mode: Mode::Home,
                tab: Some(0),
                unlocked: true,
                ..Page::default()
            },
            true,
        );
        assert!(view.render().is_some());
        for (x, y, expected) in [
            (80.0, 305.0, action::RECEIVE),
            (240.0, 305.0, action::SEND),
            (36.0, 654.0, action::HOME),
            (98.0, 654.0, action::RECEIVE),
            (160.0, 654.0, action::SEND),
            (222.0, 654.0, action::COINS),
            (284.0, 654.0, action::SETTINGS),
        ] {
            assert!(view.touch(0, x, y).is_empty());
            assert_eq!(view.touch(1, x, y), vec![expected]);
        }
    }
}
