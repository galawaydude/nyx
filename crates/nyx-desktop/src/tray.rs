use ksni::menu::StandardItem;
use ksni::{Icon, MenuItem, ToolTip, Tray};
use std::sync::OnceLock;
use tokio::sync::mpsc::UnboundedSender;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayEvent {
    Open,
    Lock,
    Unlock,
    Quit,
}

pub struct NyxTray {
    pub tx: UnboundedSender<TrayEvent>,
    pub unlocked: bool,
    pub device: String,
}

const ICON_PNG: &[u8] = include_bytes!("../../../extensions/browser/icons/icon-48.png");

fn icon() -> Vec<Icon> {
    static ICON: OnceLock<Vec<Icon>> = OnceLock::new();
    ICON.get_or_init(|| decode(ICON_PNG).into_iter().collect()).clone()
}

fn decode(bytes: &[u8]) -> Option<Icon> {
    let mut decoder = png::Decoder::new(bytes);
    decoder.set_transformations(png::Transformations::normalize_to_color8() | png::Transformations::ALPHA);
    let mut reader = decoder.read_info().ok()?;
    let mut buf = vec![0; reader.output_buffer_size()];
    let info = reader.next_frame(&mut buf).ok()?;
    let rgba = &buf[..info.buffer_size()];
    let channels = info.color_type.samples();
    if channels != 4 {
        return None;
    }
    let mut argb = Vec::with_capacity(rgba.len());
    for px in rgba.as_chunks::<4>().0 {
        argb.extend_from_slice(&[px[3], px[0], px[1], px[2]]);
    }
    Some(Icon {
        width: i32::try_from(info.width).ok()?,
        height: i32::try_from(info.height).ok()?,
        data: argb,
    })
}

impl NyxTray {
    fn send(&self, ev: TrayEvent) {
        self.tx.send(ev).ok();
    }

    fn state_line(&self) -> String {
        if self.unlocked { "NYX IS UNLOCKED".into() } else { "NYX IS LOCKED".into() }
    }
}

impl Tray for NyxTray {
    fn id(&self) -> String {
        "nyx-desktop".into()
    }

    fn title(&self) -> String {
        "Nyx".into()
    }

    fn icon_pixmap(&self) -> Vec<Icon> {
        icon()
    }

    fn tool_tip(&self) -> ToolTip {
        ToolTip {
            title: if self.device.is_empty() { "Nyx".into() } else { self.device.clone() },
            description: self.state_line(),
            ..ToolTip::default()
        }
    }

    fn activate(&mut self, _x: i32, _y: i32) {
        self.send(TrayEvent::Open);
    }

    fn menu(&self) -> Vec<MenuItem<Self>> {
        let mut items: Vec<MenuItem<Self>> = vec![
            StandardItem {
                label: if self.device.is_empty() { "Nyx".into() } else { self.device.clone() },
                enabled: false,
                ..StandardItem::default()
            }
            .into(),
            StandardItem {
                label: self.state_line(),
                enabled: false,
                ..StandardItem::default()
            }
            .into(),
            MenuItem::Separator,
            StandardItem {
                label: "Open Nyx".into(),
                activate: Box::new(|t: &mut Self| t.send(TrayEvent::Open)),
                ..StandardItem::default()
            }
            .into(),
        ];
        items.push(if self.unlocked {
            StandardItem {
                label: "Lock".into(),
                activate: Box::new(|t: &mut Self| t.send(TrayEvent::Lock)),
                ..StandardItem::default()
            }
            .into()
        } else {
            StandardItem {
                label: "Unlock…".into(),
                activate: Box::new(|t: &mut Self| t.send(TrayEvent::Unlock)),
                ..StandardItem::default()
            }
            .into()
        });
        items.push(MenuItem::Separator);
        items.push(
            StandardItem {
                label: "Quit".into(),
                activate: Box::new(|t: &mut Self| t.send(TrayEvent::Quit)),
                ..StandardItem::default()
            }
            .into(),
        );
        items
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_tray_icon_decodes_to_argb() {
        let icon = super::decode(super::ICON_PNG).expect("icon decodes");
        assert_eq!(icon.width, 48);
        assert_eq!(icon.data.len(), 48 * 48 * 4);
    }
}
