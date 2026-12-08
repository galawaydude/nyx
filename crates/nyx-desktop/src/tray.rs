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

fn inside(x: f32, y: f32) -> bool {
    let d = |cx: f32, cy: f32| (x - cx).powi(2) + (y - cy).powi(2);
    let crescent = d(0.46, 0.54) <= 0.36f32.powi(2) && d(0.68, 0.36) > 0.30f32.powi(2);
    let star = d(0.80, 0.20) <= 0.065f32.powi(2);
    crescent || star
}

fn moon(size: i32, alpha: f32) -> Icon {
    const SS: i32 = 4;
    let mut data = Vec::with_capacity((size * size * 4) as usize);
    for py in 0..size {
        for px in 0..size {
            let mut hits = 0;
            for sy in 0..SS {
                for sx in 0..SS {
                    let x = (px as f32 + (sx as f32 + 0.5) / SS as f32) / size as f32;
                    let y = (py as f32 + (sy as f32 + 0.5) / SS as f32) / size as f32;
                    if inside(x, y) {
                        hits += 1;
                    }
                }
            }
            let a = (hits as f32 / (SS * SS) as f32 * alpha * 255.0).round() as u8;
            data.extend_from_slice(&[a, 255, 255, 255]);
        }
    }
    Icon { width: size, height: size, data }
}

fn icons(unlocked: bool) -> Vec<Icon> {
    static ON: OnceLock<Vec<Icon>> = OnceLock::new();
    static OFF: OnceLock<Vec<Icon>> = OnceLock::new();
    let (cell, alpha) = if unlocked { (&ON, 1.0) } else { (&OFF, 0.42) };
    cell.get_or_init(|| [16, 22, 24, 32, 48, 64].into_iter().map(|s| moon(s, alpha)).collect()).clone()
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
        icons(self.unlocked)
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
    fn tray_icons_are_white_and_dim_when_locked() {
        let on = super::icons(true);
        let off = super::icons(false);
        let big = |v: &[ksni::Icon]| v.iter().find(|i| i.width == 32).cloned().expect("32px icon");
        let (on, off) = (big(&on), big(&off));
        assert_eq!(on.data.len(), 32 * 32 * 4);
        let max_alpha = |i: &ksni::Icon| i.data.iter().step_by(4).copied().max().unwrap_or(0);
        assert_eq!(max_alpha(&on), 255);
        assert!(max_alpha(&off) < 120);
        assert!(on.data.chunks(4).all(|p| p[1] == 255 && p[2] == 255 && p[3] == 255));
    }
}
