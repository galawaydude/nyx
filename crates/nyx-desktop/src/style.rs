use iced::widget::{button, container, text_input};
use iced::{Background, Border, Color, Shadow, Theme, Vector, color, theme::Palette};

pub const BG: Color = color!(0x12101c);
pub const SIDEBAR: Color = color!(0x17142a);
pub const SURFACE: Color = color!(0x1d1a2e);
pub const SURFACE_HI: Color = color!(0x26223b);
pub const LINE: Color = color!(0x312c4a);
pub const TEXT: Color = color!(0xece6ff);
pub const DIM: Color = color!(0x9d96bd);
pub const ACCENT: Color = color!(0x8b7cf6);
pub const ACCENT_DEEP: Color = color!(0x3b2f86);
pub const DANGER: Color = color!(0xf2777a);
pub const OK: Color = color!(0x8bd5a0);

pub const LOGO: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128"><defs><mask id="c"><rect width="128" height="128" fill="black"/><circle cx="62" cy="64" r="38" fill="white"/><circle cx="82" cy="52" r="34" fill="black"/></mask></defs><rect x="4" y="4" width="120" height="120" rx="28" fill="#3b2f86"/><rect width="128" height="128" fill="#ece6ff" mask="url(#c)"/><circle cx="88" cy="42" r="5" fill="#ece6ff"/></svg>"##;

pub fn theme() -> Theme {
    Theme::custom(
        "Nyx".to_string(),
        Palette {
            background: BG,
            text: TEXT,
            primary: ACCENT,
            success: OK,
            warning: color!(0xf5c26b),
            danger: DANGER,
        },
    )
}

fn radius(r: f32) -> Border {
    Border {
        radius: r.into(),
        ..Border::default()
    }
}

pub fn sidebar(_: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(SIDEBAR)),
        border: Border {
            color: LINE,
            width: 1.0,
            radius: 0.0.into(),
        },
        ..container::Style::default()
    }
}

pub fn panel(_: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(SURFACE)),
        border: Border {
            color: LINE,
            width: 1.0,
            radius: 14.0.into(),
        },
        ..container::Style::default()
    }
}

pub fn card(_: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(SURFACE)),
        border: Border {
            color: LINE,
            width: 1.0,
            radius: 18.0.into(),
        },
        shadow: Shadow {
            color: Color::from_rgba8(0, 0, 0, 0.45),
            offset: Vector::new(0.0, 12.0),
            blur_radius: 40.0,
        },
        ..container::Style::default()
    }
}

pub fn field_box(_: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(BG)),
        border: Border {
            color: LINE,
            width: 1.0,
            radius: 10.0.into(),
        },
        ..container::Style::default()
    }
}

pub fn toast(_: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(SURFACE_HI)),
        text_color: Some(TEXT),
        border: Border {
            color: ACCENT_DEEP,
            width: 1.0,
            radius: 10.0.into(),
        },
        ..container::Style::default()
    }
}

pub fn banner(_: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(ACCENT_DEEP)),
        text_color: Some(TEXT),
        border: radius(12.0),
        ..container::Style::default()
    }
}

pub fn primary(_: &Theme, status: button::Status) -> button::Style {
    let bg = match status {
        button::Status::Hovered => color!(0x9d90f8),
        button::Status::Pressed => color!(0x7a6ae8),
        button::Status::Disabled => Color { a: 0.45, ..ACCENT },
        button::Status::Active => ACCENT,
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color: color!(0x12101c),
        border: radius(10.0),
        ..button::Style::default()
    }
}

pub fn secondary(_: &Theme, status: button::Status) -> button::Style {
    let bg = match status {
        button::Status::Hovered => SURFACE_HI,
        button::Status::Pressed => LINE,
        _ => SURFACE,
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color: if matches!(status, button::Status::Disabled) { DIM } else { TEXT },
        border: Border {
            color: LINE,
            width: 1.0,
            radius: 10.0.into(),
        },
        ..button::Style::default()
    }
}

pub fn danger(_: &Theme, status: button::Status) -> button::Style {
    let hovered = matches!(status, button::Status::Hovered | button::Status::Pressed);
    button::Style {
        background: Some(Background::Color(if hovered { Color { a: 0.18, ..DANGER } } else { Color::TRANSPARENT })),
        text_color: DANGER,
        border: Border {
            color: Color { a: 0.5, ..DANGER },
            width: 1.0,
            radius: 10.0.into(),
        },
        ..button::Style::default()
    }
}

pub fn ghost(_: &Theme, status: button::Status) -> button::Style {
    let bg = match status {
        button::Status::Hovered => Some(Background::Color(SURFACE_HI)),
        button::Status::Pressed => Some(Background::Color(LINE)),
        _ => None,
    };
    button::Style {
        background: bg,
        text_color: DIM,
        border: radius(8.0),
        ..button::Style::default()
    }
}

pub fn nav(active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let bg = if active {
            Some(Background::Color(SURFACE_HI))
        } else if matches!(status, button::Status::Hovered) {
            Some(Background::Color(SURFACE))
        } else {
            None
        };
        button::Style {
            background: bg,
            text_color: if active { TEXT } else { DIM },
            border: radius(10.0),
            ..button::Style::default()
        }
    }
}

pub fn list_row(selected: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_, status| {
        let bg = if selected {
            Some(Background::Color(SURFACE_HI))
        } else if matches!(status, button::Status::Hovered) {
            Some(Background::Color(SURFACE))
        } else {
            None
        };
        button::Style {
            background: bg,
            text_color: TEXT,
            border: Border {
                color: if selected { ACCENT_DEEP } else { Color::TRANSPARENT },
                width: 1.0,
                radius: 10.0.into(),
            },
            ..button::Style::default()
        }
    }
}

pub fn input(theme: &Theme, status: text_input::Status) -> text_input::Style {
    let base = text_input::default(theme, status);
    let focused = matches!(status, text_input::Status::Focused { .. });
    text_input::Style {
        background: Background::Color(BG),
        border: Border {
            color: if focused { ACCENT } else { LINE },
            width: 1.0,
            radius: 10.0.into(),
        },
        placeholder: color!(0x6d6790),
        value: TEXT,
        selection: Color { a: 0.35, ..ACCENT },
        ..base
    }
}
