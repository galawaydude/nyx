use crate::app::{
    App, Editor, Kind, MASK, Message, Page, Pairing, Recovery, Screen, SetupForm, Unlock, Vault, browser_name, field_label,
};
use crate::style;
use iced::font::Weight;
use iced::widget::{
    Space, button, center, checkbox, column, container, rule, pick_list, row, scrollable, stack, svg, text,
    text_input, toggler,
};
use iced::{Alignment, Element, Fill, Font, Length, Padding, window};

const BOLD: Font = Font {
    weight: Weight::Bold,
    ..Font::DEFAULT
};
const SEMI: Font = Font {
    weight: Weight::Bold,
    ..Font::DEFAULT
};
const MONO: Font = Font::MONOSPACE;

fn logo(size: f32) -> Element<'static, Message> {
    svg(svg::Handle::from_memory(style::LOGO)).width(size).height(size).into()
}

fn title(s: impl text::IntoFragment<'static>) -> Element<'static, Message> {
    text(s).size(26).font(BOLD).into()
}

fn dim<'a>(s: impl text::IntoFragment<'a>) -> text::Text<'a> {
    text(s).size(14).color(style::DIM)
}

fn label<'a>(s: impl text::IntoFragment<'a>) -> text::Text<'a> {
    text(s).size(12).font(SEMI).color(style::DIM)
}

fn err<'a>(e: &'a Option<String>) -> Element<'a, Message> {
    match e {
        Some(m) => text(m).size(14).color(style::DANGER).into(),
        None => Space::new().height(0).into(),
    }
}

fn primary<'a>(s: &'a str, msg: Option<Message>) -> button::Button<'a, Message> {
    button(text(s).size(14).font(SEMI).center()).padding([10, 18]).style(style::primary).on_press_maybe(msg)
}

fn secondary<'a>(s: &'a str, msg: Option<Message>) -> button::Button<'a, Message> {
    button(text(s).size(14).center()).padding([9, 16]).style(style::secondary).on_press_maybe(msg)
}

fn small<'a>(s: &'a str, msg: Message) -> button::Button<'a, Message> {
    button(text(s).size(13)).padding([5, 10]).style(style::ghost).on_press(msg)
}

fn input<'a>(placeholder: &'a str, value: &'a str, on: fn(String) -> Message) -> text_input::TextInput<'a, Message> {
    text_input(placeholder, value).on_input(on).padding(12).size(15).style(style::input)
}

fn centered_card<'a>(content: impl Into<Element<'a, Message>>) -> Element<'a, Message> {
    center(
        container(content)
            .padding(36)
            .max_width(520)
            .style(style::card),
    )
    .padding(24)
    .into()
}

impl App {
    pub fn view(&self, _: window::Id) -> Element<'_, Message> {
        let body: Element<'_, Message> = match &self.screen {
            Screen::Loading => center(column![logo(56.0), dim("Starting Nyx…")].spacing(16).align_x(Alignment::Center)).into(),
            Screen::Unreachable(e) => centered_card(
                column![
                    logo(48.0),
                    title("Can't reach Nyx"),
                    dim(e.as_str()),
                    dim("Nyx runs a small background service. If this keeps happening, make sure the `nyx` program is installed."),
                    primary("Try again", Some(Message::Retry)),
                ]
                .spacing(14),
            ),
            Screen::Welcome => welcome(),
            Screen::Create(f) => setup(f, false),
            Screen::Join(f) => setup(f, true),
            Screen::Recovery(r) => recovery(r),
            Screen::Locked(u) => locked(u, self.device.as_deref()),
            Screen::Main(v) => main_view(v, self.device.as_deref()),
        };
        let base = container(body).width(Fill).height(Fill).style(|_| iced::widget::container::Style {
            background: Some(style::BG.into()),
            text_color: Some(style::TEXT),
            ..Default::default()
        });
        match &self.toast {
            Some((t, _)) => stack![
                base,
                container(container(text(t.as_str()).size(14)).padding([10, 16]).style(style::toast))
                    .width(Fill)
                    .height(Fill)
                    .align_x(Alignment::Center)
                    .align_y(Alignment::End)
                    .padding(24)
            ]
            .into(),
            None => base.into(),
        }
    }
}

fn welcome() -> Element<'static, Message> {
    centered_card(
        column![
            logo(64.0),
            Space::new().height(4),
            title("Welcome to Nyx"),
            dim("Your passwords stay on your own devices, encrypted with keys that are safe even against future quantum computers."),
            Space::new().height(8),
            button(
                column![
                    text("Create a new vault").size(16).font(SEMI),
                    text("First time using Nyx").size(13).color(style::DIM)
                ]
                .spacing(2)
            )
            .width(Fill)
            .padding([14, 18])
            .style(style::secondary)
            .on_press(Message::StartCreate),
            button(
                column![
                    text("Add this computer to my Nyx").size(16).font(SEMI),
                    text("You already use Nyx on another computer").size(13).color(style::DIM)
                ]
                .spacing(2)
            )
            .width(Fill)
            .padding([14, 18])
            .style(style::secondary)
            .on_press(Message::StartJoin),
        ]
        .spacing(12),
    )
}

fn setup(f: &SetupForm, joining: bool) -> Element<'_, Message> {
    let heading = if joining { "Add this computer" } else { "Create your vault" };
    let intro = if joining {
        "On your other computer, open Nyx, go to Devices and choose Add a device. Then paste the pairing code here."
    } else {
        "Choose a passphrase you'll remember. It unlocks Nyx on this computer and can't be reset, so keep it safe."
    };
    let busy_label = if joining { "Pairing…" } else { "Creating…" };
    let go = if joining { Message::SubmitJoin } else { Message::SubmitCreate };
    let mut col = column![
        logo(44.0),
        title(heading),
        dim(intro),
        Space::new().height(6),
        label("NAME FOR THIS COMPUTER"),
        input("laptop", &f.device, Message::SetupDevice),
        label("PASSPHRASE"),
        input("at least 8 characters", &f.pass, Message::SetupPass).secure(true),
        label("TYPE IT AGAIN"),
        input("same passphrase", &f.pass2, Message::SetupPass2)
            .secure(true)
            .on_submit_maybe((!joining).then_some(go.clone())),
    ]
    .spacing(8);
    if joining {
        col = col.push(label("PAIRING CODE")).push(
            input("nyx-pair:…", &f.link, Message::SetupLink)
                .on_submit(go.clone())
                .font(MONO)
                .size(13),
        );
    }
    col = col.push(err(&f.error)).push(Space::new().height(4)).push(
        row![
            secondary("Back", (!f.busy).then_some(Message::BackToWelcome)),
            Space::new().width(Fill),
            primary(if f.busy { busy_label } else { "Continue" }, (!f.busy).then_some(go)),
        ]
        .align_y(Alignment::Center),
    );
    centered_card(col)
}

fn recovery(r: &Recovery) -> Element<'_, Message> {
    let words: Vec<&str> = r.words.split_whitespace().collect();
    let mut grid = column![].spacing(6);
    for chunk in words.chunks(4).enumerate() {
        let (ci, ws) = chunk;
        let mut line = row![].spacing(6);
        for (wi, w) in ws.iter().enumerate() {
            let n = ci * 4 + wi + 1;
            line = line.push(
                container(
                    row![text(format!("{n:>2}")).size(12).color(style::DIM).font(MONO), text(*w).size(14).font(MONO)]
                        .spacing(8)
                        .align_y(Alignment::Center),
                )
                .padding([6, 10])
                .width(Fill)
                .style(style::field_box),
            );
        }
        grid = grid.push(line);
    }
    let saved: Element<'_, Message> = match &r.saved_to {
        Some(p) => dim(format!("Saved to {}. Print it or copy it somewhere safe, then delete the file.", p.display())).into(),
        None => Space::new().height(0).into(),
    };
    centered_card(
        column![
            title("Your recovery words"),
            dim("If you forget your passphrase or lose this computer, these 24 words are the only way back into your vault. Write them down and keep them somewhere safe. Anyone with them can open your vault."),
            Space::new().height(4),
            grid,
            row![secondary("Save to a file", Some(Message::SaveRecovery))].spacing(8),
            saved,
            err(&r.error),
            checkbox(r.confirmed).label("I've written these words down").on_toggle(Message::RecoveryConfirmed).size(18).text_size(14),
            row![Space::new().width(Fill), primary("Open my vault", r.confirmed.then_some(Message::FinishRecovery))],
        ]
        .spacing(12),
    )
}

fn locked<'a>(u: &'a Unlock, device: Option<&'a str>) -> Element<'a, Message> {
    let mut col = column![
        logo(56.0),
        title("Nyx is locked"),
        dim(device.map(|d| format!("Enter your passphrase to unlock {d}.")).unwrap_or_else(|| "Enter your passphrase to unlock.".into())),
        Space::new().height(4),
        input("Passphrase", &u.pass, Message::UnlockPass).secure(true).on_submit(Message::SubmitUnlock),
    ]
    .spacing(12)
    .align_x(Alignment::Start);
    col = col.push(err(&u.error));
    col = col.push(
        row![Space::new().width(Fill), primary(if u.busy { "Unlocking…" } else { "Unlock" }, (!u.busy).then_some(Message::SubmitUnlock))],
    );
    centered_card(col)
}

fn nav_button(name: &str, page: Page, current: Page) -> Element<'_, Message> {
    button(text(name).size(14))
        .width(Fill)
        .padding([9, 14])
        .style(style::nav(page == current))
        .on_press(Message::Go(page))
        .into()
}

fn main_view<'a>(v: &'a Vault, device: Option<&'a str>) -> Element<'a, Message> {
    let page = v.page();
    let mut side = column![
        row![logo(28.0), text("nyx").size(20).font(BOLD)].spacing(10).align_y(Alignment::Center),
        Space::new().height(18),
        nav_button("Items", Page::Items, page),
        nav_button("Devices", Page::Devices, page),
        nav_button("Sync", Page::Sync, page),
        nav_button("Browsers", Page::Browsers, page),
        nav_button("Settings", Page::Settings, page),
    ]
    .spacing(4);
    if v.vaults.len() > 1 {
        let names: Vec<String> = v.vaults.iter().map(|x| x.name.clone()).collect();
        side = side.push(Space::new().height(14)).push(label("VAULT")).push(
            pick_list(names, v.current.clone(), Message::PickVault).padding([8, 10]).text_size(14).width(Fill),
        );
    }
    side = side.push(Space::new().height(Fill)).push(
        container(
            column![
                text(device.unwrap_or("This computer")).size(13).font(SEMI),
                row![text("●").size(10).color(style::OK), text("Unlocked").size(12).color(style::DIM)]
                    .spacing(6)
                    .align_y(Alignment::Center),
                Space::new().height(6),
                button(text("Lock").size(13).center().width(Fill)).width(Fill).padding([7, 10]).style(style::secondary).on_press(Message::Lock),
            ]
            .spacing(2),
        )
        .padding(12)
        .style(style::panel),
    );
    let sidebar = container(side).width(220).height(Fill).padding(16).style(style::sidebar);

    let content: Element<'a, Message> = match page {
        Page::Items => items_page(v),
        Page::Devices => devices_page(v),
        Page::Sync => sync_page(v),
        Page::Browsers => browsers_page(v),
        Page::Settings => settings_page(v),
    };
    let mut right = column![].spacing(12).height(Fill);
    for a in &v.approvals {
        right = right.push(
            container(
                row![
                    column![text("Nyx needs your approval").size(14).font(SEMI), text(&a.summary).size(13)].spacing(2).width(Fill),
                    button(text("Deny").size(13)).padding([7, 14]).style(style::secondary).on_press(Message::Decide(a.id.clone(), false)),
                    button(text("Allow").size(13).font(SEMI)).padding([7, 14]).style(style::primary).on_press(Message::Decide(a.id.clone(), true)),
                ]
                .spacing(10)
                .align_y(Alignment::Center),
            )
            .padding([12, 16])
            .style(style::banner),
        );
    }
    right = right.push(content);
    row![sidebar, container(right).width(Fill).height(Fill).padding(20)].into()
}

fn items_page(v: &Vault) -> Element<'_, Message> {
    let list_items = v.filtered();
    let mut list = column![].spacing(2);
    if !v.loaded {
        list = list.push(dim("Loading…"));
    } else if v.items.is_empty() {
        list = list.push(
            column![
                text("Nothing here yet").size(15).font(SEMI),
                dim("Add your first login, or let the browser extension save them as you sign in."),
            ]
            .spacing(6)
            .padding([16, 8]),
        );
    } else if list_items.is_empty() {
        list = list.push(dim("No matches.").width(Fill)).padding([16, 8]);
    }
    for it in list_items {
        let selected = v.selected.as_deref() == Some(it.id.as_str());
        let sub = if it.kind == "login" { kind_hint(it) } else { it.kind.clone() };
        let star = if it.favorite { "★ " } else { "" };
        list = list.push(
            button(
                column![
                    text(format!("{star}{}", it.title)).size(14).font(SEMI),
                    text(sub).size(12).color(style::DIM)
                ]
                .spacing(2),
            )
            .width(Fill)
            .padding([9, 12])
            .style(style::list_row(selected))
            .on_press(Message::Select(it.id.clone())),
        );
    }
    let left = column![
        row![
            text_input("Search", &v.search).on_input(Message::Search).padding(10).size(14).style(style::input),
        ],
        row![
            button(text("+ Login").size(13).font(SEMI)).padding([7, 12]).style(style::primary).on_press(Message::NewItem(Kind::Login)),
            button(text("+ Note").size(13)).padding([7, 12]).style(style::secondary).on_press(Message::NewItem(Kind::Note)),
        ]
        .spacing(8),
        scrollable(list).height(Fill),
    ]
    .spacing(10)
    .width(320);

    let right: Element<'_, Message> = if let Some(ed) = &v.editor {
        editor(ed)
    } else if let Some(d) = &v.detail {
        detail(v, d)
    } else {
        center(column![logo(40.0), dim("Pick an item, or add a new one.")].spacing(12).align_x(Alignment::Center)).into()
    };
    row![left, container(right).width(Fill).height(Fill).padding(24).style(style::panel)].spacing(16).into()
}

fn kind_hint(it: &nyx_cli::proto::ItemSummary) -> String {
    let mut parts = vec!["login".to_string()];
    if it.field_names.iter().any(|f| f == "otp" || f == "totp") {
        parts.push("one-time code".into());
    }
    parts.join(" · ")
}

fn ordered_fields(d: &nyx_cli::proto::ItemDetail) -> Vec<(&String, &String)> {
    let order = ["username", "password", "otp", "totp", "url", "notes"];
    let mut out: Vec<(&String, &String)> = Vec::new();
    for k in order {
        if let Some((kk, vv)) = d.fields.get_key_value(k) {
            out.push((kk, vv));
        }
    }
    for (k, val) in &d.fields {
        if !order.contains(&k.as_str()) {
            out.push((k, val));
        }
    }
    out
}

fn detail<'a>(v: &'a Vault, d: &'a nyx_cli::proto::ItemDetail) -> Element<'a, Message> {
    let star = if d.summary.favorite { "★" } else { "☆" };
    let mut col = column![
        row![
            text(&d.summary.title).size(24).font(BOLD).width(Fill),
            button(text(star).size(18)).padding([4, 10]).style(style::ghost).on_press(Message::ToggleFavorite),
            secondary("Edit", matches!(d.summary.kind.as_str(), "login" | "note").then_some(Message::EditItem)),
        ]
        .spacing(8)
        .align_y(Alignment::Center),
        dim(d.summary.kind.as_str()),
        Space::new().height(8),
    ]
    .spacing(6);
    for (k, val) in ordered_fields(d) {
        let is_otp = k == "otp" || k == "totp";
        let masked = val == MASK;
        let shown: String = if is_otp {
            match &v.code {
                Some(c) => format!("{} {}  ·  {}s", &c.code[..c.code.len() / 2], &c.code[c.code.len() / 2..], c.remaining),
                None => "……".into(),
            }
        } else if let Some(s) = v.revealed.get(k) {
            s.0.to_string()
        } else {
            val.clone()
        };
        let mut actions = row![].spacing(4);
        if masked && !is_otp {
            actions = actions.push(if v.revealed.contains_key(k) {
                small("Hide", Message::Hide(k.clone()))
            } else {
                small("Show", Message::Reveal(k.clone()))
            });
        }
        actions = actions.push(small("Copy", Message::Copy(k.clone())));
        let value_text = if k == "notes" {
            text(shown).size(14)
        } else {
            text(shown).size(15).font(if masked || is_otp { MONO } else { Font::DEFAULT })
        };
        col = col.push(
            container(
                row![column![label(field_label(k).to_uppercase()), value_text].spacing(4).width(Fill), actions]
                    .align_y(Alignment::Center)
                    .spacing(8),
            )
            .padding([10, 14])
            .width(Fill)
            .style(style::field_box),
        );
    }
    if d.fields.is_empty() {
        col = col.push(dim("This item has no fields."));
    }
    col = col.push(Space::new().height(12)).push(row![
        Space::new().width(Fill),
        button(text(if v.confirm_delete { "Click again to delete" } else { "Delete" }).size(13))
            .padding([7, 14])
            .style(style::danger)
            .on_press(Message::Delete),
    ]);
    scrollable(col).into()
}

fn editor(ed: &Editor) -> Element<'_, Message> {
    let heading = match (ed.id.is_some(), ed.kind) {
        (true, _) => "Edit item",
        (false, Kind::Login) => "New login",
        (false, Kind::Note) => "New note",
    };
    let mut col = column![
        text(heading).size(22).font(BOLD),
        Space::new().height(6),
        label("NAME"),
        input(if ed.kind == Kind::Login { "GitHub" } else { "Wi-Fi at home" }, &ed.title, Message::EditorTitle),
    ]
    .spacing(8);
    if ed.kind == Kind::Login {
        col = col
            .push(label("USERNAME OR EMAIL"))
            .push(input("you@example.com", &ed.username, Message::EditorUsername))
            .push(label("PASSWORD"))
            .push(
                row![
                    input("password", &ed.password, Message::EditorPassword).secure(!ed.show_password).font(MONO),
                    secondary(if ed.show_password { "Hide" } else { "Show" }, Some(Message::EditorTogglePassword)),
                    secondary("Generate", Some(Message::EditorGenerate)),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
            )
            .push(label("WEBSITE"))
            .push(input("https://github.com", &ed.url, Message::EditorUrl))
            .push(label("ONE-TIME CODE SECRET (OPTIONAL)"))
            .push(input("otpauth://… or the setup key", &ed.otp, Message::EditorOtp).secure(true));
    }
    col = col
        .push(label("NOTES"))
        .push(input("", &ed.notes, Message::EditorNotes))
        .push(err(&ed.error))
        .push(
            row![
                Space::new().width(Fill),
                secondary("Cancel", (!ed.busy).then_some(Message::EditorCancel)),
                primary(if ed.busy { "Saving…" } else { "Save" }, (!ed.busy).then_some(Message::EditorSave)),
            ]
            .spacing(8),
        );
    scrollable(col).into()
}

fn page_frame<'a>(heading: &'a str, intro: &'a str, body: impl Into<Element<'a, Message>>) -> Element<'a, Message> {
    container(
        scrollable(column![text(heading).size(24).font(BOLD), dim(intro), Space::new().height(8), body.into()].spacing(8)),
    )
    .width(Fill)
    .height(Fill)
    .padding(28)
    .style(style::panel)
    .into()
}

fn devices_page(v: &Vault) -> Element<'_, Message> {
    let mut col = column![].spacing(8);
    for m in &v.members {
        let role = match m.role.as_str() {
            "Owner" | "owner" => "owner",
            "Editor" | "editor" => "can edit",
            "Reader" | "reader" => "read only",
            other => other,
        };
        col = col.push(
            container(
                row![
                    column![text(&m.device_name).size(15).font(SEMI), dim(role)].spacing(2).width(Fill),
                    text(if m.active { "active" } else { "removed" }).size(12).color(if m.active { style::OK } else { style::DIM }),
                ]
                .align_y(Alignment::Center),
            )
            .padding([12, 16])
            .style(style::field_box),
        );
    }
    let pairing: Element<'_, Message> = match &v.pairing {
        Pairing::Idle => primary("Add a device", Some(Message::PairStart)).into(),
        Pairing::Starting => dim("Getting a pairing code…").into(),
        Pairing::Waiting(offer, at) => {
            let left = offer.expires_secs.saturating_sub(at.elapsed().as_secs());
            column![
                text("On your other computer").size(15).font(SEMI),
                dim("Open Nyx, choose Add this computer to my Nyx, and paste this code. Both computers need to be on the same network."),
                container(text(&offer.link).size(13).font(MONO)).padding([10, 14]).width(Fill).style(style::field_box),
                row![
                    secondary("Copy code", Some(Message::CopyText(offer.link.clone()))),
                    secondary("Cancel", Some(Message::PairCancel)),
                    Space::new().width(Fill),
                    dim(format!("Waiting… expires in {}:{:02}", left / 60, left % 60)),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
            ]
            .spacing(10)
            .into()
        }
        Pairing::Done(name) => column![
            text(format!("“{name}” is now part of this vault.")).size(15).color(style::OK),
            secondary("Add another", Some(Message::PairStart)),
        ]
        .spacing(10)
        .into(),
        Pairing::Failed(e) => column![text(e.as_str()).size(14).color(style::DANGER), primary("Try again", Some(Message::PairStart))]
            .spacing(10)
            .into(),
    };
    page_frame(
        "Devices",
        "Every computer here has its own keys. Items sync between them, encrypted end to end.",
        column![col, Space::new().height(10), rule::horizontal(1), Space::new().height(10), pairing].spacing(4),
    )
}

fn ago(unix: Option<u64>) -> String {
    let Some(t) = unix else {
        return "never".into();
    };
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let s = now.saturating_sub(t);
    match s {
        0..60 => "just now".into(),
        60..3600 => format!("{} min ago", s / 60),
        3600..86400 => format!("{} h ago", s / 3600),
        _ => format!("{} days ago", s / 86400),
    }
}

fn sync_page(v: &Vault) -> Element<'_, Message> {
    let mut col = column![].spacing(10);
    match &v.sync {
        None => col = col.push(dim("Loading…")),
        Some(info) => {
            col = col.push(
                toggler(info.auto_enabled)
                    .label("Sync automatically in the background")
                    .text_size(14)
                    .on_toggle(Message::ToggleAutoSync),
            );
            if info.auto_enabled {
                col = col.push(dim(format!("Every {} minutes, with your other devices when they're reachable.", (info.interval_secs / 60).max(1))));
            }
            for t in &info.targets {
                let status: Element<'_, Message> = match &t.last_err {
                    Some(e) => text(e.as_str()).size(12).color(style::DANGER).into(),
                    None => dim(format!("last synced {}", ago(t.last_ok_unix))).size(12).into(),
                };
                col = col.push(
                    container(column![text(&t.target).size(14).font(SEMI), status].spacing(2))
                        .padding([10, 14])
                        .width(Fill)
                        .style(style::field_box),
                );
            }
        }
    }
    col = col.push(Space::new().height(8)).push(primary(if v.syncing { "Syncing…" } else { "Sync now" }, (!v.syncing).then_some(Message::SyncNow)));
    page_frame(
        "Sync",
        "Nyx syncs directly between your devices on the same network. Nothing goes through our servers, because there aren't any.",
        col,
    )
}

fn browsers_page(v: &Vault) -> Element<'_, Message> {
    let mut col = column![].spacing(10);
    for target in ["firefox", "chrome", "chromium", "brave"] {
        let busy = v.browser_busy == Some(target);
        col = col.push(
            container(
                row![
                    text(browser_name(target)).size(15).font(SEMI).width(Fill),
                    secondary(if busy { "Connecting…" } else { "Connect" }, (v.browser_busy.is_none()).then_some(Message::ConnectBrowser(target))),
                ]
                .align_y(Alignment::Center),
            )
            .padding([10, 14])
            .style(style::field_box),
        );
    }
    col = col.push(Space::new().height(8)).push(dim(
        "Connecting lets the Nyx extension in that browser talk to this app. Install the extension too: until it's in the stores, load it from /usr/share/nyx/browser-extension (Chrome: chrome://extensions, Developer mode, Load unpacked).",
    ));
    page_frame("Browsers", "Fill and save logins and passkeys right in your browser.", col.padding(Padding::ZERO).width(Length::Fill))
}

fn settings_page(v: &Vault) -> Element<'_, Message> {
    let col = column![
        toggler(v.autostart).label("Start Nyx when I log in").text_size(14).on_toggle(Message::SetAutostart),
        dim("Nyx starts quietly in the tray, so the browser extension and sync are ready when you need them."),
        Space::new().height(16),
        rule::horizontal(1),
        Space::new().height(8),
        dim(format!("Nyx desktop {}", env!("CARGO_PKG_VERSION"))),
    ]
    .spacing(10);
    page_frame("Settings", "How Nyx behaves on this computer.", col)
}
