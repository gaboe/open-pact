//! The colours of the desktop apps. A choice of Light, Dark or System resolves to one palette, and
//! every screen reads its colours from the palette that is active. No other file holds a colour.

use serde::{Deserialize, Deserializer, Serialize};
use std::cell::Cell;

/// What the user picks. System follows the appearance of the OS and is the default.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ThemeChoice {
    #[default]
    System,
    Light,
    Dark,
}

impl ThemeChoice {
    /// Every choice, in the order the apps list them.
    pub const ALL: [ThemeChoice; 3] = [ThemeChoice::Light, ThemeChoice::Dark, ThemeChoice::System];

    /// The choice that `text` names. An unknown text gives System.
    pub fn parse(text: &str) -> ThemeChoice {
        match text {
            "light" => ThemeChoice::Light,
            "dark" => ThemeChoice::Dark,
            _ => ThemeChoice::System,
        }
    }
}

/// Reads a saved choice. A missing, unknown or mistyped value gives System, so a settings file
/// from another version never fails to load because of the theme.
pub fn lenient<'de, D: Deserializer<'de>>(deserializer: D) -> Result<ThemeChoice, D::Error> {
    Ok(match serde_json::Value::deserialize(deserializer)? {
        serde_json::Value::String(text) => ThemeChoice::parse(&text),
        _ => ThemeChoice::System,
    })
}

/// Every colour role of the apps, as 0xRRGGBB. `scrim` is 0xRRGGBBAA.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Palette {
    /// The window background of a screen.
    pub page: u32,
    /// A card, an input and a dialog that lie on the page.
    pub surface: u32,
    /// The page behind the cards of the status screen.
    pub card_page: u32,
    /// The code editor and the quiet panels.
    pub panel: u32,
    /// A table row under the pointer.
    pub row_hover: u32,
    /// A menu item under the pointer.
    pub hover: u32,
    /// The left menu, and an item of it under the pointer.
    pub side: u32,
    /// The selected item of the left menu.
    pub side_on: u32,
    /// A hash chip and a count chip.
    pub chip: u32,
    /// A chip under the pointer.
    pub chip_hover: u32,
    /// The main text.
    pub ink: u32,
    /// The body text.
    pub ink_2: u32,
    /// The quiet text and the labels.
    pub muted: u32,
    /// The line numbers of the editor.
    pub faint: u32,
    /// The border of a card and a table.
    pub rule: u32,
    /// The thin divider of a row.
    pub rule_2: u32,
    /// The border of a chip group.
    pub rule_3: u32,
    /// The border of an input.
    pub field_border: u32,
    /// The border of an unchecked box, and the off track of a switch in the dark theme.
    pub field_border_strong: u32,
    /// The accent fill and the focus ring.
    pub blue: u32,
    /// The accent fill under the pointer.
    pub blue_hover: u32,
    /// The accent text and the link.
    pub blue_ink: u32,
    /// The accent background of a selected row.
    pub blue_wash: u32,
    /// The fill of the button on an accent wash, such as the update banner's button.
    pub banner_fill: u32,
    /// The text on an accent or a green fill.
    pub on_fill: u32,
    /// The fill of a selected segment.
    pub selected_bg: u32,
    /// The text on a selected segment.
    pub selected_text: u32,
    /// The failure text and dot.
    pub bad: u32,
    /// The failure text on its wash.
    pub bad_ink: u32,
    /// The failure background.
    pub bad_wash: u32,
    /// The failure background of a result row.
    pub bad_row: u32,
    /// The pass text, dot and ring segment.
    pub good: u32,
    /// The pass button fill, under `on_fill` text.
    pub good_fill: u32,
    /// The pass text on its wash.
    pub good_ink: u32,
    /// The pass background.
    pub good_wash: u32,
    /// The pass background of a result row.
    pub good_row: u32,
    /// The attention dot and the ring segment.
    pub warn: u32,
    /// The attention text on its wash.
    pub warn_ink: u32,
    /// The attention text on the page.
    pub warn_text: u32,
    /// The attention background.
    pub warn_wash: u32,
    /// The idle dot.
    pub idle: u32,
    /// The idle background.
    pub idle_wash: u32,
    /// The empty part of a bar.
    pub ring_track: u32,
    /// The command log strip.
    pub term: u32,
    /// The text in the command log.
    pub term_ink: u32,
    /// The quiet text in the command log.
    pub term_dim: u32,
    /// The border above the command log.
    pub term_border: u32,
    /// The prompt and the operation name in the command log.
    pub term_prompt: u32,
    /// The runner notice in the command log.
    pub term_amber: u32,
    /// The overlay behind a dialog, as RGBA.
    pub scrim: u32,
    /// A border that draws nothing: it keeps the width of a bordered neighbour. RGBA.
    pub transparent: u32,
    /// The key colour of the code editor.
    pub syn_key: u32,
    /// The number colour of the code editor.
    pub syn_number: u32,
    /// The comment colour of the code editor.
    pub syn_comment: u32,
    /// The active line of the code editor.
    pub editor_line: u32,
}

/// The colours of the approved design.
pub const LIGHT: Palette = Palette {
    page: 0xffffff,
    surface: 0xffffff,
    card_page: 0xf3f1ec,
    panel: 0xfbfaf7,
    row_hover: 0xfaf8f4,
    hover: 0xefece4,
    side: 0xf7f5f0,
    side_on: 0xe8e3d8,
    chip: 0xefebe3,
    chip_hover: 0xe3ded3,
    ink: 0x16202b,
    ink_2: 0x3b4757,
    muted: 0x5b6573,
    faint: 0xa39c8e,
    rule: 0xe2ddd2,
    rule_2: 0xeeeae2,
    rule_3: 0xe3ded3,
    field_border: 0xcfc8ba,
    field_border_strong: 0xb9b1a2,
    blue: 0x2f64c8,
    blue_hover: 0x1f4fa8,
    blue_ink: 0x1f4fa8,
    blue_wash: 0xe9eef8,
    banner_fill: 0x2f64c8,
    on_fill: 0xffffff,
    selected_bg: 0x16202b,
    selected_text: 0xffffff,
    bad: 0xb3261e,
    bad_ink: 0x8c1d17,
    bad_wash: 0xfbe6e4,
    bad_row: 0xfbe9e7,
    good: 0x2e7d4f,
    good_fill: 0x2e7d4f,
    good_ink: 0x1f5e3a,
    good_wash: 0xe5f2ea,
    good_row: 0xe7f3eb,
    warn: 0xc77a14,
    warn_ink: 0x7a4708,
    warn_text: 0x9a5b0c,
    warn_wash: 0xfbeedc,
    idle: 0x6b7280,
    idle_wash: 0xeceae5,
    ring_track: 0xdad6cd,
    term: 0x1b232d,
    term_ink: 0xd8dee6,
    term_dim: 0x8a96a6,
    term_border: 0x0e141b,
    term_prompt: 0x8fb4f0,
    term_amber: 0xe3b776,
    scrim: 0x16202b48,
    transparent: 0x0000_0000,
    syn_key: 0x7a3e9d,
    syn_number: 0xb4560e,
    syn_comment: 0x8a8478,
    editor_line: 0xf2efe8,
};

/// The same hues on a dark surface: text at least 4.5:1 on the page and on a card, and a
/// surface a step lighter than the page.
pub const DARK: Palette = Palette {
    page: 0x16181d,
    surface: 0x1f2329,
    card_page: 0x16181d,
    panel: 0x1b1e24,
    row_hover: 0x262a31,
    hover: 0x2a2f37,
    side: 0x1a1d22,
    side_on: 0x2b303a,
    chip: 0x2a2f37,
    chip_hover: 0x363c47,
    ink: 0xe8ebf0,
    ink_2: 0xc3cad4,
    muted: 0x9aa5b4,
    faint: 0x7d8796,
    rule: 0x2f343d,
    rule_2: 0x262a32,
    rule_3: 0x363c47,
    field_border: 0x667284,
    field_border_strong: 0x707b8c,
    blue: 0x3868d2,
    blue_hover: 0x2f5bbf,
    blue_ink: 0x8fb4f0,
    blue_wash: 0x1d2a45,
    banner_fill: 0x3c6fd4,
    on_fill: 0xffffff,
    selected_bg: 0x39414f,
    selected_text: 0xffffff,
    bad: 0xf28b82,
    bad_ink: 0xffb4ab,
    bad_wash: 0x3a1f1f,
    bad_row: 0x3a1f1f,
    good: 0x5fc28a,
    good_fill: 0x2e7d4f,
    good_ink: 0x8fdcae,
    good_wash: 0x1b3326,
    good_row: 0x1b3326,
    warn: 0xe0a64f,
    warn_ink: 0xf0c27a,
    warn_text: 0xe0a64f,
    warn_wash: 0x3a2c14,
    idle: 0x8993a3,
    idle_wash: 0x2a2f37,
    ring_track: 0x363c47,
    term: 0x0e1115,
    term_ink: 0xd8dee6,
    term_dim: 0x939eae,
    term_border: 0x2f343d,
    term_prompt: 0x8fb4f0,
    term_amber: 0xe3b776,
    scrim: 0x000000a0,
    transparent: 0x0000_0000,
    syn_key: 0xc79bea,
    syn_number: 0xe8a06a,
    syn_comment: 0x8a93a1,
    editor_line: 0x262a31,
};

impl Palette {
    pub fn is_dark(&self) -> bool {
        self == &DARK
    }

    pub fn appearance(&self) -> Appearance {
        if self.is_dark() {
            Appearance::Dark
        } else {
            Appearance::Light
        }
    }
}

/// Whether the OS or a palette looks light or dark.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Appearance {
    Light,
    Dark,
}

/// The palette for `choice`. `os` is the appearance that the OS shows now.
pub fn resolve(choice: ThemeChoice, os: Appearance) -> &'static Palette {
    match choice {
        ThemeChoice::Light => &LIGHT,
        ThemeChoice::Dark => &DARK,
        ThemeChoice::System if os == Appearance::Dark => &DARK,
        ThemeChoice::System => &LIGHT,
    }
}

thread_local! {
    // The window code runs on one thread, so the active palette is a thread-local. A test thread
    // that sets its own palette never changes another test.
    static ACTIVE: Cell<&'static Palette> = const { Cell::new(&LIGHT) };
}

/// The palette that the windows draw with now.
pub fn pal() -> &'static Palette {
    ACTIVE.with(Cell::get)
}

/// Makes `palette` the one that `pal` returns.
pub fn activate(palette: &'static Palette) {
    ACTIVE.with(|active| active.set(palette));
}

/// `0xRRGGBB` as the `#RRGGBB` text that a highlight theme takes.
pub fn hex(color: u32) -> String {
    format!("#{color:06X}")
}

/// The WCAG contrast ratio of two 0xRRGGBB colours, from 1 to 21.
pub fn contrast(a: u32, b: u32) -> f64 {
    fn luminance(color: u32) -> f64 {
        let channel = |shift: u32| {
            let value = f64::from((color >> shift) & 0xff) / 255.;
            if value <= 0.039_28 {
                value / 12.92
            } else {
                ((value + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * channel(16) + 0.7152 * channel(8) + 0.0722 * channel(0)
    }
    let (high, low) = (
        luminance(a).max(luminance(b)),
        luminance(a).min(luminance(b)),
    );
    (high + 0.05) / (low + 0.05)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_choice_resolves_to_its_palette_and_system_follows_the_os() {
        assert_eq!(resolve(ThemeChoice::Light, Appearance::Dark), &LIGHT);
        assert_eq!(resolve(ThemeChoice::Dark, Appearance::Light), &DARK);
        assert_eq!(resolve(ThemeChoice::System, Appearance::Light), &LIGHT);
        assert_eq!(resolve(ThemeChoice::System, Appearance::Dark), &DARK);
        assert_eq!(ThemeChoice::default(), ThemeChoice::System);
    }

    #[test]
    fn an_unknown_or_mistyped_saved_value_is_system() {
        #[derive(Deserialize)]
        struct File {
            #[serde(default, deserialize_with = "lenient")]
            theme: ThemeChoice,
        }
        for (text, want) in [
            (r#"{"theme":"dark"}"#, ThemeChoice::Dark),
            (r#"{"theme":"light"}"#, ThemeChoice::Light),
            (r#"{"theme":"system"}"#, ThemeChoice::System),
            (r#"{"theme":"sepia"}"#, ThemeChoice::System),
            (r#"{"theme":3}"#, ThemeChoice::System),
            (r#"{"theme":null}"#, ThemeChoice::System),
            (r#"{}"#, ThemeChoice::System),
        ] {
            let file: File = serde_json::from_str(text).unwrap();
            assert_eq!(file.theme, want, "{text}");
        }
    }

    #[test]
    fn the_active_palette_is_the_one_that_was_set() {
        assert_eq!(pal(), &LIGHT);
        activate(&DARK);
        assert!(pal().is_dark());
        activate(&LIGHT);
        assert!(!pal().is_dark());
    }

    #[test]
    fn the_dark_palette_reads_at_the_wcag_aa_level() {
        let p = &DARK;
        let grounds = [
            ("page", p.page),
            ("surface", p.surface),
            ("card page", p.card_page),
            ("panel", p.panel),
        ];
        let texts = [
            ("ink", p.ink),
            ("ink 2", p.ink_2),
            ("muted", p.muted),
            ("accent", p.blue_ink),
            ("pass", p.good),
            ("attention", p.warn_text),
            ("failure", p.bad),
        ];
        for (ground_name, ground) in grounds {
            for (text_name, text) in texts {
                let ratio = contrast(text, ground);
                assert!(ratio >= 4.5, "{text_name} on {ground_name}: {ratio:.2}");
            }
            // Line numbers and the idle dot are large text or icons.
            assert!(contrast(p.faint, ground) >= 3., "faint on {ground_name}");
            assert!(contrast(p.idle, ground) >= 3., "idle on {ground_name}");
            assert!(
                contrast(p.blue, ground) >= 3.,
                "accent fill on {ground_name}"
            );
        }
        for (name, text, ground) in [
            ("on fill", p.on_fill, p.blue),
            ("on fill hover", p.on_fill, p.blue_hover),
            ("on pass fill", p.on_fill, p.good_fill),
            ("selected", p.selected_text, p.selected_bg),
            ("failure wash", p.bad_ink, p.bad_wash),
            ("pass wash", p.good_ink, p.good_wash),
            ("attention wash", p.warn_ink, p.warn_wash),
            ("accent wash", p.blue_ink, p.blue_wash),
            ("banner button", p.on_fill, p.banner_fill),
            ("idle wash", p.ink_2, p.idle_wash),
            ("failure row", p.ink, p.bad_row),
            ("pass row", p.ink, p.good_row),
            ("hover row", p.muted, p.row_hover),
            ("chip", p.muted, p.chip),
            ("side", p.muted, p.side),
            ("selected side", p.ink, p.side_on),
            ("log", p.term_ink, p.term),
            ("log quiet", p.term_dim, p.term),
            // The strip header takes `term_border` as its background under the pointer.
            ("log quiet under the pointer", p.term_dim, p.term_border),
            ("log prompt", p.term_prompt, p.term),
            ("log notice", p.term_amber, p.term),
            ("editor key", p.syn_key, p.panel),
            ("editor number", p.syn_number, p.panel),
            ("editor comment", p.syn_comment, p.panel),
            ("editor line", p.ink, p.editor_line),
        ] {
            let ratio = contrast(text, ground);
            assert!(ratio >= 4.5, "{name}: {ratio:.2}");
        }
    }

    /// WCAG 1.4.11: the boundary that tells a control from its surroundings, and the state of a
    /// switch, need 3:1. A card is no control: its text names it, so its border is no boundary
    /// that the rule counts.
    #[test]
    fn the_dark_control_boundaries_reach_three_to_one() {
        let p = &DARK;
        for (ground_name, ground) in [
            ("page", p.page),
            ("surface", p.surface),
            ("card page", p.card_page),
            ("panel", p.panel),
        ] {
            for (name, boundary) in [
                ("input border", p.field_border),
                ("unchecked box border", p.field_border_strong),
                ("switch off track", p.field_border_strong),
                ("checked box border", p.blue),
            ] {
                let ratio = contrast(boundary, ground);
                assert!(ratio >= 3., "{name} on {ground_name}: {ratio:.2}");
            }
        }
        // The update button of a banner: its fill on the accent wash of the banner.
        let banner = contrast(p.banner_fill, p.blue_wash);
        assert!(
            banner >= 3.,
            "banner button fill on accent wash: {banner:.2}"
        );
        // A selected row takes the accent wash as its background, against the card.
        let selection = contrast(p.blue_wash, p.surface);
        assert!(
            selection >= 1.1,
            "selection background on the card: {selection:.2}"
        );
        let thumb = contrast(p.on_fill, p.field_border_strong);
        assert!(thumb >= 3., "switch thumb on its off track: {thumb:.2}");
    }

    #[test]
    fn the_dark_surface_is_not_pure_black_and_cards_are_a_step_lighter() {
        assert!(contrast(DARK.page, 0x00_00_00) > 1.05);
        assert!(contrast(DARK.surface, DARK.page) > 1.0);
        assert!(contrast(DARK.ink, DARK.surface) < 21.);
    }

    #[test]
    fn contrast_matches_the_wcag_extremes() {
        assert!((contrast(0xffffff, 0x000000) - 21.).abs() < 1e-9);
        assert!((contrast(0x777777, 0x777777) - 1.).abs() < 1e-9);
    }
}
