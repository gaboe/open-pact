//! A compact drop-down button of a few choices: an icon, the current value and a chevron. Both apps
//! use it for the language and the appearance, so the two choices look alike and take the keyboard
//! the same way: the button is in the Tab order, Enter or Space opens the menu, the arrows move and
//! Enter picks. The menu marks the current choice. The name of the choice is the accessible label of
//! the button; it is not drawn.

use crate::desktop::pal;
use gpui::{prelude::*, *};
#[cfg(feature = "snapshot")]
use gpui_component::ElementExt;
use gpui_component::{
    Side, Sizable,
    button::Button,
    menu::{DropdownMenu, PopupMenuItem},
};
use gpui_kit_assets::IconName;
use std::rc::Rc;

type Pick<V> = Rc<dyn Fn(V, &mut Window, &mut App)>;

/// A drop-down of values of `V`, each shown by a label and an icon. `pick` runs with the value that
/// the user picks.
pub struct Choice<V: Copy + PartialEq + 'static> {
    label: SharedString,
    /// The button fills the width, as in a narrow menu.
    stacked: bool,
    values: Vec<V>,
    labels: Vec<SharedString>,
    icons: Vec<IconName>,
    current: Option<V>,
    pick: Pick<V>,
    #[cfg(feature = "snapshot")]
    bounds: std::rc::Rc<std::cell::Cell<Bounds<Pixels>>>,
}

impl<V: Copy + PartialEq + 'static> Choice<V> {
    /// A drop-down of `values`. Call `show` before the first draw to give it the labels, the icons
    /// and the current value.
    pub fn new(values: Vec<V>, pick: impl Fn(V, &mut Window, &mut App) + 'static) -> Self {
        Self {
            label: SharedString::default(),
            stacked: false,
            values,
            labels: Vec::new(),
            icons: Vec::new(),
            current: None,
            pick: Rc::new(pick),
            #[cfg(feature = "snapshot")]
            bounds: Default::default(),
        }
    }

    /// Lets the button fill the width.
    pub fn stacked(mut self) -> Self {
        self.stacked = true;
        self
    }

    /// Gives the drop-down its accessible name, the label and the icon of each value (in the order
    /// of `values`), and the value that is current.
    pub fn show(
        &mut self,
        label: &'static str,
        labels: Vec<SharedString>,
        icons: Vec<IconName>,
        current: V,
        cx: &mut Context<Self>,
    ) {
        let label: SharedString = label.into();
        if self.label != label
            || self.labels != labels
            || self.current != Some(current)
            || self.icons.len() != icons.len()
            || self
                .icons
                .iter()
                .zip(&icons)
                .any(|(a, b)| a.path() != b.path())
        {
            cx.notify();
        }
        self.label = label;
        self.labels = labels;
        self.icons = icons;
        self.current = Some(current);
    }

    /// The value that the button shows now, once `show` gave it labels.
    pub fn current(&self) -> Option<V> {
        self.current
    }

    /// Picks the value at `index` of the list, as a click on its menu line does.
    fn pick_at(&mut self, index: usize, window: &mut Window, cx: &mut Context<Self>) {
        let Some(value) = self.values.get(index).copied() else {
            return;
        };
        self.current = Some(value);
        cx.notify();
        (self.pick)(value, window, cx);
    }

    /// Clicks the button, as a snapshot of the open menu needs.
    #[cfg(feature = "snapshot")]
    pub fn open(this: &Entity<Self>, window: &mut Window, cx: &mut App) {
        let at = this.read(cx).bounds.get().center();
        for event in [
            PlatformInput::MouseDown(MouseDownEvent {
                position: at,
                modifiers: Modifiers::none(),
                button: MouseButton::Left,
                click_count: 1,
                first_mouse: false,
            }),
            PlatformInput::MouseUp(MouseUpEvent {
                position: at,
                modifiers: Modifiers::none(),
                button: MouseButton::Left,
                click_count: 1,
            }),
        ] {
            window.dispatch_event(event, cx);
        }
    }
}

impl<V: Copy + PartialEq + 'static> Render for Choice<V> {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        #[cfg(feature = "snapshot")]
        let bounds = self.bounds.clone();
        let index = self
            .current
            .and_then(|current| self.values.iter().position(|value| *value == current));
        let shown = index.and_then(|index| self.labels.get(index).cloned());
        let icon = index.and_then(|index| self.icons.get(index).cloned());
        let name = match &shown {
            Some(shown) => format!("{}: {}", self.label, shown),
            None => self.label.to_string(),
        };
        let this = cx.entity().downgrade();
        let items: Vec<(SharedString, Option<IconName>)> = self
            .labels
            .iter()
            .cloned()
            .enumerate()
            .map(|(at, label)| (label, self.icons.get(at).cloned()))
            .collect();
        let id = ElementId::from(("choice", cx.entity_id()));
        let stacked = self.stacked;
        div()
            .flex()
            .flex_none()
            .when(stacked, |row| row.w_full())
            .map(|field| {
                #[cfg(feature = "snapshot")]
                let field = field.on_prepaint(move |at, _, _| bounds.set(at));
                field
            })
            .child(
                Button::new(id)
                    .outline()
                    .small()
                    .rounded(px(8.))
                    .when_some(icon, |button, icon| button.icon(icon))
                    .when_some(shown, |button, shown| button.label(shown))
                    .dropdown_caret(true)
                    .accessibility_label(name)
                    .text_color(rgb(pal().ink))
                    .when(stacked, |button| button.w_full())
                    .dropdown_menu(move |menu, _, _| {
                        // The check sits on the right: the icon of the choice keeps the left.
                        let mut menu = menu.check_side(Side::Right);
                        for (at, (label, icon)) in items.iter().enumerate() {
                            let this = this.clone();
                            menu = menu.item(
                                PopupMenuItem::new(label.clone())
                                    .when_some(*icon, |item, icon| item.icon(icon))
                                    .checked(index == Some(at))
                                    .on_click(move |_, window, cx| {
                                        this.update(cx, |choice, cx| {
                                            choice.pick_at(at, window, cx)
                                        })
                                        .ok();
                                    }),
                            );
                        }
                        menu
                    }),
            )
    }
}

#[cfg(all(test, feature = "snapshot"))]
mod tests {
    use super::Choice;
    use gpui_kit_assets::IconName;
    use std::{cell::Cell, rc::Rc};

    #[gpui::test]
    fn a_pick_runs_with_its_value_and_a_new_draw_keeps_what_the_button_shows(
        cx: &mut gpui::TestAppContext,
    ) {
        cx.update(crate::desktop::init);
        let picked = Rc::new(Cell::new(None));
        let (choice, cx) = cx.add_window_view(|_, _| {
            let picked = picked.clone();
            Choice::new(vec![1, 2, 3], move |value, _, _| picked.set(Some(value)))
        });
        let labels = || vec!["One".into(), "Two".into(), "Three".into()];
        let icons = || vec![IconName::Sun, IconName::Moon, IconName::Globe];
        choice.update(cx, |choice, cx| {
            choice.show("Number", labels(), icons(), 1, cx)
        });
        assert_eq!(choice.read_with(cx, |choice, _| choice.current()), Some(1));
        // The user picks "Two" in the open menu.
        choice.update_in(cx, |choice, window, cx| choice.pick_at(1, window, cx));
        assert_eq!(picked.get(), Some(2));
        assert_eq!(choice.read_with(cx, |choice, _| choice.current()), Some(2));
        // The app shows the same labels and the new value again, as its next draw does.
        choice.update(cx, |choice, cx| {
            choice.show("Number", labels(), icons(), 2, cx)
        });
        assert_eq!(choice.read_with(cx, |choice, _| choice.current()), Some(2));
        // A language switch gives the labels in the other language, and the value stays.
        choice.update(cx, |choice, cx| {
            choice.show(
                "Číslo",
                vec!["Jedna".into(), "Dva".into(), "Tři".into()],
                icons(),
                2,
                cx,
            )
        });
        assert_eq!(choice.read_with(cx, |choice, _| choice.current()), Some(2));
        // A place that no value has changes nothing.
        choice.update_in(cx, |choice, window, cx| choice.pick_at(7, window, cx));
        assert_eq!(picked.get(), Some(2));
    }
}
