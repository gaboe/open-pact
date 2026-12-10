//! A compact drop-down button of a few choices: an icon, the current value and a chevron. Both apps
//! use it for the language and the appearance, so the two choices look alike and take the keyboard
//! the same way: the button is in the Tab order, Enter, Space or an arrow opens the menu, the arrows
//! move and Enter picks. The menu marks the current choice. The name of the choice is the accessible
//! label of the button; it is not drawn. The button has a click action for assistive technology, and
//! the focus comes back to it when the menu closes.

use crate::desktop::pal;
use gpui::{prelude::*, *};
#[cfg(feature = "snapshot")]
use gpui_component::ElementExt;
use gpui_component::{
    ActiveTheme as _, Colorize as _, Icon, Selectable, Side,
    menu::{PopupMenu, PopupMenuItem},
    popover::Popover,
};
use gpui_kit_assets::IconName;
use std::{cell::RefCell, rc::Rc};

type Pick<V> = Rc<dyn Fn(V, &mut Window, &mut App)>;

/// A drop-down of values of `V`, each shown by a label and an icon. `pick` runs with the value that
/// the user picks.
#[allow(
    missing_debug_implementations,
    reason = "holds the pick callback and GPUI handles"
)]
pub struct Choice<V: Copy + PartialEq + 'static> {
    label: SharedString,
    /// The button fills the width, as in a narrow menu.
    stacked: bool,
    values: Vec<V>,
    labels: Vec<SharedString>,
    icons: Vec<IconName>,
    current: Option<V>,
    pick: Pick<V>,
    /// Whether the menu is open. The popover follows this value.
    open: bool,
    /// The button of the drop-down, as the last key that it got saw it. The focus goes back to it
    /// when the menu closes.
    trigger: Rc<RefCell<Option<FocusHandle>>>,
    /// The menu while it is open.
    menu: Rc<RefCell<Option<Entity<PopupMenu>>>>,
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
            open: false,
            trigger: Default::default(),
            menu: Default::default(),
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

    /// The trigger of the drop-down, with the value that it shows and whether its menu is open.
    /// `focus` is the focus handle that the trigger keeps across draws.
    fn trigger(
        &self,
        id: ElementId,
        focus: FocusHandle,
        cx: &mut Context<Self>,
    ) -> ChoiceTrigger<V> {
        let index = self
            .current
            .and_then(|current| self.values.iter().position(|value| *value == current));
        let shown = index.and_then(|index| self.labels.get(index).cloned());
        let icon = index.and_then(|index| self.icons.get(index).cloned());
        let name = match &shown {
            Some(shown) => format!("{}: {}", self.label, shown),
            None => self.label.to_string(),
        };
        ChoiceTrigger {
            open: self.open,
            id,
            focus,
            name: name.into(),
            shown,
            icon,
            stacked: self.stacked,
            // The look of an outline Button: the input background and border, and the two
            // mixes of the input colour for the pointer over it and for the open menu.
            background: cx.theme().input_background(),
            border: cx.theme().input,
            hover: cx.theme().input.mix_oklab(cx.theme().transparent, 0.5),
            pressed: cx.theme().input.mix_oklab(cx.theme().transparent, 0.7),
            this: cx.entity().downgrade(),
            trigger: self.trigger.clone(),
        }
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

    /// Opens the menu.
    fn open_menu(&mut self, cx: &mut Context<Self>) {
        if self.open {
            return;
        }
        self.open = true;
        cx.notify();
    }

    /// Closes the menu, and gives the focus back to the button.
    fn close_menu(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if !self.open {
            return;
        }
        self.open = false;
        let menu = self.menu.borrow_mut().take();
        // The focus goes back to the button only while it is still in the menu. A click
        // outside moves it to the element that the user clicked, and that element keeps it,
        // as in the popover of gpui-base.
        let in_menu = menu.is_none_or(|menu| menu.focus_handle(cx).contains_focused(window, cx));
        let trigger = self.trigger.borrow().clone();
        if in_menu && let Some(trigger) = trigger {
            window.focus(&trigger, cx);
        }
        cx.notify();
    }

    /// Whether the menu is open.
    #[cfg(all(test, feature = "snapshot"))]
    fn is_open(&self) -> bool {
        self.open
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

/// The trigger of a drop-down: a focusable element that announces its name, its role and whether its
/// menu is open. The gpui-component Button has no expanded state, so the trigger is built here, with
/// the look of its outline small button.
struct ChoiceTrigger<V: Copy + PartialEq + 'static> {
    open: bool,
    id: ElementId,
    focus: FocusHandle,
    name: SharedString,
    shown: Option<SharedString>,
    icon: Option<IconName>,
    stacked: bool,
    background: Hsla,
    border: Hsla,
    hover: Hsla,
    /// The background while the menu is open, as the open outline button has it.
    pressed: Hsla,
    this: WeakEntity<Choice<V>>,
    trigger: Rc<RefCell<Option<FocusHandle>>>,
}

impl<V: Copy + PartialEq + 'static> Selectable for ChoiceTrigger<V> {
    fn selected(mut self, selected: bool) -> Self {
        self.open = selected;
        self
    }

    fn is_selected(&self) -> bool {
        self.open
    }
}

impl<V: Copy + PartialEq + 'static> IntoElement for ChoiceTrigger<V> {
    type Element = Stateful<Div>;

    fn into_element(self) -> Self::Element {
        let ChoiceTrigger {
            open,
            id,
            focus,
            name,
            shown,
            icon,
            stacked,
            background,
            border,
            hover,
            pressed,
            this,
            trigger,
        } = self;
        let focus = focus.tab_stop(true);
        div()
            .id(id)
            .track_focus(&focus)
            .tab_index(0)
            .tab_stop(true)
            .role(Role::Button)
            .aria_label(name)
            .aria_expanded(open)
            .flex()
            .flex_none()
            .items_center()
            .gap_1p5()
            .h_6()
            .px_2()
            .rounded(px(8.))
            .border_1()
            .border_color(border)
            .bg(if open { pressed } else { background })
            .text_sm()
            .text_color(rgb(pal().ink))
            .hover(move |style| style.bg(if open { pressed } else { hover }))
            .focus_visible(|style| style.border_color(rgb(pal().blue)))
            .cursor_pointer()
            .when(stacked, |row| row.w_full())
            .when_some(icon, |row, icon| {
                row.child(Icon::new(icon).size(px(14.)).flex_none())
            })
            .when_some(shown, |row, shown| row.child(shown))
            .child(
                Icon::new(IconName::ChevronDown)
                    .size(px(12.))
                    .flex_none()
                    .text_color(rgb(pal().muted)),
            )
            // A press of the pointer opens the menu through the popover. The click action is for
            // the keyboard and for assistive technology that sends no press: it opens the menu.
            .on_click({
                let this = this.clone();
                move |event, _, cx| {
                    if matches!(event, ClickEvent::Mouse(_)) {
                        return;
                    }
                    this.update(cx, |choice, cx| choice.open_menu(cx)).ok();
                }
            })
            // An arrow opens the closed menu, as the arrows of a select do.
            .on_key_down({
                let this = this.clone();
                let trigger = trigger.clone();
                move |event, window, cx| {
                    *trigger.borrow_mut() = window.focused(cx);
                    let key = event.keystroke.key.as_str();
                    if (key == "down" || key == "up") && !event.keystroke.modifiers.modified() {
                        this.update(cx, |choice, cx| choice.open_menu(cx)).ok();
                        cx.stop_propagation();
                    }
                }
            })
    }
}

impl<V: Copy + PartialEq + 'static> Render for Choice<V> {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        #[cfg(feature = "snapshot")]
        let bounds = self.bounds.clone();
        let index = self
            .current
            .and_then(|current| self.values.iter().position(|value| *value == current));
        let this = cx.entity().downgrade();
        let items: Vec<(SharedString, Option<IconName>)> = self
            .labels
            .iter()
            .cloned()
            .enumerate()
            .map(|(at, label)| (label, self.icons.get(at).cloned()))
            .collect();
        let id = ElementId::from(("choice", cx.entity_id()));
        let focus = window
            .use_keyed_state(id.clone(), cx, |_, cx| cx.focus_handle())
            .read(cx)
            .clone();
        let trigger = self.trigger(id, focus, cx);
        let open = self.open;
        let menu_slot = self.menu.clone();
        let trigger_slot = self.trigger.clone();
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
                Popover::new(ElementId::from(("choice-popover", cx.entity_id())))
                    .appearance(false)
                    .overlay_closable(false)
                    .open(open)
                    // The wrapper that the menu anchors to fills the width, as the field does.
                    .when(stacked, |popover| {
                        popover.trigger_style(StyleRefinement::default().w_full())
                    })
                    .on_open_change({
                        let this = this.clone();
                        move |open, window, cx| {
                            this.update(cx, |choice, cx| {
                                if *open {
                                    choice.open_menu(cx);
                                } else {
                                    choice.close_menu(window, cx);
                                }
                            })
                            .ok();
                        }
                    })
                    .trigger(trigger)
                    .content({
                        let this = this.clone();
                        move |_, window, cx| {
                            let existing = menu_slot.borrow().clone();
                            if let Some(menu) = existing {
                                return menu;
                            }
                            let items = items.clone();
                            let pick_from = this.clone();
                            let back = trigger_slot.borrow().clone();
                            let menu = PopupMenu::build(window, cx, move |menu, _, _| {
                                // The check sits on the right: the icon of the choice keeps the left.
                                let mut menu = menu.check_side(Side::Right);
                                // The focus returns to the button when the menu closes.
                                if let Some(back) = back.clone() {
                                    menu = menu.action_context(back);
                                }
                                for (at, (label, icon)) in items.iter().enumerate() {
                                    let this = pick_from.clone();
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
                            });
                            *menu_slot.borrow_mut() = Some(menu.clone());
                            // The popover moves the focus into itself after this frame, when it opens from a
                            // render; the menu takes it after that, so the arrows and Enter reach the menu.
                            let menu_focus = menu.focus_handle(cx);
                            window.defer(cx, move |window, cx| menu_focus.focus(window, cx));
                            // The listener lives as long as the menu, so it holds only weak
                            // handles: a strong one to the menu, here or through the slot, would
                            // keep the menu alive when the window closes while it is open.
                            let this = this.clone();
                            window
                                .subscribe(&menu, cx, move |_, _: &DismissEvent, window, cx| {
                                    this.update(cx, |choice, cx| choice.close_menu(window, cx))
                                        .ok();
                                })
                                .detach();
                            menu
                        }
                    }),
            )
    }
}

#[cfg(all(test, feature = "snapshot"))]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test module behind cfg(all(test, ...)): clippy treats only a plain cfg(test) as test code"
)]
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

    /// The rendered drop-down: an arrow on the focused button opens the menu, the arrows and Enter
    /// pick an item, and the focus is on the button again when the menu closes. A click, as
    /// assistive technology sends it, opens the menu too, and Escape closes it.
    #[gpui::test]
    fn the_rendered_menu_opens_by_arrow_and_click_picks_an_item_and_returns_the_focus(
        cx: &mut gpui::TestAppContext,
    ) {
        use gpui::{Keystroke, VisualTestContext};
        cx.update(crate::desktop::init);
        let picked = Rc::new(Cell::new(None));
        let (choice, cx) = cx.add_window_view(|_, _| {
            let picked = picked.clone();
            Choice::new(vec![1, 2, 3], move |value, _, _| picked.set(Some(value)))
        });
        choice.update(cx, |choice, cx| {
            choice.show(
                "Number",
                vec!["One".into(), "Two".into(), "Three".into()],
                vec![IconName::Sun, IconName::Moon, IconName::Globe],
                1,
                cx,
            )
        });
        fn draw(cx: &mut VisualTestContext) {
            cx.update(|window, cx| window.draw(cx).clear(cx));
        }
        fn press(cx: &mut VisualTestContext, key: &'static str) {
            cx.update(|window, cx| {
                window.dispatch_keystroke(Keystroke::parse(key).unwrap(), cx);
            });
            draw(cx);
        }
        draw(cx);
        // Tab reaches the button.
        cx.update(|window, cx| window.focus_next(cx));
        draw(cx);
        let button = cx
            .update(|window, cx| window.focused(cx))
            .expect("Tab focuses the button");
        // An arrow opens the closed menu, which takes the focus.
        press(cx, "down");
        assert!(choice.read_with(cx, |choice, _| choice.is_open()));
        assert!(cx.update(|window, cx| window.focused(cx)) != Some(button.clone()));
        // The arrows move, and Enter picks "Two"; the menu closes and the button has the focus.
        press(cx, "down");
        press(cx, "down");
        press(cx, "enter");
        assert_eq!(picked.get(), Some(2), "picking an item changes the value");
        assert_eq!(choice.read_with(cx, |choice, _| choice.current()), Some(2));
        assert!(!choice.read_with(cx, |choice, _| choice.is_open()));
        assert_eq!(
            cx.update(|window, cx| window.focused(cx)),
            Some(button.clone())
        );
        // A click opens it again, and Escape closes it and gives the focus back.
        // The window is the drop-down here, so the button sits at its top left.
        cx.simulate_click(
            gpui::point(gpui::px(20.), gpui::px(12.)),
            Default::default(),
        );
        draw(cx);
        assert!(choice.read_with(cx, |choice, _| choice.is_open()));
        press(cx, "escape");
        assert!(!choice.read_with(cx, |choice, _| choice.is_open()));
        assert_eq!(cx.update(|window, cx| window.focused(cx)), Some(button));
    }

    /// A click outside the menu moves the focus to the element that the user clicked, and the menu
    /// closes without taking it back.
    #[gpui::test]
    fn a_dismissal_keeps_the_focus_that_already_moved_to_another_element(
        cx: &mut gpui::TestAppContext,
    ) {
        use gpui::{DismissEvent, Keystroke};
        cx.update(crate::desktop::init);
        let (choice, cx) = cx.add_window_view(|_, _| Choice::new(vec![1, 2], |_, _, _| {}));
        choice.update(cx, |choice, cx| {
            choice.show(
                "Number",
                vec!["One".into(), "Two".into()],
                vec![IconName::Sun, IconName::Moon],
                1,
                cx,
            )
        });
        let draw = |cx: &mut gpui::VisualTestContext| {
            cx.update(|window, cx| window.draw(cx).clear(cx));
        };
        draw(cx);
        cx.update(|window, cx| window.focus_next(cx));
        draw(cx);
        cx.update(|window, cx| {
            window.dispatch_keystroke(Keystroke::parse("down").unwrap(), cx);
        });
        draw(cx);
        assert!(choice.read_with(cx, |choice, _| choice.is_open()));
        // The press that dismisses the menu focuses another element first.
        let other = cx.update(|_, cx| cx.focus_handle());
        cx.update(|window, cx| window.focus(&other, cx));
        let menu = choice
            .read_with(cx, |choice, _| choice.menu.borrow().clone())
            .expect("the open menu");
        menu.update(cx, |_, cx| cx.emit(DismissEvent));
        draw(cx);
        assert!(!choice.read_with(cx, |choice, _| choice.is_open()));
        assert_eq!(cx.update(|window, cx| window.focused(cx)), Some(other));
    }

    /// The trigger is a button that says whether its menu is open, as the disclosure headers do.
    #[gpui::test]
    fn the_trigger_is_a_button_that_announces_whether_its_menu_is_open(
        cx: &mut gpui::TestAppContext,
    ) {
        use gpui::{Role, accesskit::Node, prelude::*};
        cx.update(crate::desktop::init);
        let (choice, cx) = cx.add_window_view(|_, _| Choice::new(vec![1, 2], |_, _, _| {}));
        choice.update(cx, |choice, cx| {
            choice.show(
                "Number",
                vec!["One".into(), "Two".into()],
                vec![IconName::Sun, IconName::Moon],
                1,
                cx,
            )
        });
        for open in [true, false] {
            choice.update_in(cx, |choice, _, cx| {
                choice.open = open;
                let id = gpui::ElementId::from("choice-test");
                let focus = cx.focus_handle();
                let element = choice.trigger(id, focus, cx).into_element();
                assert_eq!(element.a11y_role(), Some(Role::Button));
                let mut node = Node::new(Role::Button);
                element.write_a11y_info(&mut node);
                assert_eq!(node.is_expanded(), Some(open));
                assert!(node.supports_action(gpui::accesskit::Action::Click));
            });
        }
    }
}
