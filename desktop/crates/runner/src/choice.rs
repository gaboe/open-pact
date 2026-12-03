//! A labelled drop-down of a few choices. Both apps use it for the language and the appearance, so
//! the two choices look alike, open like any other select of the apps, and take the keyboard the
//! same way. The label stays on the left; the list opens under the field.

use crate::desktop::pal;
use gpui::{prelude::*, *};
#[cfg(feature = "snapshot")]
use gpui_component::ElementExt;
use gpui_component::{
    Sizable,
    select::{Select, SelectEvent, SelectState},
};
use std::rc::Rc;

type Items = Vec<SharedString>;

/// A drop-down of values of `V`, each shown by a label. `pick` runs with the value that the user
/// picks.
pub struct Choice<V: Copy + PartialEq + 'static> {
    label: SharedString,
    width: Pixels,
    /// The label sits above the field and the field fills the width, as in a narrow menu.
    stacked: bool,
    values: Vec<V>,
    /// The labels and the value that the field shows now. A draw that gives the same ones changes
    /// nothing, so the open list stays as the user left it.
    shown: Option<(Items, V)>,
    select: Entity<SelectState<Items>>,
    #[cfg(feature = "snapshot")]
    bounds: std::rc::Rc<std::cell::Cell<Bounds<Pixels>>>,
    _pick: Subscription,
}

impl<V: Copy + PartialEq + 'static> Choice<V> {
    /// A drop-down of `values`, `width` wide. Call `show` before the first draw to give it the
    /// labels and the current value.
    pub fn new(
        values: Vec<V>,
        width: Pixels,
        pick: impl Fn(V, &mut Window, &mut App) + 'static,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let select = cx.new(|cx| SelectState::new(Items::new(), None, window, cx));
        let pick = Rc::new(pick);
        let subscription = cx.subscribe_in(
            &select,
            window,
            move |this, _, event: &SelectEvent<Items>, window, cx| {
                let SelectEvent::Confirm(Some(label)) = event else {
                    return;
                };
                let Some((labels, current)) = this.shown.as_mut() else {
                    return;
                };
                let Some(value) = labels
                    .iter()
                    .position(|known| known == label)
                    .and_then(|index| this.values.get(index))
                    .copied()
                else {
                    return;
                };
                *current = value;
                pick(value, window, cx);
            },
        );
        Self {
            label: SharedString::default(),
            width,
            stacked: false,
            values,
            shown: None,
            select,
            #[cfg(feature = "snapshot")]
            bounds: Default::default(),
            _pick: subscription,
        }
    }

    /// Puts the label above the field, and lets the field fill the width.
    pub fn stacked(mut self) -> Self {
        self.stacked = true;
        self
    }

    /// Gives the drop-down its label, the label of each value (in the order of `values`), and the
    /// value that is current. It changes the field only when one of them changed.
    pub fn show(
        &mut self,
        label: &'static str,
        labels: Items,
        current: V,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.label = label.into();
        if self
            .shown
            .as_ref()
            .is_some_and(|(known, value)| *known == labels && *value == current)
        {
            return;
        }
        let name = self
            .values
            .iter()
            .position(|value| *value == current)
            .and_then(|index| labels.get(index).cloned());
        let items = labels.clone();
        self.select.update(cx, |state, cx| {
            state.set_items(items, window, cx);
            match &name {
                Some(name) => state.set_selected_value(name, window, cx),
                None => state.set_selected_index(None, window, cx),
            }
        });
        self.shown = Some((labels, current));
    }

    /// The value that the field shows now, once `show` gave it labels.
    pub fn current(&self) -> Option<V> {
        self.shown.as_ref().map(|(_, value)| *value)
    }

    /// Clicks the field, as a snapshot of the open list needs.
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
    fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        #[cfg(feature = "snapshot")]
        let bounds = self.bounds.clone();
        let stacked = self.stacked;
        div()
            .flex()
            .gap_2()
            .when(stacked, |row| row.flex_col().items_stretch().gap_1p5())
            .when(!stacked, |row| row.items_center())
            .child(
                div()
                    .flex_none()
                    .text_size(px(13.))
                    .text_color(rgb(pal().muted))
                    .child(self.label.clone()),
            )
            .child(
                div()
                    .when(stacked, |field| field.w_full())
                    .when(!stacked, |field| field.w(self.width))
                    .flex_none()
                    .h(px(24.))
                    .map(|field| {
                        #[cfg(feature = "snapshot")]
                        let field = field.on_prepaint(move |at, _, _| bounds.set(at));
                        field
                    })
                    .child(
                        Select::new(&self.select)
                            .small()
                            .accessibility_label(self.label.clone()),
                    ),
            )
    }
}

#[cfg(all(test, feature = "snapshot"))]
mod tests {
    use super::{Choice, SelectEvent};
    use gpui::px;
    use std::{cell::Cell, rc::Rc};

    #[gpui::test]
    fn a_pick_runs_with_its_value_and_a_new_draw_keeps_what_the_field_shows(
        cx: &mut gpui::TestAppContext,
    ) {
        cx.update(crate::desktop::init);
        let picked = Rc::new(Cell::new(None));
        let (choice, cx) = cx.add_window_view(|window, cx| {
            let picked = picked.clone();
            Choice::new(
                vec![1, 2, 3],
                px(100.),
                move |value, _, _| picked.set(Some(value)),
                window,
                cx,
            )
        });
        let labels = || vec!["One".into(), "Two".into(), "Three".into()];
        choice.update_in(cx, |choice, window, cx| {
            choice.show("Number", labels(), 1, window, cx)
        });
        assert_eq!(choice.read_with(cx, |choice, _| choice.current()), Some(1));
        // The user picks "Two" in the open list.
        choice.update_in(cx, |choice, _, cx| {
            choice.select.update(cx, |_, cx| {
                cx.emit(SelectEvent::Confirm(Some("Two".into())))
            })
        });
        assert_eq!(picked.get(), Some(2));
        assert_eq!(choice.read_with(cx, |choice, _| choice.current()), Some(2));
        // The app shows the same labels and the new value again, as its next draw does.
        choice.update_in(cx, |choice, window, cx| {
            choice.show("Number", labels(), 2, window, cx)
        });
        assert_eq!(choice.read_with(cx, |choice, _| choice.current()), Some(2));
        // A language switch gives the labels in the other language, and the value stays.
        choice.update_in(cx, |choice, window, cx| {
            choice.show(
                "Číslo",
                vec!["Jedna".into(), "Dva".into(), "Tři".into()],
                2,
                window,
                cx,
            )
        });
        assert_eq!(choice.read_with(cx, |choice, _| choice.current()), Some(2));
        // A label that no value has changes nothing.
        choice.update_in(cx, |choice, _, cx| {
            choice.select.update(cx, |_, cx| {
                cx.emit(SelectEvent::Confirm(Some("Čtyři".into())))
            })
        });
        assert_eq!(picked.get(), Some(2));
    }
}
