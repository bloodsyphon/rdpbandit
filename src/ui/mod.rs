pub mod app_window;
pub mod appearance;

pub mod connection_preparation;
pub mod profile_lifecycle;
pub mod dialogs;
pub mod menu;
pub mod rdp_canvas;
pub mod settings_dialog;
pub mod settings_window;
pub mod state;
pub mod tree_view;

pub use app_window::build_and_run;

#[cfg(test)]
mod gtk_suite {
    /// Realizes real GTK widgets for every opted-in presentation check.
    ///
    /// `gtk4::init` may only run on one thread per process, and libtest gives each
    /// `#[test]` its own thread, so all GTK-backed checks run from this single test
    /// body. Opt in with `RDPBANDIT_GTK_TESTS=1`, which needs a live display.
    #[test]
    fn gtk_presentation_checks() {
        if std::env::var_os("RDPBANDIT_GTK_TESTS").is_none() {
            return;
        }
        gtk4::init().expect("GTK display required for opted-in presentation checks");
        crate::ui::tree_view::presentation_tests::check_display_backed_tree_rows_bind_and_rebind();
        crate::ui::tree_view::presentation_tests::check_rows_carry_drag_and_drop_controllers();
        crate::ui::tree_view::presentation_tests::check_colored_group_boxes_paint_every_row_they_cover();
        crate::ui::tree_view::presentation_tests::check_boxed_server_colors_follow_theme();
        crate::ui::tree_view::presentation_tests::check_guide_columns_sit_under_the_expand_arrows();
        crate::ui::settings_dialog::tests::check_new_server_dialog_keeps_identity_fields_editable_and_accepts_the_dialog_as_is();
        crate::ui::settings_dialog::tests::check_unreadable_saved_password_is_reported_and_preserved();
        crate::ui::app_window::lifecycle_adapter_tests::check_about_action_tracks_close_and_parent_shutdown();
        crate::ui::app_window::lifecycle_adapter_tests::check_production_close_adapter_reconciles_active_and_background_profiles();
        crate::ui::app_window::lifecycle_adapter_tests::check_divider_narrowing_keeps_tree_rows_anchored_left();
        crate::ui::dialogs::tests::check_move_dialog_offers_top_level_and_every_group();
        crate::ui::dialogs::tests::check_pastel_swatch_click_fills_the_color_wheel();
        crate::ui::settings_window::tests::check_settings_switch_and_view_action_stay_in_step();
    }
}

#[cfg(test)]
pub(crate) mod gtk_suite_support {
    use gtk4::prelude::*;

    /// Depth-first search for the first widget matching `predicate`.
    ///
    /// Returns a plain `Widget` so the helper does not need a `StaticType` bound; the few
    /// callers downcast to what they are looking for.
    pub(crate) fn find_widget_where(
        widget: &gtk4::Widget,
        predicate: &mut impl FnMut(&gtk4::Widget) -> bool,
    ) -> Option<gtk4::Widget> {
        if predicate(widget) {
            return Some(widget.clone());
        }
        let mut child = widget.first_child();
        while let Some(node) = child {
            if let Some(found) = find_widget_where(&node, predicate) {
                return Some(found);
            }
            child = node.next_sibling();
        }
        None
    }

    /// The open window with this title, if any.
    pub(crate) fn find_window_titled(title: &str) -> Option<gtk4::Window> {
        gtk4::Window::list_toplevels()
            .into_iter()
            .filter_map(|widget| widget.downcast::<gtk4::Window>().ok())
            .find(|window| window.title().as_deref() == Some(title))
    }

    /// The first switch anywhere inside `widget`.
    pub(crate) fn find_switch(widget: &gtk4::Widget) -> Option<gtk4::Switch> {
        find_widget_where(widget, &mut |w| w.is::<gtk4::Switch>())
            .and_downcast::<gtk4::Switch>()
    }
}
