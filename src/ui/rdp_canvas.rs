use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::{Arc, Once};

use gtk4::gdk;
use gtk4::glib;
use gtk4::prelude::*;
use ironrdp::input::{MousePosition, Operation};

use crate::model::{KeyboardPassthrough, NodeId, normalize_rdp_dimensions};
use crate::rdp::input::{gtk_button_to_rdp, gtk_keycode_to_scancode, scroll_operations};
use crate::rdp::{FrameBuffer, PointerShape, SessionStatus};

static CANVAS_CSS_ONCE: Once = Once::new();

fn ensure_canvas_css() {
    CANVAS_CSS_ONCE.call_once(|| {
        let Some(display) = gdk::Display::default() else {
            return;
        };
        let provider = gtk4::CssProvider::new();
        provider.load_from_string(
            ".rdp-session-container,\n.rdp-session-container viewport,\npicture.rdp-session-picture {\n    background-color: #000000;\n}",
        );
        gtk4::style_context_add_provider_for_display(
            &display,
            &provider,
            gtk4::STYLE_PROVIDER_PRIORITY_APPLICATION,
        );
    });
}

/// Callbacks emitted by the right-side RDP display canvas back to the main window.
pub struct CanvasCallbacks {
    pub on_input: Box<dyn Fn(NodeId, Vec<Operation>)>,
    pub on_pane_resized: Box<dyn Fn(NodeId, u16, u16)>,
    pub on_connect_requested: Box<dyn Fn(NodeId)>,
    pub on_cancel_requested: Box<dyn Fn(NodeId)>,
}

/// Right-side display container rendering active RDP sessions, status states,
/// input events, and automatic debounced dynamic pane resizing.
#[derive(Clone)]
pub struct RdpCanvas {
    stack: gtk4::Stack,
    picture: gtk4::Picture,
    scrolled: gtk4::ScrolledWindow,
    empty_title: gtk4::Label,
    empty_subtitle: gtk4::Label,
    connect_btn: gtk4::Button,
    connecting_label: gtk4::Label,
    error_label: gtk4::Label,
    pane_size: Rc<Cell<(u16, u16)>>,
    fb_size: Rc<Cell<(u16, u16)>>,
    displayed_server: Rc<Cell<Option<NodeId>>>,
    passthrough: Rc<Cell<KeyboardPassthrough>>,
    session_active: Rc<Cell<bool>>,
    callbacks: Rc<RefCell<Option<Rc<CanvasCallbacks>>>>,
}

/// Wrapper returning the top-level widget (Overlay containing Stack + resize probe).
#[derive(Clone)]
pub struct RdpPaneWidget {
    pub overlay: gtk4::Overlay,
    pub canvas: RdpCanvas,
}

impl RdpPaneWidget {
    #[must_use]
    pub fn new() -> Self {
        ensure_canvas_css();
        let stack = gtk4::Stack::new();
        stack.set_hexpand(true);
        stack.set_vexpand(true);

        // 1. Empty / Disconnected page
        let empty_box = gtk4::Box::new(gtk4::Orientation::Vertical, 10);
        empty_box.set_valign(gtk4::Align::Center);
        empty_box.set_halign(gtk4::Align::Center);
        let empty_icon = gtk4::Image::from_icon_name("computer-symbolic");
        empty_icon.set_pixel_size(64);
        empty_icon.add_css_class("dim-label");
        let empty_title = gtk4::Label::new(Some("No Server Selected"));
        empty_title.add_css_class("title-2");
        let empty_subtitle = gtk4::Label::new(Some(
            "Open or create a profile on the left, then double-click a server to connect.",
        ));
        empty_subtitle.add_css_class("dim-label");
        let connect_btn = gtk4::Button::with_label("Connect");
        connect_btn.add_css_class("suggested-action");
        connect_btn.set_halign(gtk4::Align::Center);
        connect_btn.set_visible(false);
        empty_box.append(&empty_icon);
        empty_box.append(&empty_title);
        empty_box.append(&empty_subtitle);
        empty_box.append(&connect_btn);
        stack.add_named(&empty_box, Some("empty"));

        // 2. Connecting page
        let conn_box = gtk4::Box::new(gtk4::Orientation::Vertical, 12);
        conn_box.set_valign(gtk4::Align::Center);
        conn_box.set_halign(gtk4::Align::Center);
        let spinner = gtk4::Spinner::new();
        spinner.set_spinning(true);
        spinner.set_size_request(36, 36);
        let connecting_label = gtk4::Label::new(Some("Connecting..."));
        connecting_label.add_css_class("title-3");
        let cancel_btn = gtk4::Button::with_label("Cancel");
        cancel_btn.set_halign(gtk4::Align::Center);
        conn_box.append(&spinner);
        conn_box.append(&connecting_label);
        conn_box.append(&cancel_btn);
        stack.add_named(&conn_box, Some("connecting"));

        // 3. Error page
        let err_box = gtk4::Box::new(gtk4::Orientation::Vertical, 10);
        err_box.set_valign(gtk4::Align::Center);
        err_box.set_halign(gtk4::Align::Center);
        let err_icon = gtk4::Image::from_icon_name("dialog-error-symbolic");
        err_icon.set_pixel_size(48);
        let err_title = gtk4::Label::new(Some("Connection Failed"));
        err_title.add_css_class("title-3");
        let error_label = gtk4::Label::new(None);
        error_label.set_wrap(true);
        error_label.set_max_width_chars(64);
        error_label.set_selectable(true);
        let retry_btn = gtk4::Button::with_label("Retry Connection");
        retry_btn.add_css_class("suggested-action");
        retry_btn.set_halign(gtk4::Align::Center);
        err_box.append(&err_icon);
        err_box.append(&err_title);
        err_box.append(&error_label);
        err_box.append(&retry_btn);
        stack.add_named(&err_box, Some("error"));

        // 4. Session display page
        let picture = gtk4::Picture::new();
        picture.set_can_shrink(true);
        picture.set_content_fit(gtk4::ContentFit::Contain);
        picture.add_css_class("rdp-session-picture");
        picture.set_hexpand(true);
        picture.set_vexpand(true);
        picture.set_focusable(true);
        picture.set_can_focus(true);

        let scrolled = gtk4::ScrolledWindow::builder()
            .hexpand(true)
            .vexpand(true)
            .hscrollbar_policy(gtk4::PolicyType::Never)
            .vscrollbar_policy(gtk4::PolicyType::Never)
            .child(&picture)
            .build();
        scrolled.add_css_class("rdp-session-container");
        stack.add_named(&scrolled, Some("session"));
        stack.set_visible_child_name("empty");

        let overlay = gtk4::Overlay::new();
        overlay.set_hexpand(true);
        overlay.set_vexpand(true);
        overlay.set_child(Some(&stack));
        let resize_probe = gtk4::DrawingArea::new();
        resize_probe.set_can_target(false);
        resize_probe.set_hexpand(true);
        resize_probe.set_vexpand(true);
        overlay.add_overlay(&resize_probe);

        let pane_size = Rc::new(Cell::new((1024_u16, 768_u16)));
        let fb_size = Rc::new(Cell::new((1024_u16, 768_u16)));
        let displayed_server = Rc::new(Cell::new(None));
        let passthrough = Rc::new(Cell::new(KeyboardPassthrough::RemoteWhenFocused));
        let session_active = Rc::new(Cell::new(false));
        let resize_timer: Rc<RefCell<Option<glib::SourceId>>> = Rc::new(RefCell::new(None));
        let callbacks: Rc<RefCell<Option<Rc<CanvasCallbacks>>>> = Rc::new(RefCell::new(None));

        {
            let pane_size = Rc::clone(&pane_size);
            let displayed_server = Rc::clone(&displayed_server);
            let session_active = Rc::clone(&session_active);
            let resize_timer = Rc::clone(&resize_timer);
            let callbacks = Rc::clone(&callbacks);
            resize_probe.connect_resize(move |_, w, h| {
                if w < 200 || h < 200 {
                    return;
                }
                // Normalize once here so odd-width drags and min/max clamping do not produce
                // redundant Display Control requests for sizes the protocol would round anyway.
                let (uw, uh) = normalize_rdp_dimensions(w.min(8192) as u16, h.min(8192) as u16);
                let prev = pane_size.replace((uw, uh));
                if prev == (uw, uh) || !session_active.get() {
                    return;
                }
                if let Some(old_id) = resize_timer.borrow_mut().take() {
                    old_id.remove();
                }
                let displayed_server = Rc::clone(&displayed_server);
                let callbacks = Rc::clone(&callbacks);
                let resize_timer_inner = Rc::clone(&resize_timer);
                let source_id = glib::timeout_add_local_once(
                    std::time::Duration::from_millis(250),
                    move || {
                        *resize_timer_inner.borrow_mut() = None;
                        if let Some(sid) = displayed_server.get()
                            && let Some(cb) = callbacks.borrow().as_ref()
                        {
                            (cb.on_pane_resized)(sid, uw, uh);
                        }
                    },
                );
                *resize_timer.borrow_mut() = Some(source_id);
            });
        }

        {
            let displayed_server = Rc::clone(&displayed_server);
            let callbacks = Rc::clone(&callbacks);
            connect_btn.connect_clicked(move |_| {
                if let Some(sid) = displayed_server.get()
                    && let Some(cb) = callbacks.borrow().as_ref()
                {
                    (cb.on_connect_requested)(sid);
                }
            });
        }
        {
            let displayed_server = Rc::clone(&displayed_server);
            let callbacks = Rc::clone(&callbacks);
            retry_btn.connect_clicked(move |_| {
                if let Some(sid) = displayed_server.get()
                    && let Some(cb) = callbacks.borrow().as_ref()
                {
                    (cb.on_connect_requested)(sid);
                }
            });
        }
        {
            let displayed_server = Rc::clone(&displayed_server);
            let callbacks = Rc::clone(&callbacks);
            cancel_btn.connect_clicked(move |_| {
                if let Some(sid) = displayed_server.get()
                    && let Some(cb) = callbacks.borrow().as_ref()
                {
                    (cb.on_cancel_requested)(sid);
                }
            });
        }

        attach_input_controllers(
            &picture,
            Rc::clone(&fb_size),
            Rc::clone(&displayed_server),
            Rc::clone(&session_active),
            Rc::clone(&passthrough),
            Rc::clone(&callbacks),
        );

        let canvas = RdpCanvas {
            stack,
            picture,
            scrolled,
            empty_title,
            empty_subtitle,
            connect_btn,
            connecting_label,
            error_label,
            pane_size,
            fb_size,
            displayed_server,
            passthrough,
            session_active,
            callbacks,
        };

        Self { overlay, canvas }
    }
}

impl RdpCanvas {
    #[cfg(test)]
    pub(crate) fn visible_page_name(&self) -> Option<glib::GString> {
        self.stack.visible_child_name()
    }

    pub fn set_callbacks(&self, cb: CanvasCallbacks) {
        *self.callbacks.borrow_mut() = Some(Rc::new(cb));
    }

    /// Current pixel size allocated to the right-side RDP display pane.
    #[must_use]
    pub fn current_pane_size(&self) -> (u16, u16) {
        let w = self.stack.width();
        let h = self.stack.height();
        if w >= 200 && h >= 200 {
            normalize_rdp_dimensions(w.min(8192) as u16, h.min(8192) as u16)
        } else {
            self.pane_size.get()
        }
    }

    pub fn show_empty(&self, server_info: Option<(NodeId, &str, &str)>) {
        self.session_active.set(false);
        self.picture.set_paintable(Option::<&gdk::Paintable>::None);
        match server_info {
            Some((id, name, host)) => {
                self.displayed_server.set(Some(id));
                self.empty_title.set_text(name);
                self.empty_subtitle
                    .set_text(&format!("{host} — Disconnected. Double-click or press Connect."));
                self.connect_btn.set_visible(true);
            }
            None => {
                self.displayed_server.set(None);
                self.empty_title.set_text("No Server Selected");
                self.empty_subtitle.set_text(
                    "Open or create a profile on the left, then double-click a server to connect.",
                );
                self.connect_btn.set_visible(false);
            }
        }
        self.stack.set_visible_child_name("empty");
    }

    pub fn show_server_state(
        &self,
        server_id: NodeId,
        display_name: &str,
        host: &str,
        status: &SessionStatus,
        frame: Option<Arc<FrameBuffer>>,
        passthrough: KeyboardPassthrough,
        pointer: PointerShape,
    ) {
        self.displayed_server.set(Some(server_id));
        self.passthrough.set(passthrough);
        match status {
            SessionStatus::Disconnected => {
                self.show_empty(Some((server_id, display_name, host)));
            }
            SessionStatus::Connecting => {
                self.session_active.set(false);
                self.connecting_label
                    .set_text(&format!("Connecting to {display_name} ({host})..."));
                self.stack.set_visible_child_name("connecting");
            }
            SessionStatus::Error(err) => {
                self.session_active.set(false);
                self.error_label.set_text(err);
                self.stack.set_visible_child_name("error");
            }
            SessionStatus::Connected { .. } => {
                self.session_active.set(true);
                self.configure_scaling();
                if let Some(fb) = frame {
                    self.update_frame(&fb);
                }
                self.apply_pointer_shape(pointer);
                self.stack.set_visible_child_name("session");
            }
        }
    }

    pub fn configure_scaling(&self) {
        self.picture.set_can_shrink(true);
        self.picture.set_content_fit(gtk4::ContentFit::Contain);
        self.picture.set_size_request(-1, -1);
        let _ = &self.scrolled;
    }

    pub fn update_frame(&self, fb: &FrameBuffer) {
        self.fb_size.set((fb.width, fb.height));
        let bytes = glib::Bytes::from(&fb.rgba);
        let texture = gdk::MemoryTexture::new(
            i32::from(fb.width),
            i32::from(fb.height),
            gdk::MemoryFormat::R8g8b8a8,
            &bytes,
            usize::from(fb.width) * 4,
        );
        self.picture.set_paintable(Some(&texture));
    }

    pub fn apply_pointer_shape(&self, shape: PointerShape) {
        let cursor = match shape {
            PointerShape::Default => gdk::Cursor::from_name("default", None),
            PointerShape::Hidden => gdk::Cursor::from_name("none", None),
        };
        self.picture.set_cursor(cursor.as_ref());
    }

    pub fn focus_display(&self) {
        self.picture.grab_focus();
    }
}

fn map_coords_contain(
    widget_w: f64,
    widget_h: f64,
    fb_w: u16,
    fb_h: u16,
    x: f64,
    y: f64,
) -> MousePosition {
    let ww = widget_w.max(1.0);
    let wh = widget_h.max(1.0);
    let fw = f64::from(fb_w.max(1));
    let fh = f64::from(fb_h.max(1));
    let scale = (ww / fw).min(wh / fh);
    let draw_w = (fw * scale).max(1.0);
    let draw_h = (fh * scale).max(1.0);
    let off_x = (ww - draw_w) * 0.5;
    let off_y = (wh - draw_h) * 0.5;
    let local_x = (x - off_x).clamp(0.0, draw_w);
    let local_y = (y - off_y).clamp(0.0, draw_h);
    let rx = ((local_x / draw_w) * f64::from(fb_w))
        .floor()
        .clamp(0.0, f64::from(fb_w.saturating_sub(1))) as u16;
    let ry = ((local_y / draw_h) * f64::from(fb_h))
        .floor()
        .clamp(0.0, f64::from(fb_h.saturating_sub(1))) as u16;
    MousePosition { x: rx, y: ry }
}

fn map_coords(picture: &gtk4::Picture, fb_size: (u16, u16), x: f64, y: f64) -> MousePosition {
    map_coords_contain(
        f64::from(picture.width().max(1)),
        f64::from(picture.height().max(1)),
        fb_size.0,
        fb_size.1,
        x,
        y,
    )
}

fn attach_input_controllers(
    picture: &gtk4::Picture,
    fb_size: Rc<Cell<(u16, u16)>>,
    displayed_server: Rc<Cell<Option<NodeId>>>,
    session_active: Rc<Cell<bool>>,
    passthrough: Rc<Cell<KeyboardPassthrough>>,
    callbacks: Rc<RefCell<Option<Rc<CanvasCallbacks>>>>,
) {
    // Mouse motion
    {
        let pic = picture.clone();
        let fb_size = Rc::clone(&fb_size);
        let displayed_server = Rc::clone(&displayed_server);
        let session_active = Rc::clone(&session_active);
        let callbacks = Rc::clone(&callbacks);
        let motion = gtk4::EventControllerMotion::new();
        motion.connect_motion(move |_, x, y| {
            if !session_active.get() {
                return;
            }
            if let Some(sid) = displayed_server.get()
                && let Some(cb) = callbacks.borrow().as_ref()
            {
                let pos = map_coords(&pic, fb_size.get(), x, y);
                (cb.on_input)(sid, vec![Operation::MouseMove(pos)]);
            }
        });
        picture.add_controller(motion);
    }

    // Mouse buttons
    {
        let pic = picture.clone();
        let fb_size = Rc::clone(&fb_size);
        let displayed_server = Rc::clone(&displayed_server);
        let session_active = Rc::clone(&session_active);
        let callbacks = Rc::clone(&callbacks);
        let click = gtk4::GestureClick::new();
        click.set_button(0);

        let pic_p = pic.clone();
        let fb_p = Rc::clone(&fb_size);
        let ds_p = Rc::clone(&displayed_server);
        let sa_p = Rc::clone(&session_active);
        let cb_p = Rc::clone(&callbacks);
        click.connect_pressed(move |g, _n, x, y| {
            pic_p.grab_focus();
            if !sa_p.get() {
                return;
            }
            let btn = g.current_button();
            if let Some(sid) = ds_p.get()
                && let Some(mouse_btn) = gtk_button_to_rdp(btn)
                && let Some(cb) = cb_p.borrow().as_ref()
            {
                let pos = map_coords(&pic_p, fb_p.get(), x, y);
                (cb.on_input)(
                    sid,
                    vec![
                        Operation::MouseMove(pos),
                        Operation::MouseButtonPressed(mouse_btn),
                    ],
                );
            }
        });

        click.connect_released(move |g, _n, x, y| {
            if !session_active.get() {
                return;
            }
            let btn = g.current_button();
            if let Some(sid) = displayed_server.get()
                && let Some(mouse_btn) = gtk_button_to_rdp(btn)
                && let Some(cb) = callbacks.borrow().as_ref()
            {
                let pos = map_coords(&pic, fb_size.get(), x, y);
                (cb.on_input)(
                    sid,
                    vec![
                        Operation::MouseMove(pos),
                        Operation::MouseButtonReleased(mouse_btn),
                    ],
                );
            }
        });
        picture.add_controller(click);
    }

    // Mouse scroll
    {
        let displayed_server = Rc::clone(&displayed_server);
        let session_active = Rc::clone(&session_active);
        let callbacks = Rc::clone(&callbacks);
        let scroll = gtk4::EventControllerScroll::new(gtk4::EventControllerScrollFlags::BOTH_AXES);
        scroll.connect_scroll(move |_, dx, dy| {
            if !session_active.get() {
                return glib::Propagation::Proceed;
            }
            if let Some(sid) = displayed_server.get()
                && let Some(cb) = callbacks.borrow().as_ref()
            {
                let ops = scroll_operations(dx, dy);
                if !ops.is_empty() {
                    (cb.on_input)(sid, ops);
                }
            }
            glib::Propagation::Stop
        });
        picture.add_controller(scroll);
    }

    // Keyboard press/release
    {
        let key_ctrl = gtk4::EventControllerKey::new();
        key_ctrl.set_propagation_phase(gtk4::PropagationPhase::Capture);

        let ds_p = Rc::clone(&displayed_server);
        let sa_p = Rc::clone(&session_active);
        let cb_p = Rc::clone(&callbacks);
        key_ctrl.connect_key_pressed(move |_, keyval, keycode, _state| {
            if !sa_p.get() {
                return glib::Propagation::Proceed;
            }
            if let Some(sid) = ds_p.get()
                && let Some(cb) = cb_p.borrow().as_ref()
            {
                if let Some(sc) = gtk_keycode_to_scancode(keycode) {
                    (cb.on_input)(sid, vec![Operation::KeyPressed(sc)]);
                } else if let Some(ch) = keyval.to_unicode() {
                    (cb.on_input)(sid, vec![Operation::UnicodeKeyPressed(ch)]);
                }
            }
            glib::Propagation::Stop
        });

        let ds_r = Rc::clone(&displayed_server);
        let sa_r = Rc::clone(&session_active);
        let cb_r = Rc::clone(&callbacks);
        key_ctrl.connect_key_released(move |_, keyval, keycode, _state| {
            if !sa_r.get() {
                return;
            }
            if let Some(sid) = ds_r.get()
                && let Some(cb) = cb_r.borrow().as_ref()
            {
                if let Some(sc) = gtk_keycode_to_scancode(keycode) {
                    (cb.on_input)(sid, vec![Operation::KeyReleased(sc)]);
                } else if let Some(ch) = keyval.to_unicode() {
                    (cb.on_input)(sid, vec![Operation::UnicodeKeyReleased(ch)]);
                }
            }
        });
        picture.add_controller(key_ctrl);
    }

    // Focus tracking for system shortcut passthrough inhibition (Alt+Tab / Super)
    {
        let focus = gtk4::EventControllerFocus::new();
        let pic_enter = picture.clone();
        let sa_enter = Rc::clone(&session_active);
        let pt_enter = Rc::clone(&passthrough);
        focus.connect_enter(move |_| {
            if sa_enter.get()
                && !matches!(pt_enter.get(), KeyboardPassthrough::Local)
                && let Some(toplevel) = pic_enter
                    .root()
                    .and_downcast::<gtk4::Window>()
                    .and_then(|w| w.surface())
                    .and_downcast::<gdk::Toplevel>()
            {
                toplevel.inhibit_system_shortcuts(None::<&gdk::Event>);
            }
        });

        let pic_leave = picture.clone();
        focus.connect_leave(move |_| {
            if let Some(toplevel) = pic_leave
                .root()
                .and_downcast::<gtk4::Window>()
                .and_then(|w| w.surface())
                .and_downcast::<gdk::Toplevel>()
            {
                toplevel.restore_system_shortcuts();
            }
        });
        picture.add_controller(focus);
    }
}

#[cfg(test)]
mod tests {
    use super::map_coords_contain;

    #[test]
    fn maps_1_to_1_and_clamps_margins() {
        let p0 = map_coords_contain(800.0, 600.0, 800, 600, 0.0, 0.0);
        assert_eq!((p0.x, p0.y), (0, 0));
        let mid = map_coords_contain(800.0, 600.0, 800, 600, 400.0, 300.0);
        assert_eq!((mid.x, mid.y), (400, 300));
        let max = map_coords_contain(800.0, 600.0, 800, 600, 999.0, 999.0);
        assert_eq!((max.x, max.y), (799, 599));
    }

    #[test]
    fn maps_pillarboxed_coordinates_accounting_for_black_bars() {
        // 800x600 framebuffer inside 1920x1080 pane -> scale 1.8 -> 1440x1080, off_x = 240, off_y = 0
        let left_bar = map_coords_contain(1920.0, 1080.0, 800, 600, 100.0, 540.0);
        assert_eq!((left_bar.x, left_bar.y), (0, 300));
        let center = map_coords_contain(1920.0, 1080.0, 800, 600, 960.0, 540.0);
        assert_eq!((center.x, center.y), (400, 300));
        let right_bar = map_coords_contain(1920.0, 1080.0, 800, 600, 1800.0, 540.0);
        assert_eq!((right_bar.x, right_bar.y), (799, 300));
    }

    #[test]
    fn maps_letterboxed_coordinates_accounting_for_black_bars() {
        // 1600x900 framebuffer inside 800x600 pane -> scale 0.5 -> 800x450, off_x = 0, off_y = 75
        let top_bar = map_coords_contain(800.0, 600.0, 1600, 900, 400.0, 20.0);
        assert_eq!((top_bar.x, top_bar.y), (800, 0));
        let center = map_coords_contain(800.0, 600.0, 1600, 900, 400.0, 300.0);
        assert_eq!((center.x, center.y), (800, 450));
        let bottom_bar = map_coords_contain(800.0, 600.0, 1600, 900, 400.0, 590.0);
        assert_eq!((bottom_bar.x, bottom_bar.y), (800, 899));
    }
}
