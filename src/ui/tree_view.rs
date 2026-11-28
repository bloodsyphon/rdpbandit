use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::Once;

use gtk4::gdk;
use gtk4::gio;
use gtk4::glib;
use gtk4::prelude::*;
use gtk4::subclass::prelude::*;
use uuid::Uuid;

static CTX_MENU_CSS_ONCE: Once = Once::new();

fn ensure_row_css() {
    ROW_CSS_ONCE.call_once(|| {
        let Some(display) = gdk::Display::default() else {
            return;
        };
        let provider = gtk4::CssProvider::new();
        provider.load_from_string(
            "label.status-dot {
    color: @success_color;
    font-size: 7px;
    margin: 0 1px 0 0;
    padding: 0;
}",
        );
        gtk4::style_context_add_provider_for_display(
            &display,
            &provider,
            gtk4::STYLE_PROVIDER_PRIORITY_APPLICATION,
        );
    });
}

static ROW_CSS_ONCE: Once = Once::new();

fn ensure_context_menu_css() {
    CTX_MENU_CSS_ONCE.call_once(|| {
        let Some(display) = gdk::Display::default() else {
            return;
        };
        let provider = gtk4::CssProvider::new();
        provider.load_from_string(
            "popover.rdp-context-menu contents { padding: 4px; }
popover.rdp-context-menu box.rdp-ctx-list { min-width: 190px; }
popover.rdp-context-menu button.rdp-ctx-item {
    min-height: 28px;
    padding: 4px 12px;
    border-radius: 4px;
    border: 1px solid transparent;
    font-weight: normal;
}
popover.rdp-context-menu button.rdp-ctx-item:hover {
    background-color: alpha(@theme_selected_bg_color, 0.22);
    border: 1px solid alpha(@theme_selected_bg_color, 0.65);
}
popover.rdp-context-menu separator {
    margin: 3px 4px;
}",
        );
        gtk4::style_context_add_provider_for_display(
            &display,
            &provider,
            gtk4::STYLE_PROVIDER_PRIORITY_APPLICATION,
        );
    });
}

use crate::crypto::OpenProfile;
use crate::model::{GroupNode, NodeId, NodeKind};
use crate::rdp::{SessionManager, SessionStatus};

/// Snapshot of a single node displayed in the left tree view.
#[derive(Debug, Clone)]
pub struct TreeNodeData {
    pub profile_id: Uuid,
    pub node_id: NodeId,
    pub kind: NodeKind,
    pub label: String,
    pub icon_name: String,
    pub status_text: String,
    pub connected: bool,
    pub dirty: bool,
}

fn row_texts(data: &TreeNodeData) -> (String, String) {
    match data.kind {
        NodeKind::Profile => {
            let dirty = if data.dirty { " *" } else { "" };
            (format!("{}{dirty}", data.label), format!("({})", data.status_text))
        }
        // A connected Server is marked by the green status dot, not by text.
        NodeKind::Server if data.connected => (data.label.clone(), String::new()),
        _ => (data.label.clone(), data.status_text.clone()),
    }
}

fn bind_row_widgets(
    dot: &gtk4::Label,
    label: &gtk4::Label,
    status: &gtk4::Label,
    icon: &gtk4::Image,
    data: Option<TreeNodeData>,
) {
    label.remove_css_class("heading");
    status.remove_css_class("success");
    status.remove_css_class("dim-label");
    icon.remove_css_class("success");

    if let Some(data) = data {
        icon.set_icon_name(Some(&data.icon_name));
        let (display_text, status_text) = row_texts(&data);
        label.set_text(&display_text);
        status.set_text(&status_text);
        if data.kind == NodeKind::Profile {
            label.add_css_class("heading");
        }
        // The dot slot is always present so every row keeps the same icon column.
        dot.set_opacity(if data.kind == NodeKind::Server && data.connected {
            1.0
        } else {
            0.0
        });
        if !status_text.is_empty() {
            status.add_css_class("dim-label");
        }
    } else {
        label.set_text("");
        status.set_text("");
        icon.clear();
        dot.set_opacity(0.0);
    }
}

mod imp {
    use super::*;

    #[derive(Default)]
    pub struct TreeNodeObjectImp {
        pub data: RefCell<Option<TreeNodeData>>,
        pub children: RefCell<Option<gio::ListStore>>,
    }

    #[glib::object_subclass]
    impl ObjectSubclass for TreeNodeObjectImp {
        const NAME: &'static str = "RdpBanditTreeNodeObject";
        type Type = super::TreeNodeObject;
    }

    impl ObjectImpl for TreeNodeObjectImp {}
}

glib::wrapper! {
    pub struct TreeNodeObject(ObjectSubclass<imp::TreeNodeObjectImp>);
}

impl TreeNodeObject {
    #[must_use]
    pub fn new(data: TreeNodeData, children: Option<gio::ListStore>) -> Self {
        let obj: Self = glib::Object::new();
        *obj.imp().data.borrow_mut() = Some(data);
        *obj.imp().children.borrow_mut() = children;
        obj
    }

    #[must_use]
    pub fn data(&self) -> Option<TreeNodeData> {
        self.imp().data.borrow().clone()
    }

    #[must_use]
    pub fn children_model(&self) -> Option<gio::ListModel> {
        self.imp()
            .children
            .borrow()
            .as_ref()
            .map(|s| s.clone().upcast::<gio::ListModel>())
    }
}

/// Callback hooks emitted by user interactions in the tree view.
pub struct TreeCallbacks {
    pub on_select: Box<dyn Fn(TreeNodeData)>,
    pub on_activate_server: Box<dyn Fn(TreeNodeData)>,
    pub on_context_action: Box<dyn Fn(TreeContextAction, TreeNodeData)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TreeContextAction {
    Connect,
    Disconnect,
    Reconnect,
    SendCtrlAltDel,
    ConnectAll,
    DisconnectAll,
    AddGroup,
    AddServer,
    SaveProfile,
    SaveProfileAs,
    ChangeProtection,
    CloseProfile,
    DeleteNode,
    Properties,
}

/// Collapsible Profile -> Group -> Server tree view using GTK4 `TreeListModel` + `ListView`.
#[derive(Clone)]
pub struct ServerTreeView {
    root_store: gio::ListStore,
    selection: gtk4::SingleSelection,
    list_view: gtk4::ListView,
    callbacks: Rc<RefCell<Option<Rc<TreeCallbacks>>>>,
    active_popover: Rc<RefCell<Option<gtk4::Popover>>>,
    refreshing: Rc<Cell<bool>>,
}

impl ServerTreeView {
    #[must_use]
    pub fn new() -> Self {
        ensure_context_menu_css();
        ensure_row_css();
        let root_store = gio::ListStore::new::<TreeNodeObject>();
        let tree_model = gtk4::TreeListModel::new(root_store.clone(), false, true, |item| {
            item.downcast_ref::<TreeNodeObject>()
                .and_then(TreeNodeObject::children_model)
        });
        let selection = gtk4::SingleSelection::new(Some(tree_model));
        selection.set_autoselect(false);
        selection.set_can_unselect(true);

        let callbacks: Rc<RefCell<Option<Rc<TreeCallbacks>>>> = Rc::new(RefCell::new(None));
        let active_popover: Rc<RefCell<Option<gtk4::Popover>>> = Rc::new(RefCell::new(None));
        let factory = gtk4::SignalListItemFactory::new();

        factory.connect_setup({
            let callbacks = Rc::clone(&callbacks);
            let selection = selection.clone();
            let active_popover = Rc::clone(&active_popover);
            move |_, obj| {
                let Some(list_item) = obj.downcast_ref::<gtk4::ListItem>() else {
                    return;
                };
                let expander = gtk4::TreeExpander::new();
                let hbox = gtk4::Box::new(gtk4::Orientation::Horizontal, 6);
                hbox.set_margin_top(2);
                hbox.set_margin_bottom(2);
                let dot = gtk4::Label::new(Some("●"));
                dot.add_css_class("status-dot");
                dot.set_valign(gtk4::Align::Center);
                dot.set_opacity(0.0);
                let icon = gtk4::Image::new();
                let label = gtk4::Label::new(None);
                label.set_xalign(0.0);
                label.set_ellipsize(gtk4::pango::EllipsizeMode::End);
                let status = gtk4::Label::new(None);
                status.add_css_class("caption");
                let spacer = gtk4::Box::new(gtk4::Orientation::Horizontal, 0);
                spacer.set_hexpand(true);

                hbox.append(&dot);
                hbox.append(&icon);
                hbox.append(&label);
                hbox.append(&status);
                hbox.append(&spacer);
                expander.set_child(Some(&hbox));
                list_item.set_child(Some(&expander));

                // Right-click context menu on this row
                let gesture = gtk4::GestureClick::new();
                gesture.set_button(3);
                let item_weak = list_item.downgrade();
                let callbacks_rc = Rc::clone(&callbacks);
                let sel_rc = selection.clone();
                let active_popover_rc = Rc::clone(&active_popover);
                let expander_anchor = expander.clone();
                gesture.connect_pressed(move |g, _n_press, x, y| {
                    let Some(li) = item_weak.upgrade() else {
                        return;
                    };
                    let pos = li.position();
                    if pos != gtk4::INVALID_LIST_POSITION {
                        sel_rc.set_selected(pos);
                    }
                    let Some(row) = li.item().and_downcast::<gtk4::TreeListRow>() else {
                        return;
                    };
                    let Some(node_obj) = row.item().and_downcast::<TreeNodeObject>() else {
                        return;
                    };
                    let Some(data) = node_obj.data() else {
                        return;
                    };
                    g.set_state(gtk4::EventSequenceState::Claimed);
                    let cb = callbacks_rc.borrow().as_ref().cloned();
                    if let Some(cb) = cb {
                        show_context_popover(&expander_anchor, x, y, data, cb, &active_popover_rc);
                    }
                });
                expander.add_controller(gesture);
            }
        });

        factory.connect_bind(|_, obj| {
            let Some(list_item) = obj.downcast_ref::<gtk4::ListItem>() else {
                return;
            };
            let Some(expander) = list_item.child().and_downcast::<gtk4::TreeExpander>() else {
                return;
            };
            let row = list_item.item().and_downcast::<gtk4::TreeListRow>();
            expander.set_list_row(row.as_ref());

            let Some(hbox) = expander.child().and_downcast::<gtk4::Box>() else {
                return;
            };
            let Some(dot) = hbox.first_child().and_downcast::<gtk4::Label>() else {
                return;
            };
            let Some(icon) = dot.next_sibling().and_downcast::<gtk4::Image>() else {
                return;
            };
            let Some(label) = icon.next_sibling().and_downcast::<gtk4::Label>() else {
                return;
            };
            let Some(status) = label.next_sibling().and_downcast::<gtk4::Label>() else {
                return;
            };

            let data = row
                .and_then(|r| r.item())
                .and_downcast::<TreeNodeObject>()
                .and_then(|n| n.data());
            bind_row_widgets(&dot, &label, &status, &icon, data);
        });

        factory.connect_unbind(|_, obj| {
            if let Some(list_item) = obj.downcast_ref::<gtk4::ListItem>()
                && let Some(expander) = list_item.child().and_downcast::<gtk4::TreeExpander>()
            {
                expander.set_list_row(None::<&gtk4::TreeListRow>);
            }
        });

        let list_view = gtk4::ListView::new(Some(selection.clone()), Some(factory));
        list_view.set_single_click_activate(false);

        Self {
            root_store,
            selection,
            list_view,
            callbacks,
            active_popover,
            refreshing: Rc::new(Cell::new(false)),
        }
    }

    #[must_use]
    pub fn widget(&self) -> &gtk4::ListView {
        &self.list_view
    }

    pub fn set_callbacks(&self, cb: TreeCallbacks) {
        let cb = Rc::new(cb);
        *self.callbacks.borrow_mut() = Some(Rc::clone(&cb));

        let cb_sel = Rc::clone(&cb);
        let refreshing_sel = Rc::clone(&self.refreshing);
        self.selection.connect_selection_changed(move |sel, _, _| {
            if refreshing_sel.get() {
                return;
            }
            if let Some(row) = sel.selected_item().and_downcast::<gtk4::TreeListRow>()
                && let Some(node) = row.item().and_downcast::<TreeNodeObject>()
                && let Some(data) = node.data()
            {
                (cb_sel.on_select)(data);
            }
        });

        let cb_act = Rc::clone(&cb);
        let sel_act = self.selection.clone();
        self.list_view.connect_activate(move |_, pos| {
            if let Some(row) = sel_act.item(pos).and_downcast::<gtk4::TreeListRow>()
                && let Some(node) = row.item().and_downcast::<TreeNodeObject>()
                && let Some(data) = node.data()
                && data.kind == NodeKind::Server
            {
                (cb_act.on_activate_server)(data);
            }
        });
    }

    #[cfg(test)]
    pub(crate) fn profile_count(&self) -> u32 {
        self.root_store.n_items()
    }

    /// Rebuild the GTK tree model from all open profiles and current session statuses.
    pub fn refresh(
        &self,
        profiles: &[OpenProfile],
        session_mgr: &SessionManager,
        preserve_selected: Option<NodeId>,
    ) {
        if let Some(pop) = self.active_popover.borrow_mut().take() {
            pop.popdown();
        }
        self.refreshing.set(true);
        self.root_store.remove_all();
        for profile in profiles {
            let children = gio::ListStore::new::<TreeNodeObject>();
            for grp in &profile.payload.groups {
                children.append(&build_group_node(profile.profile_id, grp, session_mgr));
            }
            for srv in &profile.payload.servers {
                children.append(&build_server_node(profile.profile_id, srv, session_mgr));
            }
            let root = TreeNodeObject::new(
                TreeNodeData {
                    profile_id: profile.profile_id,
                    node_id: profile.profile_id,
                    kind: NodeKind::Profile,
                    label: profile.payload.name.clone(),
                    icon_name: "drive-harddisk-symbolic".to_owned(),
                    status_text: if profile.protection.requires_password() {
                        "Encrypted".to_owned()
                    } else {
                        "Unprotected".to_owned()
                    },
                    connected: false,
                    dirty: profile.dirty,
                },
                Some(children),
            );
            self.root_store.append(&root);
        }

        if let Some(target_id) = preserve_selected {
            let model = self.selection.model();
            if let Some(model) = model {
                for idx in 0..model.n_items() {
                    if let Some(row) = model.item(idx).and_downcast::<gtk4::TreeListRow>()
                        && let Some(node) = row.item().and_downcast::<TreeNodeObject>()
                        && let Some(data) = node.data()
                        && data.node_id == target_id
                    {
                        self.selection.set_selected(idx);
                        break;
                    }
                }
            }
        }
        self.refreshing.set(false);
    }
}

fn build_group_node(
    profile_id: Uuid,
    group: &GroupNode,
    session_mgr: &SessionManager,
) -> TreeNodeObject {
    let children = gio::ListStore::new::<TreeNodeObject>();
    for sub in &group.groups {
        children.append(&build_group_node(profile_id, sub, session_mgr));
    }
    for srv in &group.servers {
        children.append(&build_server_node(profile_id, srv, session_mgr));
    }
    TreeNodeObject::new(
        TreeNodeData {
            profile_id,
            node_id: group.id,
            kind: NodeKind::Group,
            label: group.name.clone(),
            icon_name: "folder-symbolic".to_owned(),
            status_text: String::new(),
            connected: false,
            dirty: false,
        },
        Some(children),
    )
}

fn build_server_node(
    profile_id: Uuid,
    srv: &crate::model::ServerNode,
    session_mgr: &SessionManager,
) -> TreeNodeObject {
    let status = session_mgr.status(srv.id);
    let (connected, status_text) = match &status {
        SessionStatus::Connected { .. } => (true, "Live".to_owned()),
        SessionStatus::Connecting => (false, "Connecting...".to_owned()),
        SessionStatus::Error(_) => (false, "Error".to_owned()),
        SessionStatus::Disconnected => (false, String::new()),
    };
    TreeNodeObject::new(
        TreeNodeData {
            profile_id,
            node_id: srv.id,
            kind: NodeKind::Server,
            label: srv.server.tree_display_label(),
            icon_name: "computer-symbolic".to_owned(),
            status_text,
            connected,
            dirty: false,
        },
        None,
    )
}

#[cfg(test)]
mod presentation_tests {
    use super::*;

    fn data(kind: NodeKind, label: &str, status: &str, connected: bool, dirty: bool) -> TreeNodeData {
        TreeNodeData {
            profile_id: Uuid::nil(),
            node_id: Uuid::nil(),
            kind,
            label: label.to_owned(),
            icon_name: String::new(),
            status_text: status.to_owned(),
            connected,
            dirty,
        }
    }

    #[test]
    fn profile_protection_and_dirty_marker_are_adjacent_plain_text() {
        assert_eq!(
            row_texts(&data(NodeKind::Profile, "A <B> & C", "Encrypted", false, true)),
            ("A <B> & C *".to_owned(), "(Encrypted)".to_owned())
        );
        assert_eq!(
            row_texts(&data(NodeKind::Profile, "Work", "Unprotected", false, false)),
            ("Work".to_owned(), "(Unprotected)".to_owned())
        );
    }

    #[test]
    fn connected_servers_drop_the_status_text_for_the_dot() {
        assert_eq!(
            row_texts(&data(NodeKind::Server, "DC01 (10.0.0.25)", "Live", true, false)),
            ("DC01 (10.0.0.25)".to_owned(), String::new())
        );
        assert_eq!(
            row_texts(&data(NodeKind::Server, "DC01", "Connecting...", false, false)),
            ("DC01".to_owned(), "Connecting...".to_owned())
        );
        assert_eq!(
            row_texts(&data(NodeKind::Server, "DC01", "Error", false, false)),
            ("DC01".to_owned(), "Error".to_owned())
        );
    }

    // Run with RDPBANDIT_GTK_TESTS=1 under a real display. This checks realized rows and
    // uses the same production bind routine for a Live -> disconnected recycled row.
    #[test]
    fn display_backed_tree_rows_bind_and_rebind() {
        if std::env::var_os("RDPBANDIT_GTK_TESTS").is_none() {
            return;
        }
        gtk4::init().expect("GTK display required for opted-in test");
        let mut profile = OpenProfile::create_new(
            "A <B> & C", crate::crypto::ProtectionMode::Unprotected, None,
        ).unwrap();
        profile.dirty = true;
        let mut server = crate::model::ServerNode::new("DC01", "host.invalid", 3389);
        server.server.show_ip_in_tree = true;
        profile.payload.servers.push(server);
        let runtime = std::sync::Arc::new(
            tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap(),
        );
        let (tx, _rx) = async_channel::unbounded();
        let sessions = SessionManager::new(runtime, tx);
        let tree = ServerTreeView::new();
        let window = gtk4::Window::new();
        window.set_default_size(250, 240);
        window.set_child(Some(tree.widget()));
        tree.refresh(&[profile.clone()], &sessions, None);
        tree.root_store.append(&TreeNodeObject::new(data(
            NodeKind::Server, "DC01 (host.invalid)", "Live", true, false,
        ), None));
        window.present();
        while gtk4::glib::MainContext::default().iteration(false) {}
        let mut labels = Vec::new();
        collect_row_labels(tree.widget(), &mut labels);
        assert!(labels.iter().any(|(text, classes, width)|
            text == "A <B> & C *" && classes.iter().any(|c| c == "heading") && *width > 0));
        assert!(labels.iter().any(|(text, classes, _)|
            text == "(Unprotected)" && classes.iter().any(|c| c == "dim-label")));

        let mut dots = Vec::new();
        collect_status_dots(tree.widget(), &mut dots);
        let connected_dot = dots
            .iter()
            .find(|dot| dot.opacity() > 0.5)
            .expect("green status dot on the connected row");
        let mapped_name = connected_dot
            .next_sibling()
            .and_downcast::<gtk4::Image>()
            .and_then(|icon| icon.next_sibling())
            .and_downcast::<gtk4::Label>()
            .expect("Server name label after the status dot and icon");
        assert_eq!(mapped_name.text(), "DC01 (host.invalid)");
        assert!(mapped_name.width() > 0);
        assert_eq!(
            dots.iter().filter(|dot| dot.opacity() > 0.5).count(),
            1,
            "only the connected Server row shows a dot"
        );
        let profile_name = find_label(tree.widget(), "A <B> & C *").expect("mapped Profile name");
        let protection = profile_name
            .next_sibling()
            .and_downcast::<gtk4::Label>()
            .expect("adjacent Profile protection label");
        assert_eq!(protection.text(), "(Unprotected)");
        let name = gtk4::Label::new(None);
        name.set_ellipsize(gtk4::pango::EllipsizeMode::End);
        let status = gtk4::Label::new(None);
        let icon = gtk4::Image::new();
        let dot = gtk4::Label::new(Some("●"));
        dot.add_css_class("status-dot");
        bind_row_widgets(&dot, &name, &status, &icon, Some(data(
            NodeKind::Server, "DC01 (host.invalid)", "Live", true, false,
        )));
        assert_eq!(name.text(), "DC01 (host.invalid)");
        assert_eq!(status.text(), "");
        assert_eq!(dot.opacity(), 1.0);
        assert!(!name.has_css_class("success"));
        bind_row_widgets(&dot, &name, &status, &icon, Some(data(
            NodeKind::Server, "DC01 (host.invalid)", "Error", false, false,
        )));
        assert_eq!(status.text(), "Error");
        assert!(status.has_css_class("dim-label"));
        assert_eq!(dot.opacity(), 0.0);
        bind_row_widgets(&dot, &name, &status, &icon, Some(data(
            NodeKind::Server, "DC01 (host.invalid)", "", false, false,
        )));
        assert_eq!(status.text(), "");
        assert_eq!(dot.opacity(), 0.0);

        tree.selection.set_selected(0);
        assert_eq!(tree.selection.selected(), 0);
        assert!(tree.selection.selected_item().is_some());
        profile.protection = crate::crypto::ProtectionMode::SessionCache;
        profile.payload.name = "Rebound".into();
        tree.refresh(&[profile], &sessions, None);
        while gtk4::glib::MainContext::default().iteration(false) {}
        labels.clear();
        collect_row_labels(tree.widget(), &mut labels);
        assert!(labels.iter().any(|(text, _, _)| text == "Rebound *"));
        assert!(labels.iter().any(|(text, _, _)| text == "(Encrypted)"));

        let about = crate::ui::dialogs::show_about_dialog(&window);
        assert_eq!(about.transient_for().as_ref(), Some(&window));
        let content = about.child().and_downcast::<gtk4::Box>().expect("About content");
        let children = direct_children(&content);
        assert_eq!(children.len(), 4);
        assert_eq!(children[0].downcast_ref::<gtk4::Label>().unwrap().text(), crate::branding::APP_NAME);
        let picture = children[1].downcast_ref::<gtk4::Picture>().expect("About logo");
        assert!(picture.paintable().is_some());
        assert_eq!(children[2].downcast_ref::<gtk4::Label>().unwrap().text(), crate::branding::SLOGAN);
        children[3].downcast_ref::<gtk4::Button>().unwrap().emit_clicked();
        while gtk4::glib::MainContext::default().iteration(false) {}
        assert!(!about.is_visible());
        window.close();
    }

    fn find_label(widget: &impl IsA<gtk4::Widget>, text: &str) -> Option<gtk4::Label> {
        let widget = widget.as_ref();
        if let Some(label) = widget.downcast_ref::<gtk4::Label>()
            && label.text() == text
        {
            return Some(label.clone());
        }
        direct_children(widget).iter().find_map(|child| find_label(child, text))
    }

    fn direct_children(widget: &impl IsA<gtk4::Widget>) -> Vec<gtk4::Widget> {
        let mut children = Vec::new();
        let mut child = widget.first_child();
        while let Some(current) = child {
            child = current.next_sibling();
            children.push(current);
        }
        children
    }

    fn collect_status_dots(widget: &impl IsA<gtk4::Widget>, out: &mut Vec<gtk4::Label>) {
        let widget = widget.clone().upcast::<gtk4::Widget>();
        if let Some(label) = widget.downcast_ref::<gtk4::Label>()
            && label.has_css_class("status-dot")
        {
            out.push(label.clone());
        }
        let mut child = widget.first_child();
        while let Some(current) = child {
            child = current.next_sibling();
            collect_status_dots(&current, out);
        }
    }

    fn collect_row_labels(widget: &impl IsA<gtk4::Widget>, out: &mut Vec<(String, Vec<String>, i32)>) {
        let widget = widget.clone().upcast::<gtk4::Widget>();
        if let Some(label) = widget.downcast_ref::<gtk4::Label>() {
            out.push((label.text().to_string(), label.css_classes().iter().map(ToString::to_string).collect(), label.width()));
        }
        let mut child = widget.first_child();
        while let Some(current) = child {
            child = current.next_sibling();
            collect_row_labels(&current, out);
        }
    }
}

fn context_menu_sections(data: &TreeNodeData) -> Vec<Vec<(&'static str, TreeContextAction)>> {
    match data.kind {
        NodeKind::Profile => vec![
            vec![
                ("Add Group...", TreeContextAction::AddGroup),
                ("Add Server...", TreeContextAction::AddServer),
            ],
            vec![
                ("Connect All", TreeContextAction::ConnectAll),
                ("Disconnect All", TreeContextAction::DisconnectAll),
            ],
            vec![
                ("Save Profile", TreeContextAction::SaveProfile),
                ("Save Profile As...", TreeContextAction::SaveProfileAs),
                ("Change Protection / Password...", TreeContextAction::ChangeProtection),
                ("Close Profile", TreeContextAction::CloseProfile),
            ],
            vec![("Properties...", TreeContextAction::Properties)],
        ],
        NodeKind::Group => vec![
            vec![
                ("Add Subgroup...", TreeContextAction::AddGroup),
                ("Add Server...", TreeContextAction::AddServer),
            ],
            vec![
                ("Connect All", TreeContextAction::ConnectAll),
                ("Disconnect All", TreeContextAction::DisconnectAll),
            ],
            vec![
                ("Delete Group", TreeContextAction::DeleteNode),
                ("Properties...", TreeContextAction::Properties),
            ],
        ],
        NodeKind::Server => vec![
            if data.connected {
                vec![
                    ("Disconnect", TreeContextAction::Disconnect),
                    ("Reconnect", TreeContextAction::Reconnect),
                    ("Send Ctrl+Alt+Del", TreeContextAction::SendCtrlAltDel),
                ]
            } else {
                vec![
                    ("Connect", TreeContextAction::Connect),
                    ("Reconnect", TreeContextAction::Reconnect),
                ]
            },
            vec![
                ("Delete Server", TreeContextAction::DeleteNode),
                ("Properties...", TreeContextAction::Properties),
            ],
        ],
    }
}

fn show_context_popover(
    anchor: &impl IsA<gtk4::Widget>,
    x: f64,
    y: f64,
    data: TreeNodeData,
    callbacks: Rc<TreeCallbacks>,
    active_popover: &Rc<RefCell<Option<gtk4::Popover>>>,
) {
    if let Some(prev) = active_popover.borrow_mut().take() {
        prev.popdown();
    }

    // Parent to Paned / root container outside both the selected row (so white selection text CSS
    // is never inherited) and the narrow ScrolledWindow (so full window space avoids clipping).
    let parent_widget: gtk4::Widget = anchor
        .ancestor(gtk4::Paned::static_type())
        .or_else(|| anchor.root().map(|r| r.upcast::<gtk4::Widget>()))
        .unwrap_or_else(|| anchor.clone().upcast());
    let pt = anchor
        .compute_point(
            &parent_widget,
            &gtk4::graphene::Point::new(x as f32, y as f32),
        )
        .unwrap_or_else(|| gtk4::graphene::Point::new(x as f32, y as f32));

    let popover = gtk4::Popover::new();
    popover.add_css_class("rdp-context-menu");
    popover.set_has_arrow(false);
    popover.set_autohide(true);
    popover.set_halign(gtk4::Align::Start);

    let vbox = gtk4::Box::new(gtk4::Orientation::Vertical, 2);
    vbox.add_css_class("rdp-ctx-list");

    let sections = context_menu_sections(&data);
    for (idx, section) in sections.iter().enumerate() {
        if idx > 0 {
            vbox.append(&gtk4::Separator::new(gtk4::Orientation::Horizontal));
        }
        for &(label, action) in section {
            let btn = gtk4::Button::new();
            btn.add_css_class("flat");
            btn.add_css_class("rdp-ctx-item");
            let lbl = gtk4::Label::new(Some(label));
            lbl.set_xalign(0.0);
            btn.set_child(Some(&lbl));

            let pop_weak = popover.downgrade();
            let cb = Rc::clone(&callbacks);
            let d = data.clone();
            btn.connect_clicked(move |_| {
                if let Some(p) = pop_weak.upgrade() {
                    p.popdown();
                }
                let cb_run = Rc::clone(&cb);
                let d_run = d.clone();
                glib::idle_add_local_once(move || {
                    (cb_run.on_context_action)(action, d_run);
                });
            });
            vbox.append(&btn);
        }
    }

    popover.set_child(Some(&vbox));
    popover.set_parent(&parent_widget);
    popover.set_pointing_to(Some(&gdk::Rectangle::new(
        pt.x().round() as i32,
        pt.y().round() as i32,
        1,
        1,
    )));

    *active_popover.borrow_mut() = Some(popover.clone());
    let slot = Rc::clone(active_popover);
    popover.connect_closed(move |p| {
        if slot.borrow().as_ref() == Some(p) {
            *slot.borrow_mut() = None;
        }
        let p_own = p.clone();
        glib::idle_add_local_once(move || {
            p_own.unparent();
        });
    });
    popover.popup();
}
