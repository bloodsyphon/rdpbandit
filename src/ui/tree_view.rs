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

/// Horizontal inset of the outermost box, in pixels.
const BOX_OUTSET: f64 = 2.0;
/// Extra inset per nesting level, so an inner box stays visible inside its parent.
const BOX_NESTING_STEP: f64 = 6.0;
/// Corner radius of a box.
const BOX_RADIUS: f64 = 6.0;

/// The tree paints its own background bands, so every layer above the canvas must be see-through.
const TREE_VIEW_CSS: &str = "
.bandit-tree-view, .bandit-tree-view scrolledwindow, .bandit-tree-view listview,
.bandit-tree-view listview > row, .bandit-tree-view listitem {
    background-color: transparent;
}
.bandit-tree-view listview > row:selected {
    background-color: alpha(@theme_selected_bg_color, 0.55);
}
.bandit-tree-view listview > row:hover {
    background-color: alpha(@theme_fg_color, 0.06);
}
/* Use the same slot width for expansion arrows and leaf indents in every theme. */
.bandit-tree-view treeexpander > indent,
.bandit-tree-view treeexpander > expander {
    min-width: 12px;
    -gtk-icon-size: 12px;
}
.bandit-tree-view .boxed-row .row-name,
.bandit-tree-view .boxed-row .caption {
    color: @theme_fg_color;
}
";

/// Record every colored Group so the painter can look its color up by id.
fn collect_box_colors(
    profile_id: Uuid,
    group: &GroupNode,
    colors: &mut std::collections::HashMap<(Uuid, NodeId), BoxColor>,
) {
    if let Some(color) = group.box_color {
        // Keyed by profile as well as node: two open files can legitimately contain the same
        // group id (a copied profile), and they must not share a colour.
        colors.insert((profile_id, group.id), color);
    }
    for sub in &group.groups {
        collect_box_colors(profile_id, sub, colors);
    }
}

/// Distance between the start of one dot and the start of the next, in canvas pixels.
///
/// `1 on, 3 off`: dense enough to read as a line, loose enough not to look like a rule.
const GUIDE_PERIOD: f64 = 4.0;
/// Opacity of the dots against the theme foreground color.
const GUIDE_ALPHA: f64 = 0.30;

thread_local! {
    // Live canvases, so a preference change can repaint trees that are already on screen.
    static GUIDE_CANVASES: RefCell<Vec<gtk4::glib::WeakRef<gtk4::DrawingArea>>> =
        const { RefCell::new(Vec::new()) };
}

thread_local! {
    // Payload of the drag in flight. GTK's `enter` gives no data, so the highlight has to
    // look up what is being dragged before it can say whether this row would accept it.
    static ACTIVE_DRAG: RefCell<Option<String>> = const { RefCell::new(None) };
}

/// Repaint every live tree after an appearance preference changed.
pub fn repaint_all_trees() {
    GUIDE_CANVASES.with(|canvases| {
        canvases.borrow_mut().retain(|weak| {
            let Some(canvas) = weak.upgrade() else {
                return false;
            };
            canvas.queue_draw();
            true
        });
    });
}

fn register_guide_canvas(canvas: &gtk4::DrawingArea) {
    GUIDE_CANVASES.with(|canvases| canvases.borrow_mut().push(canvas.downgrade()));
}

/// One visible row as the guide painter sees it: where its nesting slots are and where it is.
#[derive(Debug, Clone)]
struct GuideRow {
    slots: Vec<GuideSlot>,
    y: f64,
    height: f64,
    /// Enclosing Groups, outermost first: the guide for a level belongs to one of them.
    ancestors: Vec<NodeId>,
}

/// One of GTK's nesting slots for a row, in canvas coordinates.
///
/// `arrow` marks the expand/collapse triangle; a leaf row gets a bare indent in the same
/// place. A column belongs under the triangle, so an arrow always wins over an indent.
#[derive(Debug, Clone, Copy)]
struct GuideSlot {
    x: f64,
    arrow: bool,
}

/// One nesting level's dots: a column spanning the rows that share one ancestor at that level.
///
/// A level can produce several runs — sibling subtrees do not share a line — so this is not
/// "one run per level".
#[derive(Debug, Clone, Copy, PartialEq)]
struct GuideRun {
    level: usize,
    x: f64,
    y: f64,
    height: f64,
}

/// Turn visible rows into one run per visible subtree at each nesting level.
///
/// The run ends at the bottom edge of the last row inside it, which keeps the dots
/// from dangling beside the next sibling, and it is anchored to the run rather than to each
/// row so the pattern never restarts mid-line (that is what makes per-row dashes look broken).
fn guide_runs(rows: &[GuideRow]) -> Vec<GuideRun> {
    let max_depth = rows.iter().map(|row| row.ancestors.len()).max().unwrap_or(0);
    let mut columns: Vec<Option<GuideSlot>> = vec![None; max_depth];
    for row in rows {
        // Level L runs beside descendants but aligns with their ancestor's arrow at slot L.
        // If the ancestor scrolls away, its descendants still reserve that slot.
        for (column, slot) in columns.iter_mut().zip(&row.slots) {
            if column.is_none_or(|current| !current.arrow && slot.arrow) {
                *column = Some(*slot);
            }
        }
    }

    let mut runs = Vec::new();
    for (level, column) in columns.into_iter().enumerate() {
        let Some(GuideSlot { x, .. }) = column else {
            continue;
        };
        // One stroke per ancestor: consecutive rows under the same Group continue the run,
        // and a row shallower than this level ends it instead of bridging to the next
        // subtree.
        let mut open: Option<(NodeId, f64, f64)> = None;
        for row in rows {
            match row.ancestors.get(level) {
                Some(ancestor) => match open {
                    Some((current, start, _)) if current == *ancestor => {
                        open = Some((current, start, row.y + row.height));
                    }
                    _ => {
                        flush_run(&mut runs, &mut open, level, x);
                        open = Some((*ancestor, row.y, row.y + row.height));
                    }
                },
                None => flush_run(&mut runs, &mut open, level, x),
            }
        }
        flush_run(&mut runs, &mut open, level, x);
    }
    runs
}

/// Turn the run being built, if any, into a guide line.
fn flush_run(
    runs: &mut Vec<GuideRun>,
    open: &mut Option<(NodeId, f64, f64)>,
    level: usize,
    x: f64,
) {
    if let Some((_, start, end)) = open.take()
        && end - start >= 1.0
    {
        runs.push(GuideRun {
            level,
            x,
            y: start,
            height: end - start,
        });
    }
}

/// Measure GTK's nesting slots for one row.
///
/// `GtkTreeExpander` builds one child per nesting level — an "indent" box, then either an
/// "expander" (the triangle) or a leaf's "indent" — ordered outermost first. Measuring
/// those children is what keeps the dots under the triangles: the row's own box starts after
/// them, so anchoring on it put every column one arrow-width to the right.
fn guide_slots(expander: &gtk4::TreeExpander, canvas: &impl IsA<gtk4::Widget>) -> Vec<GuideSlot> {
    let mut slots = Vec::new();
    let mut child = expander.first_child();
    while let Some(slot) = child {
        let arrow = match slot.css_name().as_str() {
            "expander" => true,
            "indent" => false,
            _ => break,
        };
        let Some(bounds) = slot.compute_bounds(canvas) else {
            break;
        };
        if bounds.width() <= 0.0 {
            break;
        }
        slots.push(GuideSlot {
            x: f64::from(bounds.x() + bounds.width() / 2.0),
            arrow,
        });
        child = slot.next_sibling();
    }
    slots
}

/// Draw one level's dots as a single dashed stroke.
///
/// The dash phase is anchored at the top of the run, not at each row, so the spacing stays
/// even for the whole subtree no matter where the rows fall.
fn draw_guide(cr: &gtk4::cairo::Context, run: &GuideRun, fg: (f64, f64, f64)) {
    // Half-pixel only across the line, so the column is one pixel wide; along the line the
    // path has to start and end on whole pixels or each 1px dot smears across two rows.
    let x = run.x.floor() + 0.5;
    let top = run.y.floor();
    let bottom = (run.y + run.height).floor();
    cr.set_source_rgba(fg.0, fg.1, fg.2, GUIDE_ALPHA);
    cr.set_line_width(1.0);
    cr.set_dash(&[1.0, GUIDE_PERIOD - 1.0], 0.0);
    cr.move_to(x, top);
    cr.line_to(x, bottom);
    let _ = cr.stroke();
    cr.set_dash(&[], 0.0);
}

/// Paint the dotted guides behind the rows, when the preference is on.
fn draw_tree_guides(
    cr: &gtk4::cairo::Context,
    scrolled: &gtk4::ScrolledWindow,
    rows: &RowRegistry,
    fg: (f64, f64, f64),
    height: i32,
) {
    if !crate::ui::appearance::stored_guide_lines() {
        return;
    }
    let mut visible: Vec<GuideRow> = Vec::new();
    for (expander, _row_box, data) in rows.borrow().values() {
        let Some(expander) = expander.upgrade() else {
            continue;
        };
        if !expander.is_mapped() {
            continue;
        }
        let Some(bounds) = expander.compute_bounds(scrolled) else {
            continue;
        };
        let y = f64::from(bounds.y());
        let row_height = f64::from(bounds.height());
        if y > f64::from(height) || y + row_height < 0.0 {
            continue;
        }
        visible.push(GuideRow {
            slots: guide_slots(&expander, scrolled),
            y,
            height: row_height,
            ancestors: data.ancestors.clone(),
        });
    }
    visible.sort_by(|a, b| a.y.total_cmp(&b.y));
    for run in guide_runs(&visible) {
        draw_guide(cr, &run, fg);
    }
}

fn ensure_row_css() {
    ROW_CSS_ONCE.call_once(|| {
        let Some(display) = gdk::Display::default() else {
            return;
        };
        let provider = gtk4::CssProvider::new();
        provider.load_from_string(&format!("{ROW_BASE_CSS}\n{TREE_VIEW_CSS}"));
        gtk4::style_context_add_provider_for_display(
            &display,
            &provider,
            gtk4::STYLE_PROVIDER_PRIORITY_APPLICATION,
        );
    });
}

const ROW_BASE_CSS: &str = "label.status-dot {
    color: @success_color;
    font-size: 7px;
    margin: 0 1px 0 0;
    padding: 0;
}
.drop-target {
    background-color: alpha(@theme_selected_bg_color, 0.22);
    border-radius: 4px;
}
/* A container takes the node inside it. */
.drop-into {
    outline: 1px solid alpha(@theme_selected_bg_color, 0.75);
    outline-offset: -1px;
}
/* A server row is a slot: the edge nearest the pointer shows which side it lands on. */
.drop-before {
    box-shadow: inset 0 2px 0 alpha(@theme_selected_bg_color, 0.95);
}
.drop-after {
    box-shadow: inset 0 -2px 0 alpha(@theme_selected_bg_color, 0.95);
}";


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
use crate::model::{BoxColor, GroupNode, NodeId, NodeKind};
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
    /// One entry per colored Group enclosing this row, outermost first.
    pub box_levels: Vec<BoxLevel>,
    /// Nesting depth: the Profile is 0, its children 1, and so on.
    pub depth: usize,
    /// Enclosing Groups, outermost first. The guide line for a level belongs to one ancestor,
    /// so two sibling subtrees must not share a stroke.
    pub ancestors: Vec<NodeId>,
    /// For a Group, its position among its siblings and how many there are, so the
    /// move-up / move-down entries can be hidden when they would do nothing.
    pub group_position: Option<(usize, usize)>,
}

/// One colored box that passes through a row.
#[derive(Debug, Clone, PartialEq)]
pub struct BoxLevel {
    /// The profile the Group belongs to.
    pub profile_id: Uuid,
    /// The Group that owns the box.
    pub group_id: NodeId,
    /// `true` on the group's own row, where the box starts.
    pub top: bool,
    /// `true` on the last visible row the group covers, where the box ends.
    pub bottom: bool,
}

/// Encode the drag payload that moves a node: `<profile uuid>|<node uuid>|<kind>`.
///
/// The kind travels with the payload because whether a target is legal depends on what is
/// being dragged: a Server can slot between servers, a Group cannot.
fn drag_payload(profile_id: Uuid, node_id: NodeId, kind: NodeKind) -> String {
    let kind = match kind {
        NodeKind::Profile => "profile",
        NodeKind::Group => "group",
        NodeKind::Server => "server",
    };
    format!("{profile_id}|{node_id}|{kind}")
}

/// Decode a drag payload produced by [`drag_payload`], rejecting anything malformed.
fn parse_drag_payload(raw: &str) -> Option<(Uuid, NodeId, NodeKind)> {
    let mut parts = raw.split('|');
    let profile = Uuid::parse_str(parts.next()?).ok()?;
    let node = Uuid::parse_str(parts.next()?).ok()?;
    let kind = match parts.next()? {
        "group" => NodeKind::Group,
        "server" => NodeKind::Server,
        _ => return None,
    };
    if parts.next().is_some() {
        return None;
    }
    Some((profile, node, kind))
}

/// Decide whether dropping `payload` onto `target` is a move, and which node moves.
///
/// Never across profiles, never onto itself. A Server may land on any row of its own profile
/// (the pointer's half decides above/below). A Group may only land in a container — the
/// Profile row or another Group — and never inside its own subtree, which would make it its
/// own parent.
fn drop_action(payload: &str, target: &TreeNodeData) -> Option<NodeId> {
    let (source_profile, source_id, source_kind) = parse_drag_payload(payload)?;
    if target.profile_id != source_profile || target.node_id == source_id {
        return None;
    }
    match source_kind {
        NodeKind::Server => Some(source_id),
        NodeKind::Group => {
            if target.kind == NodeKind::Server {
                return None;
            }
            if target.ancestors.contains(&source_id) {
                return None;
            }
            Some(source_id)
        }
        NodeKind::Profile => None,
    }
}

/// Remove every class a drop highlight can add.
fn clear_drop_classes(row: &gtk4::Widget) {
    for class in ["drop-target", "drop-into", "drop-before", "drop-after"] {
        row.remove_css_class(class);
    }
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

/// Live row expanders keyed by pointer, so painting can find each visible row's geometry.
type RowRegistry = Rc<
    RefCell<
        std::collections::HashMap<
            usize,
            (
                gtk4::glib::WeakRef<gtk4::TreeExpander>,
                gtk4::glib::WeakRef<gtk4::Box>,
                TreeNodeData,
            ),
        >,
    >,
>;

/// One visible row's vertical extent, in canvas coordinates, with the boxes passing through it.
#[derive(Debug, Clone)]
struct RowBand {
    levels: Vec<BoxLevel>,
    y: f64,
    height: f64,
}

/// One box ready to paint: group id, rect, and nesting depth.
#[derive(Debug, Clone, Copy, PartialEq)]
struct BoxRect {
    key: (Uuid, NodeId),
    x: f64,
    y: f64,
    width: f64,
    height: f64,
    /// `true` only when the box's own first row is on screen, so a box that continues above
    /// the viewport does not grow a rounded cap at an edge that is not really its end.
    rounded_top: bool,
    /// Same for the last row.
    rounded_bottom: bool,
}

/// Merge row bands into one rectangle per box.
///
/// Rows arrive in visual order. A box spans from its first row to its last, and its horizontal
/// inset grows with nesting depth so an inner box never covers an outer box's edges.
fn box_rects(bands: &[RowBand], width: f64) -> Vec<BoxRect> {
    let mut rects: Vec<BoxRect> = Vec::new();
    for band in bands {
        for (depth, level) in band.levels.iter().enumerate() {
            let inset = BOX_OUTSET + BOX_NESTING_STEP * depth as f64;
            if width <= inset * 2.0 + 1.0 {
                continue;
            }
            let rect = BoxRect {
                key: (level.profile_id, level.group_id),
                x: inset,
                y: band.y,
                width: width - inset * 2.0,
                height: band.height,
                rounded_top: level.top,
                rounded_bottom: level.bottom,
            };
            match rects.iter_mut().find(|existing| existing.key == rect.key) {
                Some(existing) => {
                    let bottom = f64::max(existing.y + existing.height, rect.y + rect.height);
                    existing.y = f64::min(existing.y, rect.y);
                    existing.height = bottom - existing.y;
                    existing.rounded_top |= rect.rounded_top;
                    existing.rounded_bottom |= rect.rounded_bottom;
                }
                None => rects.push(rect),
            }
        }
    }
    rects
}

/// Collect the visible rows and paint every box behind them.
fn draw_group_boxes(
    cr: &gtk4::cairo::Context,
    foreground: &gdk::RGBA,
    scrolled: &gtk4::ScrolledWindow,
    colors: &RefCell<std::collections::HashMap<(Uuid, NodeId), BoxColor>>,
    rows: &RowRegistry,
    width: i32,
    height: i32,
) {
    let mut bands: Vec<RowBand> = Vec::new();
    for (expander, _row_box, data) in rows.borrow().values() {
        if data.box_levels.is_empty() {
            continue;
        }
        let Some(expander) = expander.upgrade() else {
            continue;
        };
        let Some(bounds) = expander.compute_bounds(scrolled) else {
            continue;
        };
        let y = f64::from(bounds.y());
        let row_height = f64::from(bounds.height());
        if y > f64::from(height) || y + row_height < 0.0 {
            continue;
        }
        bands.push(RowBand {
            levels: data.box_levels.clone(),
            y,
            height: row_height,
        });
    }
    let colors = colors.borrow();
    let fg = [foreground.red(), foreground.green(), foreground.blue()].map(f64::from);
    let dark_theme = brightness(fg) > 0.5;
    for rect in box_rects(&bands, f64::from(width)) {
        if let Some(color) = colors.get(&rect.key) {
            draw_box(cr, &rect, box_fill(*color, dark_theme));
        }
    }
}

fn brightness([r, g, b]: [f64; 3]) -> f64 {
    0.299 * r + 0.587 * g + 0.114 * b
}

fn box_fill(color: BoxColor, dark_theme: bool) -> [f64; 3] {
    let rgb = [color.r, color.g, color.b].map(|channel| f64::from(channel) / 255.0);
    let value = brightness(rgb);
    // Keep matching swatches as-is; tint opposite-theme colors rather than changing saved RGB.
    if dark_theme && value > 0.36 {
        rgb.map(|channel| channel * (0.36 / value))
    } else if !dark_theme && value < 0.72 {
        rgb.map(|channel| 1.0 - (1.0 - channel) * (0.28 / (1.0 - value)))
    } else {
        rgb
    }
}

/// Paint a solid rounded tint so nested boxes don't blend into their parents.
fn draw_box(cr: &gtk4::cairo::Context, rect: &BoxRect, [r, g, b]: [f64; 3]) {
    cr.set_source_rgb(r, g, b);
    let (x, y, w, h) = (rect.x, rect.y, rect.width, rect.height);
    let radius = BOX_RADIUS.min(w / 2.0).min(h / 2.0);
    // Square caps on the edges that are not really the box's ends: a half-scrolled box has
    // to look like it continues, because it does.
    let top = if rect.rounded_top { radius } else { 0.0 };
    let bottom = if rect.rounded_bottom { radius } else { 0.0 };
    cr.new_sub_path();
    cr.arc(x + w - top, y + top, top, -std::f64::consts::FRAC_PI_2, 0.0);
    cr.arc(x + w - bottom, y + h - bottom, bottom, 0.0, std::f64::consts::FRAC_PI_2);
    cr.arc(x + bottom, y + h - bottom, bottom, std::f64::consts::FRAC_PI_2, std::f64::consts::PI);
    cr.arc(x + top, y + top, top, std::f64::consts::PI, 1.5 * std::f64::consts::PI);
    cr.close_path();
    let _ = cr.fill();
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
        // Groups reserve the same space as sibling Servers, but only connected Servers show a dot.
        let is_server = data.kind == NodeKind::Server;
        dot.set_visible(data.kind != NodeKind::Profile);
        dot.set_opacity(if is_server && data.connected { 1.0 } else { 0.0 });
        if !status_text.is_empty() {
            status.add_css_class("dim-label");
        }
    } else {
        label.set_text("");
        status.set_text("");
        dot.set_visible(false);
        dot.set_opacity(0.0);
        icon.clear();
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

/// Where a dropped row should land relative to the row it was dropped on.
///
/// Group rows only accept `Into` (a group is a container, not a slot between items), while
/// Server rows are a horizontal line the pointer splits into `Before`/`After`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropPosition {
    Into,
    Before,
    After,
}

/// Callback hooks emitted by user interactions in the tree view.
pub struct TreeCallbacks {
    pub on_select: Box<dyn Fn(TreeNodeData)>,
    pub on_activate_server: Box<dyn Fn(TreeNodeData)>,
    pub on_context_action: Box<dyn Fn(TreeContextAction, TreeNodeData)>,
    /// A row was dropped: `(source, drop target, position within the target's siblings)`.
    pub on_move_node: Box<dyn Fn(TreeNodeData, TreeNodeData, DropPosition)>,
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
    CloneNode,
    MoveNode,
    MoveGroupUp,
    MoveGroupDown,
    /// Open the color picker for a Group's box.
    SetBoxColor,
}

/// Collapsible Profile -> Group -> Server tree view using GTK4 `TreeListModel` + `ListView`.
#[derive(Clone)]
pub struct ServerTreeView {
    root_store: gio::ListStore,
    selection: gtk4::SingleSelection,
    list_view: gtk4::ListView,
    overlay: gtk4::Overlay,
    canvas: gtk4::DrawingArea,
    /// Kept so the test accessors measure rows in the same space the painter uses.
    #[allow(dead_code)]
    scrolled: gtk4::ScrolledWindow,
    box_colors: Rc<RefCell<std::collections::HashMap<(Uuid, NodeId), BoxColor>>>,
    #[allow(dead_code)]
    rows: RowRegistry,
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
        let selection = gtk4::SingleSelection::new(Some(tree_model.clone()));
        selection.set_autoselect(false);
        selection.set_can_unselect(true);

        let callbacks: Rc<RefCell<Option<Rc<TreeCallbacks>>>> = Rc::new(RefCell::new(None));
        let active_popover: Rc<RefCell<Option<gtk4::Popover>>> = Rc::new(RefCell::new(None));
        let rows: RowRegistry = Rc::new(RefCell::new(std::collections::HashMap::new()));
        let box_canvas = gtk4::DrawingArea::new();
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
                // Binding reserves this slot for Group and Server rows only.
                let dot = gtk4::Label::new(Some("●"));
                dot.add_css_class("status-dot");
                dot.set_valign(gtk4::Align::Center);
                dot.set_opacity(0.0);
                dot.set_visible(false);
                let icon = gtk4::Image::new();
                let label = gtk4::Label::new(None);
                label.add_css_class("row-name");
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

                // Drag a row onto a Group or the Profile row to move it there.
                let drag = gtk4::DragSource::new();
                drag.set_actions(gdk::DragAction::MOVE);
                let item_weak_drag = list_item.downgrade();
                drag.connect_prepare(move |_, _, _| {
                    let li = item_weak_drag.upgrade()?;
                    let row = li.item().and_downcast::<gtk4::TreeListRow>()?;
                    let node = row.item().and_downcast::<TreeNodeObject>()?;
                    let data = node.data()?;
                    // The profile is the container for everything else; it has nowhere to go.
                    if data.kind == NodeKind::Profile {
                        return None;
                    }
                    let payload = drag_payload(data.profile_id, data.node_id, data.kind);
                    ACTIVE_DRAG.with(|active| *active.borrow_mut() = Some(payload.clone()));
                    Some(gdk::ContentProvider::for_value(&payload.to_value()))
                });
                drag.connect_drag_end(|_, _, _| {
                    ACTIVE_DRAG.with(|active| *active.borrow_mut() = None);
                });
                expander.add_controller(drag);

                let drop = gtk4::DropTarget::new(glib::Type::STRING, gdk::DragAction::MOVE);
                let item_weak_drop = list_item.downgrade();
                let callbacks_drop = Rc::clone(&callbacks);
                {
                    // Highlight the row that would receive the node, so the target is
                    // visible. A Server row is a valid slot: the pointer's half of the row
                    // decides whether the node lands above or below it.
                    let item_weak_enter = list_item.downgrade();
                    let expander_enter = expander.clone();
                    drop.connect_enter(move |_, _, y| {
                        let target = item_weak_enter
                            .upgrade()
                            .and_then(|li| li.item())
                            .and_downcast::<gtk4::TreeListRow>()
                            .and_then(|row| row.item())
                            .and_downcast::<TreeNodeObject>()
                            .and_then(|node| node.data());
                        // Only highlight a row the drop would actually be accepted on.
                        let accepted = ACTIVE_DRAG
                            .with(|active| active.borrow().clone())
                            .zip(target)
                            .and_then(|(payload, target)| {
                                drop_action(&payload, &target).map(|_| target)
                            });
                        let Some(target) = accepted else {
                            return gdk::DragAction::empty();
                        };
                        if let Some(row_widget) = expander_enter.parent() {
                            clear_drop_classes(&row_widget);
                            row_widget.add_css_class("drop-target");
                            // Tell the user where the node will land: inside a container row,
                            // or on one side of a server slot.
                            let side = if target.kind == NodeKind::Server {
                                if y < f64::from(expander_enter.height()) / 2.0 {
                                    "drop-before"
                                } else {
                                    "drop-after"
                                }
                            } else {
                                "drop-into"
                            };
                            row_widget.add_css_class(side);
                        }
                        gdk::DragAction::MOVE
                    });
                }
                {
                    let expander_leave = expander.clone();
                    drop.connect_leave(move |_| {
                        if let Some(row_widget) = expander_leave.parent() {
                            clear_drop_classes(&row_widget);
                        }
                    });
                }
                let expander_drop = expander.clone();
                drop.connect_drop(move |_, value, _, y| {
                    if let Some(row_widget) = expander_drop.parent() {
                        clear_drop_classes(&row_widget);
                    }
                    let Ok(payload) = value.get::<String>() else {
                        return false;
                    };
                    let Some(li) = item_weak_drop.upgrade() else {
                        return false;
                    };
                    let Some(row) = li.item().and_downcast::<gtk4::TreeListRow>() else {
                        return false;
                    };
                    let Some(node_obj) = row.item().and_downcast::<TreeNodeObject>() else {
                        return false;
                    };
                    let Some(target) = node_obj.data() else {
                        return false;
                    };
                    let Some(source_id) = drop_action(&payload, &target) else {
                        return false;
                    };
                    let Some(cb) = callbacks_drop.borrow().as_ref().cloned() else {
                        return false;
                    };
                    let source = TreeNodeData {
                        node_id: source_id,
                        ..target.clone()
                    };
                    // A group row is a container; a server row is a slot between items,
                    // and the pointer's half of the row decides on which side.
                    let position = if target.kind == NodeKind::Group {
                        DropPosition::Into
                    } else if y < f64::from(expander_drop.height()) / 2.0 {
                        DropPosition::Before
                    } else {
                        DropPosition::After
                    };
                    (cb.on_move_node)(source, target, position);
                    true
                });
                expander.add_controller(drop);
            }
        });

        factory.connect_bind({
            let rows = Rc::clone(&rows);
            let canvas_for_paint = box_canvas.downgrade();
            move |_, obj| {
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
            if let Some(data) = data.as_ref() {
                rows.borrow_mut().insert(
                    expander.as_ptr() as usize,
                    (expander.downgrade(), hbox.downgrade(), data.clone()),
                );
            }
            if data.as_ref().is_some_and(|data| !data.box_levels.is_empty()) {
                expander.add_css_class("boxed-row");
            } else {
                expander.remove_css_class("boxed-row");
            }
            bind_row_widgets(&dot, &label, &status, &icon, data);
            if let Some(canvas) = canvas_for_paint.upgrade() {
                canvas.queue_draw();
            }
            }
        });

        factory.connect_unbind({
            let rows = Rc::clone(&rows);
            move |_, obj| {
                if let Some(list_item) = obj.downcast_ref::<gtk4::ListItem>()
                    && let Some(expander) = list_item.child().and_downcast::<gtk4::TreeExpander>()
                {
                    rows.borrow_mut().remove(&(expander.as_ptr() as usize));
                    expander.set_list_row(None::<&gtk4::TreeListRow>);
                }
            }
        });

        let list_view = gtk4::ListView::new(Some(selection.clone()), Some(factory));
        list_view.set_single_click_activate(false);
        list_view.add_css_class("bandit-tree-view");

        let scrolled = gtk4::ScrolledWindow::new();
        scrolled.set_policy(gtk4::PolicyType::Never, gtk4::PolicyType::Automatic);
        scrolled.set_vexpand(true);
        scrolled.set_hexpand(true);
        scrolled.add_css_class("bandit-tree-view");
        scrolled.set_child(Some(&list_view));

        let canvas = box_canvas;
        canvas.set_hexpand(true);
        canvas.set_vexpand(true);
        canvas.set_can_target(false);
        canvas.add_css_class("bandit-tree-view");

        register_guide_canvas(&canvas);

        let overlay = gtk4::Overlay::new();
        overlay.set_child(Some(&canvas));
        overlay.add_overlay(&scrolled);
        overlay.set_vexpand(true);
        overlay.set_hexpand(true);
        overlay.add_css_class("bandit-tree-view");

        let box_colors: Rc<RefCell<std::collections::HashMap<(Uuid, NodeId), BoxColor>>> =
            Rc::new(RefCell::new(std::collections::HashMap::new()));

        {
            let scrolled_weak = scrolled.downgrade();
            let colors = Rc::clone(&box_colors);
            let registry = Rc::clone(&rows);
            canvas.set_draw_func(move |area, cr, width, height| {
                let Some(scrolled) = scrolled_weak.upgrade() else {
                    return;
                };
                let fg = area.color();
                draw_group_boxes(cr, &fg, &scrolled, &colors, &registry, width, height);
                draw_tree_guides(
                    cr,
                    &scrolled,
                    &registry,
                    (
                        f64::from(fg.red()),
                        f64::from(fg.green()),
                        f64::from(fg.blue()),
                    ),
                    height,
                );
            });
        }

        {
            let canvas_weak = canvas.downgrade();
            scrolled.vadjustment().connect_value_changed(move |_| {
                if let Some(canvas) = canvas_weak.upgrade() {
                    canvas.queue_draw();
                }
            });
        }

        // Expanding or collapsing changes which rows exist, so the boxes must be repainted once
        // the new rows have been bound and allocated.
        {
            let canvas_weak = canvas.downgrade();
            tree_model.connect_items_changed(move |_, _, _, _| {
                if let Some(canvas) = canvas_weak.upgrade() {
                    let canvas = canvas.clone();
                    gtk4::glib::idle_add_local_once(move || {
                        canvas.queue_draw();
                    });
                }
            });
        }

        Self {
            root_store,
            selection,
            list_view,
            overlay,
            canvas,
            scrolled,
            box_colors,
            rows,
            callbacks,
            active_popover,
            refreshing: Rc::new(Cell::new(false)),
        }
    }


    pub fn widget(&self) -> &gtk4::Overlay {
        &self.overlay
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

    /// Every row that currently carries a box, as `(label, levels)`.
    #[cfg(test)]
    pub(crate) fn row_boxes(&self) -> Vec<(String, Vec<BoxLevel>)> {
        self.rows
            .borrow()
            .values()
            .map(|(_, _, data)| (data.label.clone(), data.box_levels.clone()))
            .collect()
    }

    /// The rectangles the painter would draw right now, in row scroll-box coordinates.
    #[cfg(test)]
    pub(crate) fn painted_box_rects(&self, width: f64) -> Vec<(NodeId, f64, f64, f64, f64)> {
        let mut bands = Vec::new();
        let rows = self.rows.borrow();
        for (expander, _icon, data) in rows.values() {
            if data.box_levels.is_empty() {
                continue;
            }
            let Some(expander) = expander.upgrade() else {
                continue;
            };
            let Some(bounds) = expander.compute_bounds(&self.scrolled) else {
                continue;
            };
            bands.push(RowBand {
                levels: data.box_levels.clone(),
                y: f64::from(bounds.y()),
                height: f64::from(bounds.height()),
            });
        }
        drop(rows);
        box_rects(&bands, width)
            .into_iter()
            .map(|r| (r.key.1, r.x, r.y, r.width, r.height))
            .collect()
    }

    /// The guide runs the painter would draw right now, as `(level, x, y, height)`.
    #[cfg(test)]
    pub(crate) fn painted_guides(&self) -> Vec<(usize, f64, f64, f64)> {
        let rows = self.rows.borrow();
        let mut visible: Vec<GuideRow> = Vec::new();
        for (expander, _row_box, data) in rows.values() {
            let Some(expander) = expander.upgrade() else {
                continue;
            };
            let Some(bounds) = expander.compute_bounds(&self.scrolled) else {
                continue;
            };
            visible.push(GuideRow {
                slots: guide_slots(&expander, &self.scrolled),
                y: f64::from(bounds.y()),
                height: f64::from(bounds.height()),
                ancestors: data.ancestors.clone(),
            });
        }
        drop(rows);
        visible.sort_by(|a, b| a.y.total_cmp(&b.y));
        guide_runs(&visible)
            .into_iter()
            .map(|run| (run.level, run.x, run.y, run.height))
            .collect()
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
        {
            let mut colors = self.box_colors.borrow_mut();
            colors.clear();
            for profile in profiles {
                for group in &profile.payload.groups {
                    collect_box_colors(profile.profile_id, group, &mut colors);
                }
            }
        }
        self.root_store.remove_all();
        for profile in profiles {
            let children = gio::ListStore::new::<TreeNodeObject>();
            for (index, grp) in profile.payload.groups.iter().enumerate() {
                // The profile is the root of the ancestry chain, so `ancestors[level]` is
                // the group at that depth for every row below it.
                children.append(&build_group_node(
                    profile.profile_id,
                    grp,
                    session_mgr,
                    &[],
                    1,
                    index,
                    profile.payload.groups.len(),
                    &[profile.profile_id],
                ));
            }
            for srv in &profile.payload.servers {
                children.append(&build_server_node(
                    profile.profile_id,
                    srv,
                    session_mgr,
                    &[],
                    1,
                    &[profile.profile_id],
                ));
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
                    ancestors: Vec::new(),
                    box_levels: Vec::new(),
                    depth: 0,
                    group_position: None,
                },
                Some(children),
            );
            self.root_store.append(&root);
        }

        self.canvas.queue_draw();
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

/// Id of the last row this group's subtree renders, honouring collapsed groups.
///
/// Groups are appended before servers, so the deepest last child wins.
fn last_rendered_descendant(group: &GroupNode) -> NodeId {
    if group.expanded {
        if let Some(last) = group.groups.last() {
            return last_rendered_descendant(last);
        }
        if let Some(last) = group.servers.last() {
            return last.id;
        }
    }
    group.id
}

/// The boxes drawn through one row, outermost first.
///
/// `chain` holds one entry per enclosing colored Group: its id, its color and the id of the
/// last row it covers. `top` marks the group's own row; `bottom` marks the closing row.
fn levels_for(
    profile_id: Uuid,
    chain: &[(NodeId, BoxColor, NodeId)],
    row_id: NodeId,
) -> Vec<BoxLevel> {
    chain
        .iter()
        .map(|(group_id, _, last)| BoxLevel {
            profile_id,
            group_id: *group_id,
            top: *group_id == row_id,
            bottom: *last == row_id,
        })
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn build_group_node(
    profile_id: Uuid,
    group: &GroupNode,
    session_mgr: &SessionManager,
    chain: &[(NodeId, BoxColor, NodeId)],
    depth: usize,
    index: usize,
    sibling_count: usize,
    parents: &[NodeId],
) -> TreeNodeObject {
    let mut parents_here = parents.to_vec();
    parents_here.push(group.id);
    let mut chain_here = chain.to_vec();
    if let Some(color) = group.box_color {
        chain_here.push((group.id, color, last_rendered_descendant(group)));
    }
    let box_levels = levels_for(profile_id, &chain_here, group.id);
    let children = gio::ListStore::new::<TreeNodeObject>();
    for (index, sub) in group.groups.iter().enumerate() {
        children.append(&build_group_node(
            profile_id,
            sub,
            session_mgr,
            &chain_here,
            depth + 1,
            index,
            group.groups.len(),
            &parents_here,
        ));
    }
    for srv in &group.servers {
        children.append(&build_server_node(
            profile_id,
            srv,
            session_mgr,
            &chain_here,
            depth + 1,
            &parents_here,
        ));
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
            box_levels,
            depth,
            ancestors: parents.to_vec(),
            group_position: Some((index, sibling_count)),
        },
        Some(children),
    )
}

fn build_server_node(
    profile_id: Uuid,
    srv: &crate::model::ServerNode,
    session_mgr: &SessionManager,
    chain: &[(NodeId, BoxColor, NodeId)],
    depth: usize,
    parents: &[NodeId],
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
            box_levels: levels_for(profile_id, chain, srv.id),
            depth,
            ancestors: parents.to_vec(),
            group_position: None,
        },
        None,
    )
}

#[cfg(test)]
pub(crate) mod presentation_tests {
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
            box_levels: Vec::new(),
            depth: 1,
            ancestors: Vec::new(),
            group_position: None,
        }
    }

    fn context_labels(kind: NodeKind, connected: bool) -> Vec<&'static str> {
        let mut d = data(kind, "row", "", connected, false);
        d.kind = kind;
        context_menu_sections(&d)
            .into_iter()
            .flatten()
            .map(|(label, _)| label)
            .collect()
    }

    #[test]
    fn group_reorder_entries_only_appear_where_the_group_can_go() {
        let labels_at = |index: usize, count: usize| -> Vec<&'static str> {
            let mut d = data(NodeKind::Group, "row", "", false, false);
            d.group_position = Some((index, count));
            context_menu_sections(&d)
                .into_iter()
                .flatten()
                .map(|(label, _)| label)
                .collect()
        };

        let first = labels_at(0, 3);
        assert!(!first.contains(&"Move Up"), "nothing above the first group: {first:?}");
        assert!(first.contains(&"Move Down"), "it can move down: {first:?}");

        let middle = labels_at(1, 3);
        assert!(middle.contains(&"Move Up") && middle.contains(&"Move Down"));

        let last = labels_at(2, 3);
        assert!(last.contains(&"Move Up"), "it can move up: {last:?}");
        assert!(!last.contains(&"Move Down"), "nothing below the last group: {last:?}");

        let only = labels_at(0, 1);
        assert!(
            !only.contains(&"Move Up") && !only.contains(&"Move Down"),
            "a lone group has nowhere to go: {only:?}"
        );
    }

    #[test]
    fn drag_payloads_round_trip_and_reject_junk() {
        let profile = Uuid::new_v4();
        let node = Uuid::new_v4();

        for kind in [NodeKind::Group, NodeKind::Server] {
            let payload = drag_payload(profile, node, kind);
            assert_eq!(parse_drag_payload(&payload), Some((profile, node, kind)));
        }
        assert_eq!(
            drag_payload(profile, node, NodeKind::Group),
            format!("{profile}|{node}|group")
        );
        assert_eq!(parse_drag_payload(""), None);
        assert_eq!(parse_drag_payload("not-a-uuid|also-not-a-uuid|group"), None);
        assert_eq!(parse_drag_payload(&node.to_string()), None, "profile id is required");
        assert_eq!(parse_drag_payload(&format!("{profile}|")), None);
        assert_eq!(
            parse_drag_payload(&format!("{profile}|{node}")),
            None,
            "the kind is required: a drag without it cannot be judged"
        );
        assert_eq!(
            parse_drag_payload(&format!("{profile}|{node}|profile")),
            None,
            "the profile row is never dragged"
        );
        assert_eq!(parse_drag_payload(&format!("{profile}|{node}|group|extra")), None);
    }

    #[test]
    fn context_menu_offers_clone_and_move_where_they_apply() {
        let server = context_labels(NodeKind::Server, false);
        assert!(server.contains(&"Clone"), "servers can be cloned: {server:?}");
        assert!(server.contains(&"Move to..."), "servers can be moved: {server:?}");
        assert_eq!(
            server.iter().filter(|l| **l == "Clone").count(),
            1,
            "Clone appears once"
        );

        let group = context_labels(NodeKind::Group, false);
        assert!(group.contains(&"Move to..."), "groups can be moved: {group:?}");
        assert!(
            !group.contains(&"Clone"),
            "only servers can be cloned: {group:?}"
        );

        assert!(
            group.contains(&"Colored Group Box..."),
            "groups open the color picker from one entry: {group:?}"
        );
        assert!(
            !group.iter().any(|label| label.starts_with("Box: ")),
            "the palette rows are gone: {group:?}"
        );

        let profile = context_labels(NodeKind::Profile, false);
        assert!(
            !profile.contains(&"Move to...") && !profile.contains(&"Clone"),
            "the profile itself is never moved or cloned: {profile:?}"
        );
    }

    #[test]
    fn a_box_only_rounds_the_ends_that_are_actually_on_screen() {
        let profile = Uuid::new_v4();
        let group = NodeId::new_v4();
        let band = |top: bool, bottom: bool, y: f64| RowBand {
            levels: vec![BoxLevel {
                profile_id: profile,
                group_id: group,
                top,
                bottom,
            }],
            y,
            height: 24.0,
        };

        let whole = box_rects(&[band(true, false, 0.0), band(false, true, 24.0)], 200.0);
        assert_eq!(whole.len(), 1);
        assert!(whole[0].rounded_top && whole[0].rounded_bottom, "both ends are real");

        let middle = box_rects(&[band(false, false, 0.0), band(false, false, 24.0)], 200.0);
        assert_eq!(middle.len(), 1);
        assert!(
            !middle[0].rounded_top && !middle[0].rounded_bottom,
            "a box scrolled out of view at both ends must not look finished"
        );

        let bottom_only = box_rects(&[band(false, true, 0.0)], 200.0);
        assert_eq!(bottom_only.len(), 1);
        assert!(!bottom_only[0].rounded_top, "the top is above the viewport");
        assert!(bottom_only[0].rounded_bottom, "the last row is visible");
    }

    #[test]
    fn a_box_covers_the_group_row_and_every_row_below_it() {
        let mut outer = GroupNode::new("Outer");
        outer.box_color = Some(BoxColor::new(0x35, 0x84, 0xe4));
        let mut inner = GroupNode::new("Inner");
        inner.box_color = Some(BoxColor::new(0x2e, 0xc4, 0x5e));
        let first = crate::model::ServerNode::new("A", "a.example", 3389);
        let second = crate::model::ServerNode::new("B", "b.example", 3389);
        inner.servers = vec![first.clone(), second.clone()];
        outer.servers = vec![crate::model::ServerNode::new("C", "c.example", 3389)];
        let inner_color = inner.box_color.unwrap();
        let inner_id = inner.id;
        outer.groups = vec![inner];

        let profile = Uuid::new_v4();
        let closed = last_rendered_descendant(&outer);
        assert_eq!(closed, second.id, "the box ends on the last row it covers");
        let chain = vec![(outer.id, outer.box_color.unwrap(), closed)];

        let group_levels = levels_for(profile, &chain, outer.id);
        assert_eq!(group_levels.len(), 1);
        assert!(group_levels[0].top && !group_levels[0].bottom);
        let first_levels = levels_for(profile, &chain, first.id);
        assert!(!first_levels[0].top && !first_levels[0].bottom);
        assert!(levels_for(profile, &chain, second.id)[0].bottom);
        assert!(levels_for(profile, &[], second.id).is_empty());

        // Rows of one box merge into a single rectangle; the nested box sits inside it.
        let bands = vec![
            RowBand { levels: group_levels, y: 0.0, height: 28.0 },
            RowBand {
                levels: levels_for(
                    profile,
                    &[
                        (outer.id, outer.box_color.unwrap(), closed),
                        (inner_id, inner_color, closed),
                    ],
                    first.id,
                ),
                y: 28.0,
                height: 28.0,
            },
            RowBand { levels: first_levels, y: 56.0, height: 28.0 },
        ];
        let rects = box_rects(&bands, 300.0);
        let outer_rect = rects.iter().find(|r| r.key.1 == outer.id).unwrap();
        assert_eq!(outer_rect.x, BOX_OUTSET);
        assert_eq!(outer_rect.y, 0.0);
        assert_eq!(outer_rect.height, 84.0, "one rectangle, no per-row seams");
        let nested = rects.iter().find(|r| r.key.1 == inner_id).unwrap();
        assert_eq!(nested.x, BOX_OUTSET + BOX_NESTING_STEP);
        assert!(nested.width < outer_rect.width, "the inner box is visibly inside");
        assert!(box_rects(&bands, 4.0).is_empty(), "too narrow to draw insets");

        outer.groups[0].expanded = false;
        assert_eq!(last_rendered_descendant(&outer), outer.groups[0].id);
        let lone = GroupNode::new("Lone");
        assert_eq!(last_rendered_descendant(&lone), lone.id);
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

    /// A row whose arrow sits at `arrow_x`: GTK reserves one slot per level, so the slots
    /// climb to the row's own triangle in `GUIDE_STEP`-sized steps.
    fn guide_row(depth: usize, arrow_x: f64, y: f64, ancestors: &[NodeId]) -> GuideRow {
        let slots = (0..=depth)
            .map(|level| GuideSlot {
                x: arrow_x - (depth - level) as f64 * GUIDE_STEP,
                arrow: level == depth,
            })
            .collect();
        GuideRow {
            slots,
            y,
            height: 24.0,
            ancestors: ancestors.to_vec(),
        }
    }

    const GUIDE_STEP: f64 = 16.0;

    #[test]
    fn live_rows_carry_one_ancestor_per_nesting_level() {
        let profile = Uuid::new_v4();
        let mut production = GroupNode::new("Production");
        let mut web_tier = GroupNode::new("Web Tier");
        web_tier.servers.push(crate::model::ServerNode::new("WEB01", "web01.example", 3389));
        let web_tier_id = web_tier.id;
        production.groups.push(web_tier);
        production
            .servers
            .push(crate::model::ServerNode::new("SQL01", "sql01.example", 3389));
        let loose = crate::model::ServerNode::new("Loose", "loose.example", 3389);

        let runtime = std::sync::Arc::new(
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap(),
        );
        let (tx, _rx) = async_channel::unbounded();
        let sessions = SessionManager::new(runtime, tx);

        let node = build_group_node(profile, &production, &sessions, &[], 1, 0, 1, &[profile]);
        let root = node.data().expect("group row");
        assert_eq!(
            root.ancestors,
            vec![profile],
            "a top-level group hangs off the profile"
        );

        let children = node.children_model().expect("children");
        let web = children
            .item(0)
            .and_downcast::<TreeNodeObject>()
            .and_then(|child| child.data())
            .expect("nested group row");
        assert_eq!(
            web.ancestors,
            vec![profile, production.id],
            "the second level names both the profile and its parent group"
        );

        let web_children = children
            .item(0)
            .and_downcast::<TreeNodeObject>()
            .and_then(|child| child.children_model())
            .expect("nested group children");
        let web01 = web_children
            .item(0)
            .and_downcast::<TreeNodeObject>()
            .and_then(|child| child.data())
            .expect("server row");
        assert_eq!(web01.ancestors, vec![profile, production.id, web_tier_id]);

        let sql = children
            .item(1)
            .and_downcast::<TreeNodeObject>()
            .and_then(|child| child.data())
            .expect("server under the group");
        assert_eq!(sql.ancestors, vec![profile, production.id]);

        let root_server = build_server_node(profile, &loose, &sessions, &[], 1, &[profile]);
        assert_eq!(
            root_server.data().expect("root server").ancestors,
            vec![profile],
            "a server at the profile root still has the profile as its level-0 ancestor"
        );
    }

    #[test]
    fn each_level_draws_one_stroke_per_subtree() {
        // Profile / Production / Web Tier / WEB01 / SQL01 / Loose.
        let profile = NodeId::new_v4();
        let production = NodeId::new_v4();
        let web_tier = NodeId::new_v4();
        let rows = [
            guide_row(0, 8.0, 0.0, &[]),
            guide_row(1, 24.0, 24.0, &[profile]),
            guide_row(2, 40.0, 48.0, &[profile, production]),
            guide_row(3, 56.0, 72.0, &[profile, production, web_tier]),
            guide_row(2, 40.0, 96.0, &[profile, production]),
            guide_row(1, 24.0, 120.0, &[profile]),
        ];
        let runs = guide_runs(&rows);

        assert_eq!(
            runs,
            vec![
                GuideRun {
                    level: 0,
                    x: 8.0,
                    y: 24.0,
                    height: 120.0,
                },
                GuideRun {
                    level: 1,
                    x: 24.0,
                    y: 48.0,
                    height: 72.0,
                },
                GuideRun {
                    level: 2,
                    x: 40.0,
                    y: 72.0,
                    height: 24.0,
                },
            ],
            "the profile column spans every child, Production's stops with SQL01, and \
             Web Tier's single child still gets its parent column"
        );
    }

    #[test]
    fn sibling_subtrees_do_not_share_one_stroke() {
        let profile = NodeId::new_v4();
        let first = NodeId::new_v4();
        let second = NodeId::new_v4();
        // A / A1 / B / B1
        let rows = [
            guide_row(1, 24.0, 0.0, &[profile]),
            guide_row(2, 40.0, 24.0, &[profile, first]),
            guide_row(1, 24.0, 48.0, &[profile]),
            guide_row(2, 40.0, 72.0, &[profile, second]),
        ];
        let runs = guide_runs(&rows);

        let level_one: Vec<&GuideRun> = runs.iter().filter(|run| run.level == 1).collect();
        assert_eq!(level_one.len(), 2, "A1 and B1 belong to different groups");
        assert_eq!((level_one[0].y, level_one[0].height), (24.0, 24.0));
        assert_eq!((level_one[1].y, level_one[1].height), (72.0, 24.0));
        assert!(
            runs.iter()
                .any(|run| run.level == 0 && run.x == 8.0 && run.height == 96.0),
            "level 0 uses the descendants' reserved indent slot"
        );
    }

    #[test]
    fn a_guide_survives_its_parent_scrolling_out_of_view() {
        let profile = NodeId::new_v4();
        let group = NodeId::new_v4();
        // Only the two children are on screen.
        let rows = [
            guide_row(2, 40.0, 0.0, &[profile, group]),
            guide_row(2, 40.0, 24.0, &[profile, group]),
        ];
        let runs = guide_runs(&rows);

        assert_eq!(
            runs.len(),
            2,
            "both the group's column and the profile's column survive"
        );
        assert!(runs.contains(&GuideRun {
            level: 1,
            x: 24.0,
            y: 0.0,
            height: 48.0,
        }));
        assert!(
            runs.contains(&GuideRun {
                level: 0,
                x: 8.0,
                y: 0.0,
                height: 48.0,
            }),
            "both columns stay aligned using the reserved indent slots"
        );
    }

    #[test]
    fn guide_columns_prefer_the_parent_arrow_to_an_indent_slot() {
        let profile = Uuid::new_v4();
        let group = Uuid::new_v4();
        let mut child = guide_row(1, 24.0, 0.0, &[profile]);
        child.slots[0].x = 10.0;
        let mut grandchild = guide_row(2, 40.0, 24.0, &[profile, group]);
        grandchild.slots[0].x = 10.0;
        grandchild.slots[1].x = 26.0;
        // Encounter the fallback indent before the real profile arrow.
        let rows = [child, grandchild, guide_row(0, 8.0, 48.0, &[])];

        let runs = guide_runs(&rows);
        let level0 = runs.iter().find(|run| run.level == 0).expect("level 0");
        assert_eq!(level0.x, 8.0, "the profile arrow wins over the indent");
        let level1 = runs.iter().find(|run| run.level == 1).expect("level 1");
        assert_eq!(level1.x, 24.0, "the group arrow wins over the indent");
    }

    #[test]
    fn a_tree_without_nesting_has_no_guides() {
        let rows = [
            guide_row(1, 24.0, 0.0, &[]),
            guide_row(1, 24.0, 24.0, &[]),
        ];
        assert!(
            guide_runs(&rows).is_empty(),
            "siblings at one depth have no parent column to draw"
        );
        assert!(guide_runs(&[]).is_empty());

        // A collapsed profile keeps its own row but no children, so nothing connects.
        let collapsed = [guide_row(0, 8.0, 0.0, &[])];
        assert!(guide_runs(&collapsed).is_empty());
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
    pub(crate) fn check_display_backed_tree_rows_bind_and_rebind() {
        let mut profile = OpenProfile::create_new(
            "A <B> & C", crate::crypto::ProtectionMode::Unprotected, None,
        ).unwrap();
        profile.dirty = true;
        let mut server = crate::model::ServerNode::new("DC01", "host.invalid", 3389);
        server.server.show_ip_in_tree = true;
        let mut parent_group = GroupNode::new("Parent Group");
        parent_group.servers.push(server);
        let mut sibling_group = GroupNode::new("Sibling Group");
        sibling_group.servers.push(crate::model::ServerNode::new("Nested Server", "nested.invalid", 3389));
        parent_group.groups.push(sibling_group);
        profile.payload.groups.push(parent_group);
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
        let sibling_group = find_label(tree.widget(), "Sibling Group").expect("mapped sibling Group");
        let sibling_server = find_label(tree.widget(), "DC01 (host.invalid)").expect("mapped sibling Server");
        let nested_server = find_label(tree.widget(), "Nested Server").expect("mapped nested Server");
        let x = |label: &gtk4::Label| label.compute_bounds(tree.widget()).unwrap().x();
        assert_eq!(x(&sibling_group), x(&sibling_server), "sibling names share a column");
        assert!(x(&nested_server) > x(&sibling_group), "children retain a deeper indent");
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
        assert!(dot.is_visible(), "a disconnected Server still keeps the icon column aligned");

        // A recycled row must not keep anything from the row it used to show.
        bind_row_widgets(&dot, &name, &status, &icon, Some(data(
            NodeKind::Group, "Lab", "", false, false,
        )));
        assert_eq!(dot.opacity(), 0.0);
        assert!(dot.is_visible(), "Group rows reserve the same space as Servers");
        bind_row_widgets(&dot, &name, &status, &icon, Some(data(
            NodeKind::Profile, "Lab Profile", "", false, false,
        )));
        assert!(!dot.is_visible(), "Profile rows keep their compact layout");
        bind_row_widgets(&dot, &name, &status, &icon, Some(data(
            NodeKind::Server, "DC01", "Live", true, false,
        )));
        assert!(dot.is_visible(), "a Server row claims the slot again");
        assert_eq!(dot.opacity(), 1.0);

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

    #[test]
    fn drop_action_accepts_any_row_in_the_same_profile() {
        let profile = Uuid::new_v4();
        let server = Uuid::new_v4();
        let payload = drag_payload(profile, server, NodeKind::Server);

        let mut group = data(NodeKind::Group, "Prod", "", false, false);
        group.profile_id = profile;
        group.node_id = Uuid::new_v4();
        assert_eq!(drop_action(&payload, &group), Some(server));

        let mut root = data(NodeKind::Profile, "Lab", "", false, false);
        root.profile_id = profile;
        root.node_id = profile;
        assert_eq!(drop_action(&payload, &root), Some(server));

        let mut other_server = data(NodeKind::Server, "Web02", "", false, false);
        other_server.profile_id = profile;
        other_server.node_id = Uuid::new_v4();
        assert_eq!(
            drop_action(&payload, &other_server),
            Some(server),
            "a server row is a slot between items"
        );

        let mut self_target = data(NodeKind::Group, "Self", "", false, false);
        self_target.profile_id = profile;
        self_target.node_id = server;
        assert_eq!(
            drop_action(&payload, &self_target),
            None,
            "a node cannot be dropped on itself"
        );

        let mut foreign = data(NodeKind::Group, "Foreign", "", false, false);
        foreign.profile_id = Uuid::new_v4();
        foreign.node_id = Uuid::new_v4();
        assert_eq!(
            drop_action(&payload, &foreign),
            None,
            "a drop from another profile is ignored"
        );
        assert_eq!(drop_action("nonsense", &group), None);
    }

    #[test]
    fn a_group_drops_into_containers_but_never_between_servers_or_inside_itself() {
        let profile = Uuid::new_v4();
        let outer = Uuid::new_v4();
        let inner = Uuid::new_v4();
        let payload = drag_payload(profile, outer, NodeKind::Group);

        let mut root = data(NodeKind::Profile, "Lab", "", false, false);
        root.profile_id = profile;
        root.node_id = profile;
        assert_eq!(drop_action(&payload, &root), Some(outer), "the profile is a container");

        let mut sibling = data(NodeKind::Group, "Other", "", false, false);
        sibling.profile_id = profile;
        sibling.node_id = Uuid::new_v4();
        assert_eq!(drop_action(&payload, &sibling), Some(outer), "a group holds groups");

        let mut server_row = data(NodeKind::Server, "Web02", "", false, false);
        server_row.profile_id = profile;
        server_row.node_id = Uuid::new_v4();
        assert_eq!(
            drop_action(&payload, &server_row),
            None,
            "a group has no slot between servers"
        );

        // A group that already lives inside `outer` cannot be dropped back into it.
        let mut descendant = data(NodeKind::Group, "Inner", "", false, false);
        descendant.profile_id = profile;
        descendant.node_id = inner;
        descendant.ancestors = vec![profile, outer];
        assert_eq!(
            drop_action(&payload, &descendant),
            None,
            "a group cannot be dropped inside its own subtree"
        );

        // A new target row reuses its own ancestors, so the check must not reject a
        // legitimate sibling just because it has ancestors of its own.
        let mut nested_sibling = data(NodeKind::Group, "Elsewhere", "", false, false);
        nested_sibling.profile_id = profile;
        nested_sibling.node_id = Uuid::new_v4();
        nested_sibling.ancestors = vec![profile, Uuid::new_v4()];
        assert_eq!(drop_action(&payload, &nested_sibling), Some(outer));
    }

    pub(crate) fn check_guide_columns_sit_under_the_expand_arrows() {
        let mut profile =
            OpenProfile::create_new("Lab", crate::crypto::ProtectionMode::Unprotected, None)
                .unwrap();
        let mut group = GroupNode::new("Prod");
        group
            .servers
            .push(crate::model::ServerNode::new("Web01", "10.0.0.10", 3389));
        group
            .servers
            .push(crate::model::ServerNode::new("Web02", "10.0.0.11", 3389));
        profile.payload.groups.push(group);
        let runtime = std::sync::Arc::new(
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap(),
        );
        let (tx, _rx) = async_channel::unbounded();
        let sessions = SessionManager::new(runtime, tx);
        let tree = ServerTreeView::new();
        let window = gtk4::Window::new();
        window.set_default_size(280, 320);
        window.set_child(Some(tree.widget()));
        tree.refresh(&[profile.clone()], &sessions, None);
        window.present();
        while gtk4::glib::MainContext::default().iteration(false) {}

        let guides = tree.painted_guides();
        assert_eq!(guides.len(), 2, "one column each for the profile and group");
        let rows = tree.rows.borrow();
        for (depth, name) in [(0, "Lab"), (1, "Prod")] {
            let expander = rows
                .values()
                .find(|(_, _, data)| data.depth == depth)
                .and_then(|(expander, _, _)| expander.upgrade())
                .unwrap_or_else(|| panic!("missing row for {name}"));
            let arrow = crate::ui::gtk_suite_support::find_widget_where(
                expander.upcast_ref(),
                &mut |widget| widget.css_name() == "expander",
            )
            .unwrap_or_else(|| panic!("missing arrow for {name}"));
            let bounds = arrow.compute_bounds(&tree.scrolled).expect("arrow bounds");
            let arrow_x = f64::from(bounds.x() + bounds.width() / 2.0);
            let (_, guide_x, _, _) = guides
                .iter()
                .find(|(level, _, _, _)| *level == depth)
                .unwrap_or_else(|| panic!("missing guide for {name}"));
            assert_eq!(*guide_x, arrow_x, "dots must align with {name}'s arrow");
        }
    }

    #[test]
    fn box_fill_adapts_a_saved_swatch_to_either_theme() {
        let dark = BoxColor::new(0x4c, 0x44, 0x63);
        let pale = BoxColor::new(0xc9, 0xc0, 0xde);
        let rgb = |color: BoxColor| [color.r, color.g, color.b].map(|c| f64::from(c) / 255.0);
        assert_eq!(box_fill(dark, true), rgb(dark));
        assert_eq!(box_fill(pale, false), rgb(pale));
        assert!(brightness(box_fill(dark, false)) >= 0.71);
        assert!(brightness(box_fill(pale, true)) <= 0.37);
    }

    pub(crate) fn check_boxed_server_colors_follow_theme() {
        let settings = gtk4::Settings::default().unwrap();
        let previous_theme = settings.gtk_theme_name();
        settings.set_gtk_theme_name(Some("Adwaita-dark"));
        let tree = ServerTreeView::new();
        let mut server = data(NodeKind::Server, "Boxed Server", "", true, false);
        server.box_levels.push(BoxLevel {
            profile_id: Uuid::nil(),
            group_id: Uuid::new_v4(),
            top: true,
            bottom: true,
        });
        tree.root_store.append(&TreeNodeObject::new(server, None));
        tree.selection.set_selected(0);
        let window = gtk4::Window::new();
        window.set_child(Some(tree.widget()));
        window.present();
        while glib::MainContext::default().iteration(false) {}

        let label = find_label(tree.widget(), "Boxed Server").expect("boxed Server label");
        let mut dots = Vec::new();
        collect_status_dots(tree.widget(), &mut dots);
        let dot = dots.iter().find(|dot| dot.opacity() > 0.5).expect("connected dot");
        let foreground = |color: gdk::RGBA| {
            brightness([color.red(), color.green(), color.blue()].map(f64::from))
        };
        let green = |color: gdk::RGBA| color.green() > color.red() && color.green() > color.blue();
        assert!(foreground(label.color()) > 0.5);
        assert!(green(dot.color()), "boxed dot remains green in dark mode");

        settings.set_gtk_theme_name(Some("Adwaita"));
        repaint_all_trees();
        while glib::MainContext::default().iteration(false) {}
        assert!(foreground(label.color()) < 0.5, "existing boxed label switches to dark text");
        assert!(green(dot.color()), "boxed dot remains green in light mode");
        window.close();
        settings.set_gtk_theme_name(previous_theme.as_deref());
    }

    pub(crate) fn check_colored_group_boxes_paint_every_row_they_cover() {
        let mut profile = OpenProfile::create_new(
            "Lab",
            crate::crypto::ProtectionMode::Unprotected,
            None,
        )
        .unwrap();
        let mut group = GroupNode::new("Prod");
        group.box_color = Some(BoxColor::new(0x35, 0x84, 0xe4));
        group.servers.push(crate::model::ServerNode::new("Web01", "10.0.0.10", 3389));
        group.servers.push(crate::model::ServerNode::new("Web02", "10.0.0.11", 3389));
        profile.payload.groups.push(group);
        profile.payload.servers.push(crate::model::ServerNode::new(
            "Straight", "10.0.0.12", 3389,
        ));
        let runtime = std::sync::Arc::new(
        tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap(),
        );
        let (tx, _rx) = async_channel::unbounded();
        let sessions = SessionManager::new(runtime, tx);
        let tree = ServerTreeView::new();
        let window = gtk4::Window::new();
        window.set_default_size(280, 320);
        window.set_child(Some(tree.widget()));
        tree.refresh(&[profile.clone()], &sessions, None);
        window.present();
        while gtk4::glib::MainContext::default().iteration(false) {}

        let boxes = tree.row_boxes();
        let levels_of = |label: &str| {
            boxes
                .iter()
                .find(|(name, _)| name == label)
                .map(|(_, levels)| levels.clone())
                .unwrap_or_else(|| panic!("{label} row missing from {boxes:?}"))
        };

        let group_levels = levels_of("Prod");
        assert_eq!(group_levels.len(), 1, "the group carries its own box");
        assert!(group_levels[0].top, "the box opens on the group row");
        assert!(
            !group_levels[0].bottom,
            "the box does not close on its own row while it has contents"
        );

        let first = levels_of("Web01");
        assert_eq!(first.len(), 1, "contents stay inside the box");
        assert!(!first[0].top && !first[0].bottom);

        let last = levels_of("Web02");
        assert!(last[0].bottom, "the box closes on its last row");
        assert!(levels_of("Straight").is_empty(), "a server outside the group carries no box");

        // One rectangle for the whole group, drawn behind every row it covers.
        let group_id = profile.payload.groups[0].id;
        let rects = tree.painted_box_rects(280.0);
        let (_, x, y, width, height) = *rects
            .iter()
            .find(|(id, ..)| *id == group_id)
            .expect("the group box is painted");
        assert_eq!(x, BOX_OUTSET);
        assert!(height > 60.0, "the box spans the group and its two servers: {height}");
        assert!(width > 200.0 && y >= 0.0);

        // Collapsing the group has to shrink its box, or rows below look like they are inside it.
        let group_row = find_label(tree.widget(), "Prod")
            .expect("Prod row")
            .ancestor(gtk4::TreeExpander::static_type())
            .and_downcast::<gtk4::TreeExpander>()
            .and_then(|expander| expander.list_row())
            .expect("Prod list row");
        group_row.set_expanded(false);
        for _ in 0..20 {
            while gtk4::glib::MainContext::default().iteration(false) {}
        }
        let collapsed = tree.painted_box_rects(280.0);
        let (_, _, _, _, collapsed_height) = *collapsed
            .iter()
            .find(|(id, ..)| *id == group_id)
            .expect("the group box is still painted when collapsed");
        assert!(
            collapsed_height < height / 2.0,
            "the box shrinks to the group row: {collapsed_height} vs {height}"
        );
    }

    pub(crate) fn check_rows_carry_drag_and_drop_controllers() {
        let mut profile = OpenProfile::create_new(
            "Lab",
            crate::crypto::ProtectionMode::Unprotected,
            None,
        )
        .unwrap();
        let group = crate::model::GroupNode::new("Prod");
        profile.payload.groups.push(group);
        profile.payload.servers.push(crate::model::ServerNode::new(
            "Web01", "10.0.0.10", 3389,
        ));
        let runtime = std::sync::Arc::new(
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap(),
        );
        let (tx, _rx) = async_channel::unbounded();
        let sessions = SessionManager::new(runtime, tx);
        let tree = ServerTreeView::new();
        tree.set_callbacks(TreeCallbacks {
            on_select: Box::new(|_| {}),
            on_activate_server: Box::new(|_| {}),
            on_context_action: Box::new(|_, _| {}),
            on_move_node: Box::new(|_, _, _| {}),
        });
        let window = gtk4::Window::new();
        window.set_default_size(280, 320);
        window.set_child(Some(tree.widget()));
        tree.refresh(&[profile], &sessions, None);
        window.present();
        while gtk4::glib::MainContext::default().iteration(false) {}

        let mut seen = Vec::new();
        collect_row_labels(tree.widget(), &mut seen);
        let seen: Vec<String> = seen.into_iter().map(|(text, _, _)| text).collect();
        let controllers_of = |text: &str| {
            let label = find_label(tree.widget(), text)
                .unwrap_or_else(|| panic!("{text} row missing; saw {seen:?}"));
            let expander = label
                .ancestor(gtk4::TreeExpander::static_type())
                .and_downcast::<gtk4::TreeExpander>()
                .expect("row expander");
            let controllers = expander.observe_controllers();
            let mut drag_sources = 0;
            let mut drop_targets = 0;
            for i in 0..controllers.n_items() {
                let Some(obj) = controllers.item(i) else {
                    continue;
                };
                if obj.is::<gtk4::DragSource>() {
                    drag_sources += 1;
                }
                if obj.is::<gtk4::DropTarget>() {
                    drop_targets += 1;
                }
            }
            (drag_sources, drop_targets)
        };

        assert_eq!(controllers_of("Lab *"), (1, 1), "profile row");
        assert_eq!(controllers_of("Prod"), (1, 1), "group row");
        assert_eq!(controllers_of("Web01"), (1, 1), "server row");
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
        NodeKind::Group => {
            // A group already at either end of its siblings has nowhere to go, so the
            // entry is left out rather than sitting there doing nothing.
            let (index, count) = data.group_position.unwrap_or((0, 1));
            let mut sections = vec![
                vec![
                    ("Add Subgroup...", TreeContextAction::AddGroup),
                    ("Add Server...", TreeContextAction::AddServer),
                ],
                vec![
                    ("Connect All", TreeContextAction::ConnectAll),
                    ("Disconnect All", TreeContextAction::DisconnectAll),
                ],
            ];
            let mut order = Vec::new();
            if index > 0 {
                order.push(("Move Up", TreeContextAction::MoveGroupUp));
            }
            if index + 1 < count {
                order.push(("Move Down", TreeContextAction::MoveGroupDown));
            }
            if !order.is_empty() {
                sections.push(order);
            }
            sections.push(vec![(
                "Colored Group Box...",
                TreeContextAction::SetBoxColor,
            )]);
            sections.push(vec![
                ("Move to...", TreeContextAction::MoveNode),
                ("Delete Group", TreeContextAction::DeleteNode),
                ("Properties...", TreeContextAction::Properties),
            ]);
            sections
        }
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
                ("Clone", TreeContextAction::CloneNode),
                ("Move to...", TreeContextAction::MoveNode),
            ],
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
