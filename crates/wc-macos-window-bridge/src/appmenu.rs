//! Native macOS Menu Bar D-Bus passthrough (`com.canonical.dbusmenu`,
//! `org.gtk.Menus`, and `org.gtk.Actions`) at `/MenuBar/<pid>` and
//! `/StatusNotifierMenu`.
//!
//! Fetches `AXMenuBar` trees strictly on demand (`AboutToShow` / `GetLayout`
//! cache miss with a short TTL) so idle CPU is 0%, and translates `"clicked"`
//! / `Activate` invocations back into `ax_press_menu_item(host_pid, path)` via
//! `WaycomposeHardwareHelper.app`.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::io;
use std::time::{Duration, Instant};

use crate::dbus_bridge::{DbusMessage, DbusReader, DbusWriter};
use crate::kwin_ipc::json_escape;
use crate::macos_ax::MenuNode;

pub const DBUSMENU_IFACE: &str = "com.canonical.dbusmenu";
pub const GTK_MENUS_IFACE: &str = "org.gtk.Menus";
pub const GTK_ACTIONS_IFACE: &str = "org.gtk.Actions";
pub const DBUS_PROPERTIES_IFACE: &str = "org.freedesktop.DBus.Properties";
pub const DBUS_INTROSPECT_IFACE: &str = "org.freedesktop.DBus.Introspectable";
pub const DBUS_PEER_IFACE: &str = "org.freedesktop.DBus.Peer";

pub const MENUBAR_PATH_PREFIX: &str = "/MenuBar/";
pub const STATUS_NOTIFIER_MENU_PATH: &str = "/StatusNotifierMenu";

/// Short TTL for on-demand `AXMenuBar` caching (0% idle CPU between clicks).
pub const DEFAULT_MENU_CACHE_TTL: Duration = Duration::from_secs(2);

/// Parse a `/MenuBar/<pid>` D-Bus object path into its positive macOS `host_pid`.
pub fn parse_menubar_pid(path: &str) -> Option<i32> {
    let rest = path.strip_prefix(MENUBAR_PATH_PREFIX)?;
    if rest.is_empty() || rest.contains('/') {
        return None;
    }
    let pid: i32 = rest.parse().ok()?;
    (pid > 0).then_some(pid)
}

/// Format the canonical `/MenuBar/<pid>` object path advertised to KWin via
/// `org_kde_kwin_appmenu.set_address`.
pub fn menubar_object_path(host_pid: i32) -> String {
    format!("{MENUBAR_PATH_PREFIX}{host_pid}")
}

/// Outcome of dispatching a D-Bus method call targeting `/MenuBar/<pid>` or
/// `/StatusNotifierMenu`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MenuDbusReply {
    Return {
        signature: Option<&'static str>,
        body: Vec<u8>,
    },
    Error {
        name: &'static str,
        message: String,
    },
}

/// Side-effect requested by a D-Bus menu client (`Event("clicked")` or
/// `org.gtk.Actions.Activate`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MenuActionRequest {
    PressItem { id: u32 },
}

struct CachedMenuEntry {
    items: Vec<MenuNode>,
    revision: u32,
    fetched_at: Instant,
    id_to_path: HashMap<u32, Vec<u32>>,
}

/// Per-PID on-demand cache of macOS `AXMenuBar` trees with a short TTL and
/// monotonic revision counter for `com.canonical.dbusmenu`.
pub struct MenuTreeCache {
    ttl: Duration,
    entries: HashMap<i32, CachedMenuEntry>,
}

impl Default for MenuTreeCache {
    fn default() -> Self {
        Self::new(DEFAULT_MENU_CACHE_TTL)
    }
}

impl MenuTreeCache {
    pub fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            entries: HashMap::new(),
        }
    }

    pub fn invalidate(&mut self, host_pid: i32) {
        self.entries.remove(&host_pid);
    }

    /// Return cached items or fetch fresh ones when missing, expired, or forced.
    /// Returns `(items, revision, changed)`.
    pub fn get_or_refresh<F>(
        &mut self,
        host_pid: i32,
        now: Instant,
        force: bool,
        fetch: F,
    ) -> (&[MenuNode], u32, bool)
    where
        F: FnOnce(i32) -> io::Result<Vec<MenuNode>>,
    {
        let needs_fetch = force
            || match self.entries.get(&host_pid) {
                Some(entry) => now.saturating_duration_since(entry.fetched_at) >= self.ttl,
                None => true,
            };

        let mut changed = false;
        if needs_fetch {
            match fetch(host_pid) {
                Ok(items) => {
                    let prev_rev = self.entries.get(&host_pid).map_or(0, |e| e.revision);
                    let prev_same = self
                        .entries
                        .get(&host_pid)
                        .is_some_and(|e| e.items == items);
                    let revision = if prev_rev == 0 || !prev_same {
                        changed = true;
                        prev_rev.wrapping_add(1).max(1)
                    } else {
                        prev_rev
                    };
                    let mut id_to_path = HashMap::new();
                    index_menu_paths(&items, &mut id_to_path);
                    self.entries.insert(
                        host_pid,
                        CachedMenuEntry {
                            items,
                            revision,
                            fetched_at: now,
                            id_to_path,
                        },
                    );
                }
                Err(_) => {
                    self.entries.entry(host_pid).or_insert_with(|| CachedMenuEntry {
                        items: Vec::new(),
                        revision: 1,
                        fetched_at: now,
                        id_to_path: HashMap::new(),
                    });
                }
            }
        }

        match self.entries.get(&host_pid) {
            Some(entry) => (entry.items.as_slice(), entry.revision, changed),
            None => (&[], 1, false),
        }
    }

    pub fn lookup_path(&self, host_pid: i32, item_id: u32) -> Option<Vec<u32>> {
        self.entries
            .get(&host_pid)
            .and_then(|entry| entry.id_to_path.get(&item_id).cloned())
    }
}

fn index_menu_paths(nodes: &[MenuNode], out: &mut HashMap<u32, Vec<u32>>) {
    for node in nodes {
        out.insert(node.id, node.path.clone());
        index_menu_paths(&node.children, out);
    }
}

fn find_menu_node(nodes: &[MenuNode], target_id: u32) -> Option<&MenuNode> {
    for node in nodes {
        if node.id == target_id {
            return Some(node);
        }
        if let Some(found) = find_menu_node(&node.children, target_id) {
            return Some(found);
        }
    }
    None
}

// -------------------------------------------------- JSON serialization ---

/// Encode a `MenuNode` slice as compact JSON for `org.waycompose.MacWindowBridge.GetAppMenu`.
pub fn encode_menu_nodes_json(items: &[MenuNode]) -> String {
    let mut out = String::from("[");
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_menu_node_json(&mut out, item);
    }
    out.push(']');
    out
}

fn write_menu_node_json(out: &mut String, node: &MenuNode) {
    let _ = write!(out, "{{\"id\":{},\"path\":[", node.id);
    for (i, idx) in node.path.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let _ = write!(out, "{idx}");
    }
    let _ = write!(
        out,
        "],\"label\":{},\"enabled\":{},\"checked\":{},\"is_separator\":{},\"shortcut\":",
        json_escape(&node.label),
        node.enabled,
        node.checked,
        node.is_separator,
    );
    match &node.shortcut {
        Some(sc) => out.push_str(&json_escape(sc)),
        None => out.push_str("null"),
    }
    out.push_str(",\"children\":[");
    for (i, child) in node.children.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        write_menu_node_json(out, child);
    }
    out.push_str("]}");
}

// ----------------------------------------- com.canonical.dbusmenu codec ---

fn parse_shortcut_tokens(shortcut: &str) -> Vec<String> {
    shortcut
        .split('+')
        .filter(|part| !part.is_empty())
        .map(|part| match part {
            "Cmd" | "Command" => "Super".to_string(),
            "Ctrl" => "Control".to_string(),
            other => other.to_string(),
        })
        .collect()
}

fn prop_wanted(filter: &[String], name: &str) -> bool {
    filter.is_empty() || filter.iter().any(|p| p == name)
}

fn write_root_props(w: &mut DbusWriter, filter: &[String]) {
    w.put_array(8, |arr| {
        if prop_wanted(filter, "children-display") {
            arr.put_dict_entry(|d| {
                d.put_string("children-display");
                d.put_variant_string("submenu");
            });
        }
    });
}

fn write_node_props(w: &mut DbusWriter, node: &MenuNode, filter: &[String]) {
    w.put_array(8, |arr| {
        if node.is_separator {
            if prop_wanted(filter, "type") {
                arr.put_dict_entry(|d| {
                    d.put_string("type");
                    d.put_variant_string("separator");
                });
            }
            if prop_wanted(filter, "visible") {
                arr.put_dict_entry(|d| {
                    d.put_string("visible");
                    d.put_variant_bool(true);
                });
            }
            if prop_wanted(filter, "enabled") {
                arr.put_dict_entry(|d| {
                    d.put_string("enabled");
                    d.put_variant_bool(false);
                });
            }
            return;
        }

        if prop_wanted(filter, "label") {
            arr.put_dict_entry(|d| {
                d.put_string("label");
                d.put_variant_string(&node.label);
            });
        }
        if prop_wanted(filter, "enabled") {
            arr.put_dict_entry(|d| {
                d.put_string("enabled");
                d.put_variant_bool(node.enabled);
            });
        }
        if prop_wanted(filter, "visible") {
            arr.put_dict_entry(|d| {
                d.put_string("visible");
                d.put_variant_bool(true);
            });
        }
        if !node.children.is_empty() && prop_wanted(filter, "children-display") {
            arr.put_dict_entry(|d| {
                d.put_string("children-display");
                d.put_variant_string("submenu");
            });
        }
        if node.checked {
            if prop_wanted(filter, "toggle-type") {
                arr.put_dict_entry(|d| {
                    d.put_string("toggle-type");
                    d.put_variant_string("checkmark");
                });
            }
            if prop_wanted(filter, "toggle-state") {
                arr.put_dict_entry(|d| {
                    d.put_string("toggle-state");
                    d.put_variant_i32(1);
                });
            }
        }
        if let Some(ref sc) = node.shortcut
            && prop_wanted(filter, "shortcut")
        {
            let tokens = parse_shortcut_tokens(sc);
            if !tokens.is_empty() {
                arr.put_dict_entry(|d| {
                    d.put_string("shortcut");
                    d.put_variant("aas", |v| {
                        v.put_array(4, |outer| {
                            outer.put_array(4, |inner| {
                                for tok in &tokens {
                                    inner.put_string(tok);
                                }
                            });
                        });
                    });
                });
            }
        }
    });
}

fn write_layout_node(
    w: &mut DbusWriter,
    node: &MenuNode,
    depth: i32,
    filter: &[String],
) {
    w.put_struct(|s| {
        s.put_i32(node.id as i32);
        write_node_props(s, node, filter);
        s.put_array(1, |children_arr| {
            if depth != 0 {
                let next_depth = if depth < 0 { -1 } else { depth - 1 };
                for child in &node.children {
                    children_arr.put_variant("(ia{sv}av)", |v| {
                        write_layout_node(v, child, next_depth, filter);
                    });
                }
            }
        });
    });
}

fn write_layout_root(
    w: &mut DbusWriter,
    items: &[MenuNode],
    depth: i32,
    filter: &[String],
) {
    w.put_struct(|s| {
        s.put_i32(0);
        write_root_props(s, filter);
        s.put_array(1, |children_arr| {
            if depth != 0 {
                let next_depth = if depth < 0 { -1 } else { depth - 1 };
                for child in items {
                    children_arr.put_variant("(ia{sv}av)", |v| {
                        write_layout_node(v, child, next_depth, filter);
                    });
                }
            }
        });
    });
}

fn write_single_property(
    w: &mut DbusWriter,
    node: Option<&MenuNode>,
    is_root: bool,
    prop_name: &str,
) -> bool {
    if is_root {
        if prop_name == "children-display" {
            w.put_variant_string("submenu");
            return true;
        }
        return false;
    }
    let Some(node) = node else {
        return false;
    };
    match prop_name {
        "type" if node.is_separator => {
            w.put_variant_string("separator");
            true
        }
        "label" => {
            w.put_variant_string(&node.label);
            true
        }
        "enabled" => {
            w.put_variant_bool(node.enabled);
            true
        }
        "visible" => {
            w.put_variant_bool(true);
            true
        }
        "children-display" if !node.children.is_empty() => {
            w.put_variant_string("submenu");
            true
        }
        "toggle-type" if node.checked => {
            w.put_variant_string("checkmark");
            true
        }
        "toggle-state" if node.checked => {
            w.put_variant_i32(1);
            true
        }
        _ => false,
    }
}

// ----------------------------------------- org.gtk.Menus / org.gtk.Actions ---

struct GtkMenuSection {
    group_id: u32,
    section_id: u32,
    items: Vec<GtkMenuItem>,
}

struct GtkMenuItem {
    label: String,
    action: Option<String>,
    submenu_group: Option<(u32, u32)>,
}

fn build_gtk_menu_groups(items: &[MenuNode]) -> Vec<GtkMenuSection> {
    let mut sections = Vec::new();
    let mut next_group: u32 = 1;
    let mut top_items = Vec::new();

    for top in items {
        if top.is_separator {
            continue;
        }
        if !top.children.is_empty() {
            let group_id = next_group;
            next_group += 1;
            collect_gtk_submenu(group_id, &top.children, &mut next_group, &mut sections);
            top_items.push(GtkMenuItem {
                label: top.label.clone(),
                action: None,
                submenu_group: Some((group_id, 0)),
            });
        } else {
            top_items.push(GtkMenuItem {
                label: top.label.clone(),
                action: Some(format!("app.menu_{}", top.id)),
                submenu_group: None,
            });
        }
    }

    sections.insert(
        0,
        GtkMenuSection {
            group_id: 0,
            section_id: 0,
            items: top_items,
        },
    );
    sections
}

fn collect_gtk_submenu(
    group_id: u32,
    nodes: &[MenuNode],
    next_group: &mut u32,
    sections: &mut Vec<GtkMenuSection>,
) {
    let mut current_items = Vec::new();
    let mut section_id: u32 = 0;

    for node in nodes {
        if node.is_separator {
            if !current_items.is_empty() {
                sections.push(GtkMenuSection {
                    group_id,
                    section_id,
                    items: std::mem::take(&mut current_items),
                });
                section_id += 1;
            }
            continue;
        }
        if !node.children.is_empty() {
            let child_group = *next_group;
            *next_group += 1;
            collect_gtk_submenu(child_group, &node.children, next_group, sections);
            current_items.push(GtkMenuItem {
                label: node.label.clone(),
                action: None,
                submenu_group: Some((child_group, 0)),
            });
        } else {
            current_items.push(GtkMenuItem {
                label: node.label.clone(),
                action: Some(format!("app.menu_{}", node.id)),
                submenu_group: None,
            });
        }
    }

    sections.push(GtkMenuSection {
        group_id,
        section_id,
        items: current_items,
    });
}

fn collect_gtk_actions<'a>(nodes: &'a [MenuNode], out: &mut Vec<(String, &'a MenuNode)>) {
    for node in nodes {
        if !node.is_separator && node.children.is_empty() {
            out.push((format!("menu_{}", node.id), node));
        }
        collect_gtk_actions(&node.children, out);
    }
}

fn parse_gtk_action_id(name: &str) -> Option<u32> {
    let tail = name
        .strip_prefix("app.")
        .unwrap_or(name)
        .strip_prefix("menu_")?;
    tail.parse().ok()
}

/// Build an `org.gtk.Menus.Changed` signal message for subscribers.
pub fn build_gtk_menus_changed_signal(
    serial: u32,
    object_path: &str,
    items: &[MenuNode],
) -> DbusMessage {
    let sections = build_gtk_menu_groups(items);
    let mut body = DbusWriter::new_le();
    body.put_array(8, |arr| {
        for sec in &sections {
            arr.put_struct(|s| {
                s.put_u32(sec.group_id);
                s.put_u32(sec.section_id);
                s.put_u32(0); // position
                s.put_u32(0); // removed
                s.put_array(4, |items_arr| {
                    for item in &sec.items {
                        write_gtk_menu_item_dict(items_arr, item);
                    }
                });
            });
        }
    });
    DbusMessage::signal(
        serial,
        object_path,
        GTK_MENUS_IFACE,
        "Changed",
        Some("a(uuuuaa{sv})"),
        body.into_bytes(),
    )
}

fn write_gtk_menu_item_dict(w: &mut DbusWriter, item: &GtkMenuItem) {
    w.put_array(8, |dict| {
        dict.put_dict_entry(|d| {
            d.put_string("label");
            d.put_variant_string(&item.label);
        });
        if let Some(ref action) = item.action {
            dict.put_dict_entry(|d| {
                d.put_string("action");
                d.put_variant_string(action);
            });
        }
        if let Some((grp, sec)) = item.submenu_group {
            dict.put_dict_entry(|d| {
                d.put_string(":submenu");
                d.put_variant("(uu)", |v| {
                    v.put_struct(|st| {
                        st.put_u32(grp);
                        st.put_u32(sec);
                    });
                });
            });
        }
    });
}

// -------------------------------------------------- Introspection XML ---

const MENU_INTROSPECT_XML: &str = concat!(
    "<!DOCTYPE node PUBLIC \"-//freedesktop//DTD D-BUS Object Introspection 1.0//EN\"\n",
    " \"http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd\">\n",
    "<node>\n",
    "  <interface name=\"com.canonical.dbusmenu\">\n",
    "    <method name=\"GetLayout\">\n",
    "      <arg name=\"parentId\" type=\"i\" direction=\"in\"/>\n",
    "      <arg name=\"recursionDepth\" type=\"i\" direction=\"in\"/>\n",
    "      <arg name=\"propertyNames\" type=\"as\" direction=\"in\"/>\n",
    "      <arg name=\"revision\" type=\"u\" direction=\"out\"/>\n",
    "      <arg name=\"layout\" type=\"(ia{sv}av)\" direction=\"out\"/>\n",
    "    </method>\n",
    "    <method name=\"GetGroupProperties\">\n",
    "      <arg name=\"ids\" type=\"ai\" direction=\"in\"/>\n",
    "      <arg name=\"propertyNames\" type=\"as\" direction=\"in\"/>\n",
    "      <arg name=\"properties\" type=\"a(ia{sv})\" direction=\"out\"/>\n",
    "    </method>\n",
    "    <method name=\"GetProperty\">\n",
    "      <arg name=\"id\" type=\"i\" direction=\"in\"/>\n",
    "      <arg name=\"name\" type=\"s\" direction=\"in\"/>\n",
    "      <arg name=\"value\" type=\"v\" direction=\"out\"/>\n",
    "    </method>\n",
    "    <method name=\"Event\">\n",
    "      <arg name=\"id\" type=\"i\" direction=\"in\"/>\n",
    "      <arg name=\"eventId\" type=\"s\" direction=\"in\"/>\n",
    "      <arg name=\"data\" type=\"v\" direction=\"in\"/>\n",
    "      <arg name=\"timestamp\" type=\"u\" direction=\"in\"/>\n",
    "    </method>\n",
    "    <method name=\"EventGroup\">\n",
    "      <arg name=\"events\" type=\"a(isvu)\" direction=\"in\"/>\n",
    "      <arg name=\"idErrors\" type=\"ai\" direction=\"out\"/>\n",
    "    </method>\n",
    "    <method name=\"AboutToShow\">\n",
    "      <arg name=\"id\" type=\"i\" direction=\"in\"/>\n",
    "      <arg name=\"needUpdate\" type=\"b\" direction=\"out\"/>\n",
    "    </method>\n",
    "    <property name=\"Version\" type=\"u\" access=\"read\"/>\n",
    "    <property name=\"TextDirection\" type=\"s\" access=\"read\"/>\n",
    "    <property name=\"Status\" type=\"s\" access=\"read\"/>\n",
    "    <property name=\"IconThemePath\" type=\"as\" access=\"read\"/>\n",
    "    <signal name=\"LayoutUpdated\">\n",
    "      <arg name=\"revision\" type=\"u\"/>\n",
    "      <arg name=\"parent\" type=\"i\"/>\n",
    "    </signal>\n",
    "  </interface>\n",
    "  <interface name=\"org.gtk.Menus\">\n",
    "    <method name=\"Start\">\n",
    "      <arg name=\"groups\" type=\"au\" direction=\"in\"/>\n",
    "      <arg name=\"content\" type=\"a(uuaa{sv})\" direction=\"out\"/>\n",
    "    </method>\n",
    "    <method name=\"End\">\n",
    "      <arg name=\"groups\" type=\"au\" direction=\"in\"/>\n",
    "    </method>\n",
    "    <signal name=\"Changed\">\n",
    "      <arg name=\"changes\" type=\"a(uuuuaa{sv})\"/>\n",
    "    </signal>\n",
    "  </interface>\n",
    "  <interface name=\"org.gtk.Actions\">\n",
    "    <method name=\"List\">\n",
    "      <arg name=\"list\" type=\"as\" direction=\"out\"/>\n",
    "    </method>\n",
    "    <method name=\"DescribeAll\">\n",
    "      <arg name=\"descriptions\" type=\"a{s(bgav)}\" direction=\"out\"/>\n",
    "    </method>\n",
    "    <method name=\"Describe\">\n",
    "      <arg name=\"action_name\" type=\"s\" direction=\"in\"/>\n",
    "      <arg name=\"description\" type=\"(bgav)\" direction=\"out\"/>\n",
    "    </method>\n",
    "    <method name=\"Activate\">\n",
    "      <arg name=\"action_name\" type=\"s\" direction=\"in\"/>\n",
    "      <arg name=\"parameter\" type=\"av\" direction=\"in\"/>\n",
    "      <arg name=\"platform_data\" type=\"a{sv}\" direction=\"in\"/>\n",
    "    </method>\n",
    "  </interface>\n",
    "  <interface name=\"org.freedesktop.DBus.Properties\">\n",
    "    <method name=\"Get\">\n",
    "      <arg name=\"interface_name\" type=\"s\" direction=\"in\"/>\n",
    "      <arg name=\"property_name\" type=\"s\" direction=\"in\"/>\n",
    "      <arg name=\"value\" type=\"v\" direction=\"out\"/>\n",
    "    </method>\n",
    "    <method name=\"GetAll\">\n",
    "      <arg name=\"interface_name\" type=\"s\" direction=\"in\"/>\n",
    "      <arg name=\"props\" type=\"a{sv}\" direction=\"out\"/>\n",
    "    </method>\n",
    "  </interface>\n",
    "  <interface name=\"org.freedesktop.DBus.Peer\">\n",
    "    <method name=\"Ping\"/>\n",
    "  </interface>\n",
    "  <interface name=\"org.freedesktop.DBus.Introspectable\">\n",
    "    <method name=\"Introspect\">\n",
    "      <arg name=\"xml\" type=\"s\" direction=\"out\"/>\n",
    "    </method>\n",
    "  </interface>\n",
    "</node>\n",
);

// --------------------------------------------- Unified D-Bus dispatcher ---

/// Dispatch any `com.canonical.dbusmenu`, `org.gtk.Menus`, `org.gtk.Actions`,
/// `org.freedesktop.DBus.Properties`, `Peer`, or `Introspectable` method call
/// against a menu tree (`items`, `revision`).
///
/// Returns `(reply, actions_to_execute)`.
pub fn dispatch_menu_dbus_call(
    msg: &DbusMessage,
    items: &[MenuNode],
    revision: u32,
    about_to_show_changed: bool,
) -> (MenuDbusReply, Vec<MenuActionRequest>) {
    let iface = msg.interface.as_deref().unwrap_or("");
    let member = msg.member.as_deref().unwrap_or("");
    let mut actions = Vec::new();

    if iface == DBUS_PEER_IFACE {
        return match member {
            "Ping" => (
                MenuDbusReply::Return {
                    signature: None,
                    body: Vec::new(),
                },
                actions,
            ),
            "GetMachineId" => {
                let mut w = DbusWriter::new_le();
                w.put_string("waycompose0000000000000000000000");
                (
                    MenuDbusReply::Return {
                        signature: Some("s"),
                        body: w.into_bytes(),
                    },
                    actions,
                )
            }
            _ => (
                MenuDbusReply::Error {
                    name: "org.freedesktop.DBus.Error.UnknownMethod",
                    message: format!("unknown Peer method {member}"),
                },
                actions,
            ),
        };
    }

    if iface == DBUS_INTROSPECT_IFACE && member == "Introspect" {
        let mut w = DbusWriter::new_le();
        w.put_string(MENU_INTROSPECT_XML);
        return (
            MenuDbusReply::Return {
                signature: Some("s"),
                body: w.into_bytes(),
            },
            actions,
        );
    }

    if iface == DBUS_PROPERTIES_IFACE {
        return (handle_dbusmenu_properties(msg, member), actions);
    }

    if iface == GTK_MENUS_IFACE {
        return (handle_gtk_menus(msg, member, items), actions);
    }

    if iface == GTK_ACTIONS_IFACE {
        let reply = handle_gtk_actions(msg, member, items, &mut actions);
        return (reply, actions);
    }

    if iface == DBUSMENU_IFACE || iface.is_empty() {
        let reply = handle_canonical_dbusmenu(
            msg,
            member,
            items,
            revision,
            about_to_show_changed,
            &mut actions,
        );
        return (reply, actions);
    }

    (
        MenuDbusReply::Error {
            name: "org.freedesktop.DBus.Error.UnknownInterface",
            message: format!("unknown interface {iface:?}"),
        },
        actions,
    )
}

fn handle_dbusmenu_properties(msg: &DbusMessage, member: &str) -> MenuDbusReply {
    let mut r = DbusReader::new(&msg.body, msg.endian);
    match member {
        "Get" => {
            let Ok(target_iface) = r.get_string() else {
                return MenuDbusReply::Error {
                    name: "org.freedesktop.DBus.Error.InvalidArgs",
                    message: "Properties.Get missing interface".to_string(),
                };
            };
            let Ok(prop) = r.get_string() else {
                return MenuDbusReply::Error {
                    name: "org.freedesktop.DBus.Error.InvalidArgs",
                    message: "Properties.Get missing property".to_string(),
                };
            };
            if target_iface != DBUSMENU_IFACE && !target_iface.is_empty() {
                return MenuDbusReply::Error {
                    name: "org.freedesktop.DBus.Error.UnknownInterface",
                    message: format!("unknown properties interface {target_iface}"),
                };
            }
            let mut w = DbusWriter::new_le();
            match prop.as_str() {
                "Version" => w.put_variant_u32(3),
                "TextDirection" => w.put_variant_string("ltr"),
                "Status" => w.put_variant_string("normal"),
                "IconThemePath" => w.put_variant_string_array(&[]),
                _ => {
                    return MenuDbusReply::Error {
                        name: "org.freedesktop.DBus.Error.UnknownProperty",
                        message: format!("unknown dbusmenu property {prop}"),
                    };
                }
            }
            MenuDbusReply::Return {
                signature: Some("v"),
                body: w.into_bytes(),
            }
        }
        "GetAll" => {
            let mut w = DbusWriter::new_le();
            w.put_array(8, |arr| {
                arr.put_dict_entry(|d| {
                    d.put_string("Version");
                    d.put_variant_u32(3);
                });
                arr.put_dict_entry(|d| {
                    d.put_string("TextDirection");
                    d.put_variant_string("ltr");
                });
                arr.put_dict_entry(|d| {
                    d.put_string("Status");
                    d.put_variant_string("normal");
                });
                arr.put_dict_entry(|d| {
                    d.put_string("IconThemePath");
                    d.put_variant_string_array(&[]);
                });
            });
            MenuDbusReply::Return {
                signature: Some("a{sv}"),
                body: w.into_bytes(),
            }
        }
        _ => MenuDbusReply::Error {
            name: "org.freedesktop.DBus.Error.UnknownMethod",
            message: format!("unknown Properties method {member}"),
        },
    }
}

fn handle_canonical_dbusmenu(
    msg: &DbusMessage,
    member: &str,
    items: &[MenuNode],
    revision: u32,
    about_to_show_changed: bool,
    actions: &mut Vec<MenuActionRequest>,
) -> MenuDbusReply {
    let mut r = DbusReader::new(&msg.body, msg.endian);
    match member {
        "GetLayout" => {
            let parsed = (|| -> io::Result<(i32, i32, Vec<String>)> {
                let parent_id = r.get_i32()?;
                let recursion_depth = r.get_i32()?;
                let prop_names = r.get_string_array()?;
                Ok((parent_id, recursion_depth, prop_names))
            })();
            let Ok((parent_id, recursion_depth, prop_names)) = parsed else {
                return MenuDbusReply::Error {
                    name: "org.freedesktop.DBus.Error.InvalidArgs",
                    message: "GetLayout decode failed".to_string(),
                };
            };
            let mut w = DbusWriter::new_le();
            w.put_u32(revision.max(1));
            if parent_id <= 0 {
                write_layout_root(&mut w, items, recursion_depth, &prop_names);
            } else if let Some(node) = find_menu_node(items, parent_id as u32) {
                write_layout_node(&mut w, node, recursion_depth, &prop_names);
            } else {
                // Unknown parent -> empty stub node so clients don't crash.
                w.put_struct(|s| {
                    s.put_i32(parent_id);
                    s.put_array(8, |_| {});
                    s.put_array(1, |_| {});
                });
            }
            MenuDbusReply::Return {
                signature: Some("u(ia{sv}av)"),
                body: w.into_bytes(),
            }
        }
        "GetGroupProperties" => {
            let parsed = (|| -> io::Result<(Vec<i32>, Vec<String>)> {
                let ids = r.get_i32_array()?;
                let prop_names = r.get_string_array()?;
                Ok((ids, prop_names))
            })();
            let Ok((ids, prop_names)) = parsed else {
                return MenuDbusReply::Error {
                    name: "org.freedesktop.DBus.Error.InvalidArgs",
                    message: "GetGroupProperties decode failed".to_string(),
                };
            };
            let mut w = DbusWriter::new_le();
            w.put_array(8, |arr| {
                for id in ids {
                    if id == 0 {
                        arr.put_struct(|s| {
                            s.put_i32(0);
                            write_root_props(s, &prop_names);
                        });
                    } else if id > 0
                        && let Some(node) = find_menu_node(items, id as u32)
                    {
                        arr.put_struct(|s| {
                            s.put_i32(id);
                            write_node_props(s, node, &prop_names);
                        });
                    }
                }
            });
            MenuDbusReply::Return {
                signature: Some("a(ia{sv})"),
                body: w.into_bytes(),
            }
        }
        "GetProperty" => {
            let parsed = (|| -> io::Result<(i32, String)> {
                let id = r.get_i32()?;
                let name = r.get_string()?;
                Ok((id, name))
            })();
            let Ok((id, name)) = parsed else {
                return MenuDbusReply::Error {
                    name: "org.freedesktop.DBus.Error.InvalidArgs",
                    message: "GetProperty decode failed".to_string(),
                };
            };
            let mut w = DbusWriter::new_le();
            let node = if id > 0 {
                find_menu_node(items, id as u32)
            } else {
                None
            };
            if write_single_property(&mut w, node, id == 0, &name) {
                MenuDbusReply::Return {
                    signature: Some("v"),
                    body: w.into_bytes(),
                }
            } else {
                MenuDbusReply::Error {
                    name: "org.freedesktop.DBus.Error.InvalidArgs",
                    message: format!("property {name:?} unavailable for menu item {id}"),
                }
            }
        }
        "Event" => {
            let parsed = (|| -> io::Result<(i32, String)> {
                let id = r.get_i32()?;
                let event_id = r.get_string()?;
                let _ = r.skip_variant();
                let _ = r.get_u32();
                Ok((id, event_id))
            })();
            let Ok((id, event_id)) = parsed else {
                return MenuDbusReply::Error {
                    name: "org.freedesktop.DBus.Error.InvalidArgs",
                    message: "Event decode failed".to_string(),
                };
            };
            if event_id == "clicked" && id > 0 {
                actions.push(MenuActionRequest::PressItem { id: id as u32 });
            }
            MenuDbusReply::Return {
                signature: None,
                body: Vec::new(),
            }
        }
        "EventGroup" => {
            let parsed = (|| -> io::Result<Vec<(i32, String)>> {
                let byte_len = r.get_u32()? as usize;
                r.align(8)?;
                let end = r.position().checked_add(byte_len).ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "EventGroup length overflow")
                })?;
                if end > r.len() {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated EventGroup array",
                    ));
                }
                let mut evs = Vec::new();
                while r.position() < end {
                    r.align(8)?;
                    let id = r.get_i32()?;
                    let event_id = r.get_string()?;
                    r.skip_variant()?;
                    let _ts = r.get_u32()?;
                    evs.push((id, event_id));
                }
                if r.position() != end {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "EventGroup array boundary mismatch",
                    ));
                }
                Ok(evs)
            })();
            let Ok(evs) = parsed else {
                return MenuDbusReply::Error {
                    name: "org.freedesktop.DBus.Error.InvalidArgs",
                    message: "EventGroup decode failed".to_string(),
                };
            };
            for (id, event_id) in evs {
                if event_id == "clicked" && id > 0 {
                    actions.push(MenuActionRequest::PressItem { id: id as u32 });
                }
            }
            let mut w = DbusWriter::new_le();
            w.put_array(4, |_| {}); // empty idErrors array
            MenuDbusReply::Return {
                signature: Some("ai"),
                body: w.into_bytes(),
            }
        }
        "AboutToShow" => {
            let mut w = DbusWriter::new_le();
            w.put_bool(about_to_show_changed);
            MenuDbusReply::Return {
                signature: Some("b"),
                body: w.into_bytes(),
            }
        }
        "AboutToShowGroup" => {
            let mut w = DbusWriter::new_le();
            w.put_array(4, |_| {}); // updatesNeeded
            w.put_array(4, |_| {}); // idErrors
            MenuDbusReply::Return {
                signature: Some("aiai"),
                body: w.into_bytes(),
            }
        }
        _ => MenuDbusReply::Error {
            name: "org.freedesktop.DBus.Error.UnknownMethod",
            message: format!("unknown dbusmenu method {member:?}"),
        },
    }
}

fn handle_gtk_menus(msg: &DbusMessage, member: &str, items: &[MenuNode]) -> MenuDbusReply {
    let mut r = DbusReader::new(&msg.body, msg.endian);
    match member {
        "Start" => {
            let requested = r.get_u32_array().unwrap_or_default();
            let sections = build_gtk_menu_groups(items);
            let mut w = DbusWriter::new_le();
            w.put_array(8, |arr| {
                for sec in &sections {
                    if !requested.is_empty() && !requested.contains(&sec.group_id) {
                        continue;
                    }
                    arr.put_struct(|s| {
                        s.put_u32(sec.group_id);
                        s.put_u32(sec.section_id);
                        s.put_array(4, |items_arr| {
                            for item in &sec.items {
                                write_gtk_menu_item_dict(items_arr, item);
                            }
                        });
                    });
                }
            });
            MenuDbusReply::Return {
                signature: Some("a(uuaa{sv})"),
                body: w.into_bytes(),
            }
        }
        "End" => MenuDbusReply::Return {
            signature: None,
            body: Vec::new(),
        },
        _ => MenuDbusReply::Error {
            name: "org.freedesktop.DBus.Error.UnknownMethod",
            message: format!("unknown org.gtk.Menus method {member:?}"),
        },
    }
}

fn handle_gtk_actions(
    msg: &DbusMessage,
    member: &str,
    items: &[MenuNode],
    actions: &mut Vec<MenuActionRequest>,
) -> MenuDbusReply {
    let mut r = DbusReader::new(&msg.body, msg.endian);
    let mut all = Vec::new();
    collect_gtk_actions(items, &mut all);
    match member {
        "List" => {
            let mut w = DbusWriter::new_le();
            w.put_array(4, |arr| {
                for (name, _) in &all {
                    arr.put_string(name);
                }
            });
            MenuDbusReply::Return {
                signature: Some("as"),
                body: w.into_bytes(),
            }
        }
        "DescribeAll" => {
            let mut w = DbusWriter::new_le();
            w.put_array(8, |arr| {
                for (name, node) in &all {
                    arr.put_dict_entry(|d| {
                        d.put_string(name);
                        d.put_struct(|st| {
                            st.put_bool(node.enabled);
                            st.put_signature("");
                            st.put_array(1, |_| {});
                        });
                    });
                }
            });
            MenuDbusReply::Return {
                signature: Some("a{s(bgav)}"),
                body: w.into_bytes(),
            }
        }
        "Describe" => {
            let Ok(action_name) = r.get_string() else {
                return MenuDbusReply::Error {
                    name: "org.freedesktop.DBus.Error.InvalidArgs",
                    message: "Describe missing action_name".to_string(),
                };
            };
            let enabled = all
                .iter()
                .find(|(n, _)| n == &action_name)
                .is_some_and(|(_, node)| node.enabled);
            let mut w = DbusWriter::new_le();
            w.put_struct(|st| {
                st.put_bool(enabled);
                st.put_signature("");
                st.put_array(1, |_| {});
            });
            MenuDbusReply::Return {
                signature: Some("(bgav)"),
                body: w.into_bytes(),
            }
        }
        "Activate" => {
            let Ok(action_name) = r.get_string() else {
                return MenuDbusReply::Error {
                    name: "org.freedesktop.DBus.Error.InvalidArgs",
                    message: "Activate missing action_name".to_string(),
                };
            };
            if let Some(id) = parse_gtk_action_id(&action_name) {
                actions.push(MenuActionRequest::PressItem { id });
            }
            MenuDbusReply::Return {
                signature: None,
                body: Vec::new(),
            }
        }
        _ => MenuDbusReply::Error {
            name: "org.freedesktop.DBus.Error.UnknownMethod",
            message: format!("unknown org.gtk.Actions method {member:?}"),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dbus_bridge::Endian;

    fn sample_menu() -> Vec<MenuNode> {
        vec![MenuNode {
            id: 1,
            path: vec![2],
            label: "File".to_string(),
            enabled: true,
            checked: false,
            is_separator: false,
            shortcut: None,
            children: vec![
                MenuNode {
                    id: 2,
                    path: vec![2, 0],
                    label: "New Window".to_string(),
                    enabled: true,
                    checked: false,
                    is_separator: false,
                    shortcut: Some("Cmd+N".to_string()),
                    children: Vec::new(),
                },
                MenuNode {
                    id: 3,
                    path: vec![2, 1],
                    label: String::new(),
                    enabled: false,
                    checked: false,
                    is_separator: true,
                    shortcut: None,
                    children: Vec::new(),
                },
                MenuNode {
                    id: 4,
                    path: vec![2, 2],
                    label: "Show Tab Bar".to_string(),
                    enabled: true,
                    checked: true,
                    is_separator: false,
                    shortcut: Some("Shift+Cmd+T".to_string()),
                    children: Vec::new(),
                },
            ],
        }]
    }

    #[test]
    fn parse_menubar_path_validates_positive_pid() {
        assert_eq!(parse_menubar_pid("/MenuBar/4242"), Some(4242));
        assert_eq!(parse_menubar_pid("/MenuBar/0"), None);
        assert_eq!(parse_menubar_pid("/MenuBar/-5"), None);
        assert_eq!(parse_menubar_pid("/MenuBar/42/extra"), None);
        assert_eq!(parse_menubar_pid("/StatusNotifierMenu"), None);
    }

    #[test]
    fn dbusmenu_get_layout_about_to_show_and_event_clicked_roundtrip() {
        let mut cache = MenuTreeCache::new(Duration::from_secs(2));
        let t0 = Instant::now();
        let mut fetches = 0usize;

        // First call fetches and caches.
        let (items, rev, changed) = cache.get_or_refresh(5150, t0, false, |_| {
            fetches += 1;
            Ok(sample_menu())
        });
        assert_eq!(fetches, 1);
        assert_eq!(rev, 1);
        assert!(changed);
        assert_eq!(items.len(), 1);

        // Within TTL, no redundant AX fetch.
        let (_, rev2, changed2) = cache.get_or_refresh(5150, t0 + Duration::from_millis(500), false, |_| {
            fetches += 1;
            Ok(sample_menu())
        });
        assert_eq!(fetches, 1);
        assert_eq!(rev2, 1);
        assert!(!changed2);

        // AboutToShow forces refresh.
        let (items_owned, rev3, changed3) = {
            let (it, r, c) = cache.get_or_refresh(5150, t0 + Duration::from_secs(3), true, |_| {
                fetches += 1;
                Ok(sample_menu())
            });
            (it.to_vec(), r, c)
        };
        assert_eq!(fetches, 2);
        assert_eq!(rev3, 1);
        assert!(!changed3);

        // Dispatch AboutToShow(0) -> returns bool.
        let mut about_body = DbusWriter::new_le();
        about_body.put_i32(0);
        let about_msg = DbusMessage::method_call(
            1,
            "org.waycompose.MacWindowBridge",
            "/MenuBar/5150",
            DBUSMENU_IFACE,
            "AboutToShow",
            Some("i"),
            about_body.into_bytes(),
        );
        let (reply, acts) = dispatch_menu_dbus_call(&about_msg, &items_owned, rev3, true);
        assert!(acts.is_empty());
        let MenuDbusReply::Return { signature, body } = reply else {
            panic!("expected Return");
        };
        assert_eq!(signature, Some("b"));
        let mut r = DbusReader::new(&body, Endian::Little);
        assert!(r.get_bool().unwrap());

        // Dispatch GetLayout(0, -1, []) -> decodes valid (u, (ia{sv}av)).
        let mut layout_body = DbusWriter::new_le();
        layout_body.put_i32(0);
        layout_body.put_i32(-1);
        layout_body.put_string_array(&[]);
        let layout_msg = DbusMessage::method_call(
            2,
            "org.waycompose.MacWindowBridge",
            "/MenuBar/5150",
            DBUSMENU_IFACE,
            "GetLayout",
            Some("iias"),
            layout_body.into_bytes(),
        );
        let (reply, _) = dispatch_menu_dbus_call(&layout_msg, &items_owned, rev3, false);
        let MenuDbusReply::Return { signature, body } = reply else {
            panic!("expected GetLayout Return");
        };
        assert_eq!(signature, Some("u(ia{sv}av)"));
        let mut r = DbusReader::new(&body, Endian::Little);
        assert_eq!(r.get_u32().unwrap(), 1);
        r.align(8).unwrap();
        assert_eq!(r.get_i32().unwrap(), 0); // root id 0

        // Dispatch Event(2, "clicked", variant(0), 0) -> resolves exact AX path [2, 0].
        let mut ev_body = DbusWriter::new_le();
        ev_body.put_i32(2);
        ev_body.put_string("clicked");
        ev_body.put_variant_i32(0);
        ev_body.put_u32(0);
        let ev_msg = DbusMessage::method_call(
            3,
            "org.waycompose.MacWindowBridge",
            "/MenuBar/5150",
            DBUSMENU_IFACE,
            "Event",
            Some("isvu"),
            ev_body.into_bytes(),
        );
        let (reply, acts) = dispatch_menu_dbus_call(&ev_msg, &items_owned, rev3, false);
        assert!(matches!(reply, MenuDbusReply::Return { signature: None, .. }));
        assert_eq!(acts, vec![MenuActionRequest::PressItem { id: 2 }]);
        assert_eq!(cache.lookup_path(5150, 2), Some(vec![2, 0]));
    }

    #[test]
    fn gtk_menus_and_actions_expose_and_activate_items() {
        let items = sample_menu();

        let mut start_body = DbusWriter::new_le();
        start_body.put_array(4, |a| a.put_u32(0));
        let start_msg = DbusMessage::method_call(
            10,
            "org.waycompose.MacWindowBridge",
            "/MenuBar/5150",
            GTK_MENUS_IFACE,
            "Start",
            Some("au"),
            start_body.into_bytes(),
        );
        let (reply, _) = dispatch_menu_dbus_call(&start_msg, &items, 1, false);
        assert!(matches!(
            reply,
            MenuDbusReply::Return {
                signature: Some("a(uuaa{sv})"),
                ..
            }
        ));

        let list_msg = DbusMessage::method_call(
            11,
            "org.waycompose.MacWindowBridge",
            "/MenuBar/5150",
            GTK_ACTIONS_IFACE,
            "List",
            None,
            Vec::new(),
        );
        let (reply, _) = dispatch_menu_dbus_call(&list_msg, &items, 1, false);
        let MenuDbusReply::Return { body, .. } = reply else {
            panic!("expected List return");
        };
        let mut r = DbusReader::new(&body, Endian::Little);
        assert_eq!(r.get_string_array().unwrap(), vec!["menu_2", "menu_4"]);

        let mut act_body = DbusWriter::new_le();
        act_body.put_string("menu_4");
        act_body.put_array(1, |_| {});
        act_body.put_array(8, |_| {});
        let act_msg = DbusMessage::method_call(
            12,
            "org.waycompose.MacWindowBridge",
            "/MenuBar/5150",
            GTK_ACTIONS_IFACE,
            "Activate",
            Some("sava{sv}"),
            act_body.into_bytes(),
        );
        let (_, acts) = dispatch_menu_dbus_call(&act_msg, &items, 1, false);
        assert_eq!(acts, vec![MenuActionRequest::PressItem { id: 4 }]);
    }

    #[test]
    fn dbusmenu_properties_return_version_3_ltr_normal() {
        let mut get_body = DbusWriter::new_le();
        get_body.put_string(DBUSMENU_IFACE);
        get_body.put_string("Version");
        let get_msg = DbusMessage::method_call(
            20,
            "org.waycompose.MacWindowBridge",
            "/MenuBar/5150",
            DBUS_PROPERTIES_IFACE,
            "Get",
            Some("ss"),
            get_body.into_bytes(),
        );
        let (reply, _) = dispatch_menu_dbus_call(&get_msg, &[], 1, false);
        let MenuDbusReply::Return { signature, body } = reply else {
            panic!("expected property return");
        };
        assert_eq!(signature, Some("v"));
        let mut r = DbusReader::new(&body, Endian::Little);
        assert_eq!(r.get_signature().unwrap(), "u");
        assert_eq!(r.get_u32().unwrap(), 3);
    }
}
