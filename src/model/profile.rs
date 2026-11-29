use std::fmt;

use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::settings::{EncryptedBlob, NodeSettings, ServerIdentity};

pub type NodeId = Uuid;

/// Kind of node in the tree hierarchy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeKind {
    Profile,
    Group,
    Server,
}

/// Permanently trusted TLS certificate stored inside the portable profile file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedCert {
    pub host: String,
    pub port: u16,
    pub sha256_fingerprint: String,
    pub subject: String,
    pub trusted_at_utc: String,
}

/// Location of a stored credential inside a Profile, in terms safe to show to a user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CredentialLocation {
    Profile { name: String },
    Group { path: String },
    Server { display_name: String, host: String },
}

impl fmt::Display for CredentialLocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Profile { name } => write!(f, "Profile \"{name}\""),
            Self::Group { path } => write!(f, "Group \"{path}\""),
            Self::Server { display_name, host } if display_name == host => {
                write!(f, "Server \"{host}\"")
            }
            Self::Server { display_name, host } => {
                write!(f, "Server \"{display_name}\" ({host})")
            }
        }
    }
}

/// A credential blob stored at one node, with enough identity to report where it came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredCredential<'a> {
    pub location: CredentialLocation,
    pub password: &'a EncryptedBlob,
}

/// Result of an attempt to reparent a node inside the profile tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MoveOutcome {
    /// The node was detached and reattached under the requested parent.
    Moved,
    /// The node already lived there, so nothing changed.
    Unchanged,
    /// The destination is the node itself or one of its descendants.
    Cycle,
    /// The node or the destination group does not exist in this profile.
    Missing,
}

fn default_true() -> bool {
    true
}

/// Leaf server node inside a group or directly under a profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerNode {
    pub id: NodeId,
    pub server: ServerIdentity,
    #[serde(default)]
    pub settings: NodeSettings,
}

impl ServerNode {
    #[must_use]
    pub fn new(display_name: impl Into<String>, host: impl Into<String>, port: u16) -> Self {
        Self {
            id: Uuid::new_v4(),
            server: ServerIdentity {
                host: host.into(),
                port,
                display_name: display_name.into(),
                show_ip_in_tree: false,
            },
            settings: NodeSettings::default(),
        }
    }
}

/// Color of the box drawn behind a Group and its contents.
///
/// Stored as plain channels rather than a palette index: the color comes from a real color
/// picker, so it can be anything. It is saved in the profile as `{r, g, b}`; the tree
/// adjusts the displayed fill as needed for contrast without changing these channels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoxColor {
    pub r: u8,
    pub g: u8,
    pub b: u8,
}

impl BoxColor {
    #[must_use]
    pub fn new(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b }
    }
}

/// Collapsible folder node containing subgroups and servers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupNode {
    pub id: NodeId,
    pub name: String,
    #[serde(default = "default_true")]
    pub expanded: bool,
    #[serde(default)]
    pub settings: NodeSettings,
    /// Optional colored box drawn behind this group and everything inside it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub box_color: Option<BoxColor>,
    #[serde(default)]
    pub groups: Vec<GroupNode>,
    #[serde(default)]
    pub servers: Vec<ServerNode>,
}

impl GroupNode {
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            id: Uuid::new_v4(),
            name: name.into(),
            expanded: true,
            settings: NodeSettings::default(),
            box_color: None,
            groups: Vec::new(),
            servers: Vec::new(),
        }
    }

    pub fn canonicalize(&mut self) {
        self.settings.canonicalize();
        self.box_color = self.box_color.take();
        for group in &mut self.groups {
            group.canonicalize();
        }
        for server in &mut self.servers {
            server.settings.canonicalize();
        }
    }
}

/// Root portable profile payload containing the full tree hierarchy, settings, and trust store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfilePayload {
    pub name: String,
    #[serde(default = "default_true")]
    pub expanded: bool,
    #[serde(default = "NodeSettings::root_default")]
    pub settings: NodeSettings,
    #[serde(default)]
    pub groups: Vec<GroupNode>,
    #[serde(default)]
    pub servers: Vec<ServerNode>,
    #[serde(default)]
    pub trusted_certs: Vec<TrustedCert>,
}

impl ProfilePayload {
    #[must_use]
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            expanded: true,
            settings: NodeSettings::root_default(),
            groups: Vec::new(),
            servers: Vec::new(),
            trusted_certs: Vec::new(),
        }
    }

    /// Upgrade any legacy fields across the entire tree so subsequent saves write the
    /// current canonical representation.
    pub fn canonicalize(&mut self) {
        self.settings.canonicalize();
        for group in &mut self.groups {
            group.canonicalize();
        }
        for server in &mut self.servers {
            server.settings.canonicalize();
        }
    }

    /// Every stored password blob anywhere in the Profile, including inactive overrides.
    ///
    /// This deliberately ignores `inherit` flags: a damaged blob that no Server currently uses
    /// is still part of the file and must be detected before the Profile is admitted.
    #[must_use]
    pub fn stored_credentials(&self) -> Vec<StoredCredential<'_>> {
        let mut out = Vec::new();
        if let Some(password) = &self.settings.credentials.value.password {
            out.push(StoredCredential {
                location: CredentialLocation::Profile {
                    name: self.name.clone(),
                },
                password,
            });
        }
        for group in &self.groups {
            collect_group_credentials(group, "", &mut out);
        }
        for server in &self.servers {
            push_server_credential(server, &mut out);
        }
        out
    }

    /// Which node supplied the effective credential for a Server.
    ///
    /// The root Profile is always the base, matching `resolve_effective_settings`; the last
    /// ancestor with `inherit == false` wins.
    #[must_use]
    pub fn credential_location_for_server(&self, id: NodeId) -> Option<CredentialLocation> {
        let base = CredentialLocation::Profile {
            name: self.name.clone(),
        };
        for server in &self.servers {
            if server.id == id {
                return Some(server_credential_location(server, base));
            }
        }
        for group in &self.groups {
            if let Some(location) = credential_location_in_group(group, id, "", &base) {
                return Some(location);
            }
        }
        None
    }

    /// Find a server by ID along with its ancestor settings chain `[profile, ..., server]`.
    #[must_use]
    pub fn find_server_with_chain(&self, id: NodeId) -> Option<(&ServerNode, Vec<&NodeSettings>)> {
        let chain = vec![&self.settings];
        for srv in &self.servers {
            if srv.id == id {
                let mut full = chain;
                full.push(&srv.settings);
                return Some((srv, full));
            }
        }
        for grp in &self.groups {
            if let Some(found) = find_server_in_group(grp, id, &chain) {
                return Some(found);
            }
        }
        None
    }

    /// Find a group by ID along with its ancestor settings chain `[profile, ..., group]`.
    #[must_use]
    pub fn find_group_with_chain(&self, id: NodeId) -> Option<(&GroupNode, Vec<&NodeSettings>)> {
        let chain = vec![&self.settings];
        for grp in &self.groups {
            if let Some(found) = find_group_in_group(grp, id, &chain) {
                return Some(found);
            }
        }
        None
    }

    /// Mutable lookup for a server node anywhere in the profile.
    pub fn find_server_mut(&mut self, id: NodeId) -> Option<&mut ServerNode> {
        if let Some(s) = self.servers.iter_mut().find(|s| s.id == id) {
            return Some(s);
        }
        for grp in &mut self.groups {
            if let Some(s) = find_server_mut_in_group(grp, id) {
                return Some(s);
            }
        }
        None
    }

    /// Mutable lookup for a group node anywhere in the profile.
    pub fn find_group_mut(&mut self, id: NodeId) -> Option<&mut GroupNode> {
        for grp in &mut self.groups {
            if grp.id == id {
                return Some(grp);
            }
            if let Some(nested) = find_group_mut_in_group(grp, id) {
                return Some(nested);
            }
        }
        None
    }

    /// Add a group under the profile root (when `parent_group_id` is `None`) or under a group.
    pub fn add_group(&mut self, parent_group_id: Option<NodeId>, group: GroupNode) -> bool {
        match parent_group_id {
            None => {
                self.groups.push(group);
                true
            }
            Some(pid) => {
                if let Some(parent) = self.find_group_mut(pid) {
                    parent.expanded = true;
                    parent.groups.push(group);
                    true
                } else {
                    false
                }
            }
        }
    }

    /// Add a server under the profile root (when `parent_group_id` is `None`) or under a group.
    pub fn add_server(&mut self, parent_group_id: Option<NodeId>, server: ServerNode) -> bool {
        match parent_group_id {
            None => {
                self.servers.push(server);
                true
            }
            Some(pid) => {
                if let Some(parent) = self.find_group_mut(pid) {
                    parent.expanded = true;
                    parent.servers.push(server);
                    true
                } else {
                    false
                }
            }
        }
    }

    /// Number of Servers sitting directly at the profile root.
    #[must_use]
    pub fn root_server_count(&self) -> usize {
        self.servers.len()
    }

    /// Number of Servers sitting directly inside one Group (not in its sub groups).
    #[must_use]
    pub fn server_count_in_group(&self, group_id: NodeId) -> usize {
        self.find_group_with_chain(group_id)
            .map(|(group, _)| group.servers.len())
            .unwrap_or(0)
    }

    /// The parent and sibling index of a Server, for insert-before/after drops.
    pub fn parent_and_index_of_server(&self, id: NodeId) -> Option<(Option<NodeId>, usize)> {
        if let Some(index) = self.servers.iter().position(|server| server.id == id) {
            return Some((None, index));
        }
        for group in &self.groups {
            if let Some(found) = server_index_in_group(group, id) {
                return Some(found);
            }
        }
        None
    }

    /// The parent and sibling index of a Group, for Move Up / Move Down.
    pub fn parent_and_index_of_group(&self, id: NodeId) -> Option<(Option<NodeId>, usize)> {
        if let Some(index) = self.groups.iter().position(|group| group.id == id) {
            return Some((None, index));
        }
        for group in &self.groups {
            if let Some(found) = group_index_in_group(group, id) {
                return Some(found);
            }
        }
        None
    }

    /// Move a Server to a specific position inside a Group (or the profile root).
    ///
    /// `index` is the position among that parent's servers, clamped to the end. Moving a
    /// server inside its own parent is a reorder: the index is a pre-move position, so the
    /// removal is compensated for when it happens before the insertion point.
    pub fn move_server_to_index(
        &mut self,
        server_id: NodeId,
        target_group: Option<NodeId>,
        index: usize,
    ) -> MoveOutcome {
        if target_group.is_some_and(|target| self.find_group_with_chain(target).is_none()) {
            return MoveOutcome::Missing;
        }
        let Some((current_parent, source_index)) = self.parent_and_index_of_server(server_id) else {
            return MoveOutcome::Missing;
        };
        if current_parent == target_group {
            // The index is a position in the list as it stands now, so removing the server
            // first pulls every later slot down one. Without this the drag that moves an
            // item down by one would leave it where it started.
            let index = if source_index < index { index - 1 } else { index };
            if index == source_index {
                return MoveOutcome::Unchanged;
            }
            let position = self
                .take_server(server_id)
                .and_then(|server| self.insert_server_at(target_group, index, server));
            return match position {
                Some(()) => MoveOutcome::Moved,
                None => MoveOutcome::Missing,
            };
        }
        let Some(server) = self.take_server(server_id) else {
            return MoveOutcome::Missing;
        };
        if self
            .insert_server_at(target_group, index, server)
            .is_none()
        {
            return MoveOutcome::Missing;
        }
        MoveOutcome::Moved
    }

    /// Move a Group to a position among its own siblings.
    ///
    /// Group order only affects display, so this never changes parents and therefore never
    /// needs the cycle check that `move_node` performs.
    pub fn move_group_to_index(&mut self, group_id: NodeId, index: usize) -> MoveOutcome {
        let Some((parent, source_index)) = self.parent_and_index_of_group(group_id) else {
            return MoveOutcome::Missing;
        };
        // Same pre-move indexing as `move_server_to_index`: dropping a group below its own
        // neighbour has to compensate for the slot its removal frees up.
        let index = if source_index < index { index - 1 } else { index };
        if index == source_index {
            return MoveOutcome::Unchanged;
        }
        // Check the destination before detaching the group, so a missing parent can never
        // leave the tree with the group removed and nowhere to put it.
        if parent.is_some_and(|parent_id| self.find_group_with_chain(parent_id).is_none()) {
            return MoveOutcome::Missing;
        }
        let Some(group) = self.take_group(group_id) else {
            return MoveOutcome::Missing;
        };
        match parent {
            None => insert_group_at(&mut self.groups, index, group),
            Some(parent_id) => match self.find_group_mut(parent_id) {
                Some(parent) => insert_group_at(&mut parent.groups, index, group),
                None => return MoveOutcome::Missing,
            },
        };
        MoveOutcome::Moved
    }

    /// Delete a group itself while keeping everything inside it.
    ///
    /// The group's servers move into the parent's server list and its sub groups slide into
    /// the slot the removed group occupied, keeping their order. Only the group node is
    /// discarded, so sessions belonging to servers underneath it stay alive.
    pub fn dissolve_group(&mut self, group_id: NodeId) -> bool {
        if let Some(index) = self.groups.iter().position(|group| group.id == group_id) {
            let removed = self.groups.remove(index);
            self.servers.extend(removed.servers);
            for (offset, group) in removed.groups.into_iter().enumerate() {
                self.groups.insert(index + offset, group);
            }
            return true;
        }
        for group in &mut self.groups {
            if dissolve_group_in(group, group_id) {
                return true;
            }
        }
        false
    }

    /// Delete a group or server node by ID anywhere inside this profile.
    pub fn delete_node(&mut self, target_id: NodeId) -> bool {
        let orig_srv = self.servers.len();
        self.servers.retain(|s| s.id != target_id);
        if self.servers.len() != orig_srv {
            return true;
        }
        let orig_grp = self.groups.len();
        self.groups.retain(|g| g.id != target_id);
        if self.groups.len() != orig_grp {
            return true;
        }
        for grp in &mut self.groups {
            if delete_in_group(grp, target_id) {
                return true;
            }
        }
        false
    }

    /// Move a Server or Group under `target_group`, or to the profile root when it is `None`.
    ///
    /// The node keeps its id, settings and subtree, so sessions keyed by id stay valid. A group
    /// cannot be moved into itself or into one of its own descendants.
    pub fn move_node(&mut self, node_id: NodeId, target_group: Option<NodeId>) -> MoveOutcome {
        if self.find_server_with_chain(node_id).is_none()
            && self.find_group_with_chain(node_id).is_none()
        {
            return MoveOutcome::Missing;
        }
        if let Some(target) = target_group {
            let Some(path) = self.group_path_ids(target) else {
                return MoveOutcome::Missing;
            };
            if path.contains(&node_id) {
                return MoveOutcome::Cycle;
            }
        }
        match self.parent_group_of(node_id) {
            None => MoveOutcome::Missing,
            Some(current) if current == target_group => MoveOutcome::Unchanged,
            Some(_) => {
                if let Some(server) = self.take_server(node_id) {
                    self.attach_server(target_group, server);
                } else if let Some(group) = self.take_group(node_id) {
                    self.attach_group(target_group, group);
                } else {
                    return MoveOutcome::Missing;
                }
                MoveOutcome::Moved
            }
        }
    }

    /// Duplicate a Server beside itself, including the stored credentials, and return the copy's id.
    pub fn clone_server(&mut self, id: NodeId) -> Option<NodeId> {
        if let Some(new_id) = clone_server_in(&mut self.servers, id) {
            return Some(new_id);
        }
        for grp in &mut self.groups {
            if let Some(new_id) = clone_server_in_group(grp, id) {
                return Some(new_id);
            }
        }
        None
    }

    /// Every Group that can accept a drop, as indented `(label, id)` pairs, with the profile root
    /// first. `exclude` removes a group together with its descendants, so the list can never offer
    /// a move into itself.
    #[must_use]
    pub fn group_choices(&self, exclude: Option<NodeId>) -> Vec<(String, NodeId)> {
        let mut out = Vec::new();
        for grp in &self.groups {
            collect_group_choices(grp, "", exclude, &mut out);
        }
        out
    }

    fn group_path_ids(&self, id: NodeId) -> Option<Vec<NodeId>> {
        for grp in &self.groups {
            if let Some(path) = group_path_ids_in(grp, id, Vec::new()) {
                return Some(path);
            }
        }
        None
    }

    fn parent_group_of(&self, id: NodeId) -> Option<Option<NodeId>> {
        if self.servers.iter().any(|s| s.id == id) || self.groups.iter().any(|g| g.id == id) {
            return Some(None);
        }
        for grp in &self.groups {
            if let Some(parent) = parent_group_in(grp, id) {
                return Some(Some(parent));
            }
        }
        None
    }

    fn take_server(&mut self, id: NodeId) -> Option<ServerNode> {
        if let Some(idx) = self.servers.iter().position(|s| s.id == id) {
            return Some(self.servers.remove(idx));
        }
        for grp in &mut self.groups {
            if let Some(server) = take_server_in_group(grp, id) {
                return Some(server);
            }
        }
        None
    }

    fn take_group(&mut self, id: NodeId) -> Option<GroupNode> {
        if let Some(idx) = self.groups.iter().position(|g| g.id == id) {
            return Some(self.groups.remove(idx));
        }
        for grp in &mut self.groups {
            if let Some(group) = take_group_in_group(grp, id) {
                return Some(group);
            }
        }
        None
    }

    fn attach_server(&mut self, target: Option<NodeId>, server: ServerNode) {
        match target {
            None => self.servers.push(server),
            Some(t) => {
                if let Some(parent) = self.find_group_mut(t) {
                    parent.expanded = true;
                    parent.servers.push(server);
                }
            }
        }
    }

    /// Insert a server at a position, clamping past-the-end indexes.
    fn insert_server_at(
        &mut self,
        target: Option<NodeId>,
        index: usize,
        server: ServerNode,
    ) -> Option<()> {
        match target {
            None => {
                let index = index.min(self.servers.len());
                self.servers.insert(index, server);
                Some(())
            }
            Some(target) => {
                let parent = self.find_group_mut(target)?;
                parent.expanded = true;
                let index = index.min(parent.servers.len());
                parent.servers.insert(index, server);
                Some(())
            }
        }
    }

    fn attach_group(&mut self, target: Option<NodeId>, group: GroupNode) {
        match target {
            None => self.groups.push(group),
            Some(t) => {
                if let Some(parent) = self.find_group_mut(t) {
                    parent.expanded = true;
                    parent.groups.push(group);
                }
            }
        }
    }

    /// Collect all server IDs under a group (or the entire profile when `group_id` is `None`).
    #[must_use]
    pub fn collect_server_ids(&self, group_id: Option<NodeId>) -> Vec<NodeId> {
        let mut out = Vec::new();
        match group_id {
            None => {
                for s in &self.servers {
                    out.push(s.id);
                }
                for g in &self.groups {
                    collect_group_servers(g, &mut out);
                }
            }
            Some(gid) => {
                if let Some((grp, _)) = self.find_group_with_chain(gid) {
                    collect_group_servers(grp, &mut out);
                }
            }
        }
        out
    }

    /// Check whether `(host, port, sha256_fingerprint)` is stored in the profile trust list.
    #[must_use]
    pub fn is_certificate_trusted(&self, host: &str, port: u16, sha256_fingerprint: &str) -> bool {
        self.trusted_certs
            .iter()
            .any(|c| trusted_cert_matches(c, host, port, sha256_fingerprint))
    }

    /// Remove exactly one trust record, returning whether anything was removed.
    pub fn remove_trusted_certificate(
        &mut self,
        host: &str,
        port: u16,
        sha256_fingerprint: &str,
    ) -> bool {
        let before = self.trusted_certs.len();
        self.trusted_certs
            .retain(|c| !trusted_cert_matches(c, host, port, sha256_fingerprint));
        before != self.trusted_certs.len()
    }

    /// Persist a trusted certificate record exactly as supplied, keeping its timestamp.
    pub fn trust_certificate_record(&mut self, cert: TrustedCert) {
        if self.is_certificate_trusted(&cert.host, cert.port, &cert.sha256_fingerprint) {
            return;
        }
        self.trusted_certs.push(cert);
    }

    /// Persist a trusted certificate fingerprint inside the portable profile payload.
    #[allow(dead_code)] // convenience for callers without an event record; tests use it
    pub fn trust_certificate(
        &mut self,
        host: impl Into<String>,
        port: u16,
        sha256_fingerprint: impl Into<String>,
        subject: impl Into<String>,
    ) {
        self.trust_certificate_record(TrustedCert {
            host: host.into(),
            port,
            sha256_fingerprint: sha256_fingerprint.into(),
            subject: subject.into(),
            trusted_at_utc: Utc::now().to_rfc3339(),
        });
    }
}

fn trusted_cert_matches(cert: &TrustedCert, host: &str, port: u16, fingerprint: &str) -> bool {
    cert.host.eq_ignore_ascii_case(host)
        && cert.port == port
        && cert.sha256_fingerprint.eq_ignore_ascii_case(fingerprint)
}

fn push_server_credential<'a>(server: &'a ServerNode, out: &mut Vec<StoredCredential<'a>>) {
    if let Some(password) = &server.settings.credentials.value.password {
        out.push(StoredCredential {
            location: CredentialLocation::Server {
                display_name: server.server.display_name.clone(),
                host: server.server.host.clone(),
            },
            password,
        });
    }
}

fn collect_group_credentials<'a>(
    group: &'a GroupNode,
    prefix: &str,
    out: &mut Vec<StoredCredential<'a>>,
) {
    let path = if prefix.is_empty() {
        group.name.clone()
    } else {
        format!("{prefix} / {}", group.name)
    };
    if let Some(password) = &group.settings.credentials.value.password {
        out.push(StoredCredential {
            location: CredentialLocation::Group { path: path.clone() },
            password,
        });
    }
    for sub in &group.groups {
        collect_group_credentials(sub, &path, out);
    }
    for server in &group.servers {
        push_server_credential(server, out);
    }
}

fn server_credential_location(
    server: &ServerNode,
    inherited: CredentialLocation,
) -> CredentialLocation {
    if server.settings.credentials.inherit {
        inherited
    } else {
        CredentialLocation::Server {
            display_name: server.server.display_name.clone(),
            host: server.server.host.clone(),
        }
    }
}

fn credential_location_in_group(
    group: &GroupNode,
    id: NodeId,
    prefix: &str,
    inherited: &CredentialLocation,
) -> Option<CredentialLocation> {
    let path = if prefix.is_empty() {
        group.name.clone()
    } else {
        format!("{prefix} / {}", group.name)
    };
    let own = CredentialLocation::Group { path: path.clone() };
    let for_children = if group.settings.credentials.inherit {
        inherited.clone()
    } else {
        own
    };
    for server in &group.servers {
        if server.id == id {
            return Some(server_credential_location(server, for_children));
        }
    }
    for sub in &group.groups {
        if let Some(location) = credential_location_in_group(sub, id, &path, &for_children) {
            return Some(location);
        }
    }
    None
}

fn find_server_in_group<'a>(
    grp: &'a GroupNode,
    id: NodeId,
    parent_chain: &[&'a NodeSettings],
) -> Option<(&'a ServerNode, Vec<&'a NodeSettings>)> {
    let mut chain = parent_chain.to_vec();
    chain.push(&grp.settings);
    for srv in &grp.servers {
        if srv.id == id {
            chain.push(&srv.settings);
            return Some((srv, chain));
        }
    }
    for sub in &grp.groups {
        if let Some(found) = find_server_in_group(sub, id, &chain) {
            return Some(found);
        }
    }
    None
}

fn find_group_in_group<'a>(
    grp: &'a GroupNode,
    id: NodeId,
    parent_chain: &[&'a NodeSettings],
) -> Option<(&'a GroupNode, Vec<&'a NodeSettings>)> {
    let mut chain = parent_chain.to_vec();
    chain.push(&grp.settings);
    if grp.id == id {
        return Some((grp, chain));
    }
    for sub in &grp.groups {
        if let Some(found) = find_group_in_group(sub, id, &chain) {
            return Some(found);
        }
    }
    None
}

fn find_server_mut_in_group(grp: &mut GroupNode, id: NodeId) -> Option<&mut ServerNode> {
    if let Some(s) = grp.servers.iter_mut().find(|s| s.id == id) {
        return Some(s);
    }
    for sub in &mut grp.groups {
        if let Some(s) = find_server_mut_in_group(sub, id) {
            return Some(s);
        }
    }
    None
}

fn find_group_mut_in_group(grp: &mut GroupNode, id: NodeId) -> Option<&mut GroupNode> {
    for sub in &mut grp.groups {
        if sub.id == id {
            return Some(sub);
        }
        if let Some(nested) = find_group_mut_in_group(sub, id) {
            return Some(nested);
        }
    }
    None
}

fn group_path_ids_in(grp: &GroupNode, id: NodeId, mut prefix: Vec<NodeId>) -> Option<Vec<NodeId>> {
    prefix.push(grp.id);
    if grp.id == id {
        return Some(prefix);
    }
    for sub in &grp.groups {
        if let Some(found) = group_path_ids_in(sub, id, prefix.clone()) {
            return Some(found);
        }
    }
    None
}

fn parent_group_in(grp: &GroupNode, id: NodeId) -> Option<NodeId> {
    if grp.servers.iter().any(|s| s.id == id) || grp.groups.iter().any(|g| g.id == id) {
        return Some(grp.id);
    }
    for sub in &grp.groups {
        if let Some(parent) = parent_group_in(sub, id) {
            return Some(parent);
        }
    }
    None
}

fn take_server_in_group(grp: &mut GroupNode, id: NodeId) -> Option<ServerNode> {
    if let Some(idx) = grp.servers.iter().position(|s| s.id == id) {
        return Some(grp.servers.remove(idx));
    }
    for sub in &mut grp.groups {
        if let Some(server) = take_server_in_group(sub, id) {
            return Some(server);
        }
    }
    None
}

fn take_group_in_group(grp: &mut GroupNode, id: NodeId) -> Option<GroupNode> {
    if let Some(idx) = grp.groups.iter().position(|g| g.id == id) {
        return Some(grp.groups.remove(idx));
    }
    for sub in &mut grp.groups {
        if let Some(group) = take_group_in_group(sub, id) {
            return Some(group);
        }
    }
    None
}

fn clone_server_in(servers: &mut Vec<ServerNode>, id: NodeId) -> Option<NodeId> {
    let idx = servers.iter().position(|s| s.id == id)?;
    let mut copy = servers[idx].clone();
    copy.id = Uuid::new_v4();
    let new_id = copy.id;
    servers.insert(idx + 1, copy);
    Some(new_id)
}

fn clone_server_in_group(grp: &mut GroupNode, id: NodeId) -> Option<NodeId> {
    if let Some(new_id) = clone_server_in(&mut grp.servers, id) {
        return Some(new_id);
    }
    for sub in &mut grp.groups {
        if let Some(new_id) = clone_server_in_group(sub, id) {
            return Some(new_id);
        }
    }
    None
}

fn collect_group_choices(
    grp: &GroupNode,
    prefix: &str,
    exclude: Option<NodeId>,
    out: &mut Vec<(String, NodeId)>,
) {
    if exclude == Some(grp.id) {
        return;
    }
    let label = if prefix.is_empty() {
        grp.name.clone()
    } else {
        format!("{prefix} / {}", grp.name)
    };
    out.push((label.clone(), grp.id));
    for sub in &grp.groups {
        collect_group_choices(sub, &label, exclude, out);
    }
}

/// Find a server's parent group id and index among its parent's servers.
fn server_index_in_group(group: &GroupNode, id: NodeId) -> Option<(Option<NodeId>, usize)> {
    if let Some(index) = group.servers.iter().position(|server| server.id == id) {
        return Some((Some(group.id), index));
    }
    group
        .groups
        .iter()
        .find_map(|child| server_index_in_group(child, id))
}

/// Find a group's parent id and index among its parent's groups.
fn group_index_in_group(group: &GroupNode, id: NodeId) -> Option<(Option<NodeId>, usize)> {
    if let Some(index) = group.groups.iter().position(|child| child.id == id) {
        return Some((Some(group.id), index));
    }
    group
        .groups
        .iter()
        .find_map(|child| group_index_in_group(child, id))
}

/// Insert a group at a position among siblings, clamping past-the-end indexes.
fn insert_group_at(groups: &mut Vec<GroupNode>, index: usize, group: GroupNode) -> usize {
    let index = index.min(groups.len());
    groups.insert(index, group);
    index
}

/// Lift a removed group's contents into its parent.
fn dissolve_group_in(grp: &mut GroupNode, group_id: NodeId) -> bool {
    if let Some(index) = grp.groups.iter().position(|group| group.id == group_id) {
        let removed = grp.groups.remove(index);
        grp.servers.extend(removed.servers);
        for (offset, group) in removed.groups.into_iter().enumerate() {
            grp.groups.insert(index + offset, group);
        }
        return true;
    }
    grp.groups
        .iter_mut()
        .any(|group| dissolve_group_in(group, group_id))
}

fn delete_in_group(grp: &mut GroupNode, target_id: NodeId) -> bool {
    let orig_srv = grp.servers.len();
    grp.servers.retain(|s| s.id != target_id);
    if grp.servers.len() != orig_srv {
        return true;
    }
    let orig_grp = grp.groups.len();
    grp.groups.retain(|g| g.id != target_id);
    if grp.groups.len() != orig_grp {
        return true;
    }
    for sub in &mut grp.groups {
        if delete_in_group(sub, target_id) {
            return true;
        }
    }
    false
}

fn collect_group_servers(grp: &GroupNode, out: &mut Vec<NodeId>) {
    for s in &grp.servers {
        out.push(s.id);
    }
    for sub in &grp.groups {
        collect_group_servers(sub, out);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::EncryptedBlob;

    #[test]
    fn profile_tree_operations_and_trusted_certs() {
        let mut profile = ProfilePayload::new("Lab");
        let grp = GroupNode::new("Prod");
        let grp_id = grp.id;
        assert!(profile.add_group(None, grp));

        let srv = ServerNode::new("Web01", "10.0.0.10", 3389);
        let srv_id = srv.id;
        assert!(profile.add_server(Some(grp_id), srv));

        let (found, chain) = profile
            .find_server_with_chain(srv_id)
            .expect("server exists");
        assert_eq!(found.server.host, "10.0.0.10");
        assert_eq!(chain.len(), 3); // Profile -> Group -> Server

        profile.trust_certificate("10.0.0.10", 3389, "AA:BB:CC", "CN=Web01");
        assert!(profile.is_certificate_trusted("10.0.0.10", 3389, "aa:bb:cc"));
        assert!(!profile.is_certificate_trusted("10.0.0.10", 3389, "DD:EE:FF"));

        assert!(profile.delete_node(srv_id));
        assert!(profile.find_server_with_chain(srv_id).is_none());
    }

    /// A group with a chosen id, so tests can refer to nodes by identity.
    fn group_with_id(id: NodeId, name: &str) -> GroupNode {
        let mut group = GroupNode::new(name);
        group.id = id;
        group
    }

    fn server_with_password(name: &str, host: &str, password: Option<&str>) -> ServerNode {
        let mut srv = ServerNode::new(name, host, 3389);
        srv.settings.credentials.inherit = false;
        srv.settings.credentials.value.username = "CORP\\svc".to_owned();
        srv.settings.credentials.value.password = password.map(|p| EncryptedBlob {
            nonce_b64: format!("nonce-{p}"),
            ciphertext_b64: format!("cipher-{p}"),
        });
        srv
    }

    #[test]
    fn a_reordered_profile_keeps_its_order_through_serialization() {
        let mut payload = ProfilePayload::new("Lab");
        let third = ServerNode::new("Third", "third.example", 3389);
        let first = ServerNode::new("First", "first.example", 3389);
        let second = ServerNode::new("Second", "second.example", 3389);
        payload.servers = vec![third.clone(), first.clone(), second.clone()];

        assert_eq!(
            payload.move_server_to_index(third.id, None, 3),
            MoveOutcome::Moved
        );
        let order: Vec<NodeId> = payload.servers.iter().map(|server| server.id).collect();
        assert_eq!(order, vec![first.id, second.id, third.id]);

        let json = serde_json::to_string(&payload).expect("serialize");
        let reloaded: ProfilePayload = serde_json::from_str(&json).expect("deserialize");
        let reloaded_order: Vec<NodeId> =
            reloaded.servers.iter().map(|server| server.id).collect();
        assert_eq!(
            reloaded_order, order,
            "the file keeps the order the user dragged it into"
        );
    }

    #[test]
    fn dissolving_a_group_lifts_its_contents_into_the_parent() {
        let mut payload = ProfilePayload::new("Lab");
        let outer = NodeId::new_v4();
        let inner = NodeId::new_v4();
        payload
            .groups
            .push(group_with_id(outer, "Outer"));
        payload
            .groups
            .push(group_with_id(NodeId::new_v4(), "Sibling"));
        let outer_idx = 0;
        payload.groups[outer_idx]
            .groups
            .push(group_with_id(inner, "Inner"));
        payload.groups[outer_idx].expanded = true;
        payload.groups[outer_idx]
            .servers
            .push(ServerNode::new("Web", "10.0.0.10", 3389));
        let lifted_server = payload.groups[outer_idx].servers[0].id;

        assert!(payload.dissolve_group(outer));

        let names: Vec<&str> = payload.groups.iter().map(|g| g.name.as_str()).collect();
        assert_eq!(names, ["Inner", "Sibling"], "the sub group takes the slot");
        assert_eq!(
            payload.servers.iter().map(|s| s.id).collect::<Vec<_>>(),
            vec![lifted_server],
            "the server moves up and keeps its id"
        );
        assert!(payload.find_group_with_chain(outer).is_none());
        assert!(!payload.dissolve_group(outer), "the group is gone");
    }

    #[test]
    fn servers_can_be_reordered_inside_one_parent_and_moved_by_index() {
        let mut payload = ProfilePayload::new("Lab");
        let group = NodeId::new_v4();
        payload.groups.push(group_with_id(group, "G"));
        for host in ["a.example", "b.example", "c.example"] {
            payload.add_server(Some(group), ServerNode::new(host, host, 3389));
        }
        let hosts = |payload: &ProfilePayload| -> Vec<String> {
            payload.groups[0]
                .servers
                .iter()
                .map(|server| server.server.host.clone())
                .collect()
        };
        let first = payload.groups[0].servers[0].id;
        let third = payload.groups[0].servers[2].id;

        assert_eq!(
            payload.move_server_to_index(third, Some(group), 0),
            MoveOutcome::Moved
        );
        assert_eq!(
            hosts(&payload),
            ["c.example", "a.example", "b.example"],
            "moving to index 0 puts the server first"
        );

        assert_eq!(
            payload.move_server_to_index(first, Some(group), 99),
            MoveOutcome::Moved
        );
        assert_eq!(
            hosts(&payload),
            ["c.example", "b.example", "a.example"],
            "an index past the end clamps to the end"
        );

        assert_eq!(
            payload.move_server_to_index(third, Some(group), 2),
            MoveOutcome::Moved
        );
        assert_eq!(
            hosts(&payload),
            ["b.example", "c.example", "a.example"],
            "moving down one slot lands below the row it was dropped on"
        );
        assert_eq!(
            payload.move_server_to_index(third, Some(group), 1),
            MoveOutcome::Unchanged,
            "a drop back onto its own position changes nothing"
        );

        assert_eq!(
            payload.move_server_to_index(first, None, 0),
            MoveOutcome::Moved
        );
        assert_eq!(payload.servers[0].id, first, "and it can move to the root");
        assert_eq!(payload.move_server_to_index(first, Some(NodeId::new_v4()), 0), MoveOutcome::Missing);
    }

    #[test]
    fn groups_reorder_among_siblings_but_keep_their_parent() {
        let mut payload = ProfilePayload::new("Lab");
        let outer = NodeId::new_v4();
        let mut outer_node = group_with_id(outer, "Outer");
        let inner_a = NodeId::new_v4();
        let inner_b = NodeId::new_v4();
        outer_node
            .groups
            .push(group_with_id(inner_a, "A"));
        outer_node
            .groups
            .push(group_with_id(inner_b, "B"));
        payload.groups.push(outer_node);
        payload
            .groups
            .push(group_with_id(NodeId::new_v4(), "Second"));

        assert_eq!(payload.move_group_to_index(inner_b, 0), MoveOutcome::Moved);
        assert_eq!(payload.groups[0].groups[0].id, inner_b);
        assert_eq!(
            payload.parent_and_index_of_group(inner_b),
            Some((Some(outer), 0)),
            "reordering must not reparent"
        );

        assert_eq!(
            payload.move_group_to_index(outer, 1),
            MoveOutcome::Unchanged,
            "the index is a pre-move position, so 1 is where it already sits"
        );
        assert_eq!(
            payload.move_group_to_index(outer, 2),
            MoveOutcome::Moved,
            "top-level groups reorder too"
        );
        assert_eq!(payload.groups[1].id, outer);
    }

    #[test]
    fn move_server_between_groups_and_profile_root() {
        let mut profile = ProfilePayload::new("Lab");
        let prod = GroupNode::new("Prod");
        let prod_id = prod.id;
        let branch = GroupNode::new("Branch");
        let branch_id = branch.id;
        assert!(profile.add_group(None, prod));
        assert!(profile.add_group(None, branch));

        let srv = ServerNode::new("Web01", "10.0.0.10", 3389);
        let srv_id = srv.id;
        assert!(profile.add_server(Some(prod_id), srv));

        assert_eq!(
            profile.move_node(srv_id, Some(branch_id)),
            MoveOutcome::Moved
        );
        assert!(profile.find_server_mut(srv_id).is_some());
        let branch_node = profile.find_group_with_chain(branch_id).expect("branch");
        assert_eq!(branch_node.0.servers.len(), 1);
        assert_eq!(branch_node.0.servers[0].id, srv_id, "the id survives the move");
        let prod_node = profile.find_group_with_chain(prod_id).expect("prod");
        assert!(prod_node.0.servers.is_empty());

        assert_eq!(profile.move_node(srv_id, None), MoveOutcome::Moved);
        assert_eq!(profile.servers.len(), 1);
        assert_eq!(profile.servers[0].id, srv_id);

        assert_eq!(
            profile.move_node(srv_id, None),
            MoveOutcome::Unchanged,
            "dropping on the current parent is a no-op"
        );
    }

    #[test]
    fn move_group_carries_its_subtree_and_refuses_cycles() {
        let mut profile = ProfilePayload::new("Lab");
        let outer = GroupNode::new("Outer");
        let outer_id = outer.id;
        let mut inner = GroupNode::new("Inner");
        let srv = ServerNode::new("DB01", "10.0.0.11", 3389);
        let srv_id = srv.id;
        inner.servers.push(srv);
        let mut moved = GroupNode::new("Moved");
        let moved_id = moved.id;
        moved.groups.push(inner);
        assert!(profile.add_group(None, outer));
        assert!(profile.add_group(None, moved));

        assert_eq!(
            profile.move_node(moved_id, Some(outer_id)),
            MoveOutcome::Moved
        );
        let moved_node = profile.find_group_with_chain(moved_id).expect("moved");
        assert_eq!(moved_node.0.servers.len(), 0);
        assert_eq!(moved_node.0.groups.len(), 1);
        assert_eq!(
            profile.collect_server_ids(Some(moved_id)),
            vec![srv_id],
            "the subtree keeps its server"
        );

        assert_eq!(
            profile.move_node(outer_id, Some(moved_id)),
            MoveOutcome::Cycle,
            "a group cannot be dropped into its own descendant"
        );
        assert_eq!(
            profile.move_node(outer_id, Some(outer_id)),
            MoveOutcome::Cycle
        );
        assert_eq!(
            profile.move_node(Uuid::new_v4(), Some(outer_id)),
            MoveOutcome::Missing
        );
        assert_eq!(
            profile.move_node(outer_id, Some(Uuid::new_v4())),
            MoveOutcome::Missing
        );
    }

    #[test]
    fn clone_server_copies_values_and_lands_beside_the_original() {
        let mut profile = ProfilePayload::new("Lab");
        let grp = GroupNode::new("Prod");
        let grp_id = grp.id;
        assert!(profile.add_group(None, grp));

        let first = server_with_password("Web01", "10.0.0.10", Some("hunter2"));
        let first_id = first.id;
        let last = ServerNode::new("Web02", "10.0.0.12", 3389);
        assert!(profile.add_server(Some(grp_id), first));
        assert!(profile.add_server(Some(grp_id), last));

        let copy_id = profile.clone_server(first_id).expect("clone succeeds");
        assert_ne!(copy_id, first_id);
        {
            let group = profile.find_group_with_chain(grp_id).expect("group").0;
            assert_eq!(group.servers.len(), 3);
            assert_eq!(group.servers[1].id, copy_id, "copy sits directly after the original");
            let original = &group.servers[0];
            let copy = &group.servers[1];
            assert_eq!(copy.server, original.server);
            assert_eq!(copy.settings, original.settings);
            assert_eq!(
                copy.settings.credentials.value.password,
                original.settings.credentials.value.password,
                "the encrypted password blob is carried over"
            );
            assert_eq!(group.servers[2].server.display_name, "Web02");
        }

        assert!(profile.clone_server(Uuid::new_v4()).is_none());
    }

    #[test]
    fn group_choices_list_paths_and_skip_the_moved_group() {
        let mut profile = ProfilePayload::new("Lab");
        let mut outer = GroupNode::new("Outer");
        let outer_id = outer.id;
        let inner = GroupNode::new("Inner");
        let inner_id = inner.id;
        outer.groups.push(inner);
        assert!(profile.add_group(None, outer));

        let labels: Vec<String> = profile
            .group_choices(None)
            .into_iter()
            .map(|(label, _)| label)
            .collect();
        assert_eq!(labels, vec!["Outer".to_owned(), "Outer / Inner".to_owned()]);

        let without_outer: Vec<Option<NodeId>> = profile
            .group_choices(Some(outer_id))
            .into_iter()
            .map(|(_, id)| Some(id))
            .collect();
        assert!(
            without_outer.is_empty(),
            "a group and its descendants are not offered as drop targets"
        );
        assert!(profile.group_choices(Some(inner_id)).len() == 1);
    }

    fn blob(label: &str) -> EncryptedBlob {
        EncryptedBlob {
            nonce_b64: format!("nonce-{label}"),
            ciphertext_b64: format!("cipher-{label}"),
        }
    }

    #[test]
    fn stored_credentials_report_every_inactive_override_and_effective_source() {
        let mut payload = ProfilePayload::new("Lab");
        payload.settings.credentials.value.password = Some(blob("root"));

        let mut group = GroupNode::new("Prod");
        group.settings.credentials.inherit = true;
        group.settings.credentials.value.password = Some(blob("group"));
        let mut nested = GroupNode::new("Nested");
        nested.settings.credentials.value.password = Some(blob("nested"));
        let mut server = ServerNode::new("Web01", "10.0.0.10", 3389);
        let server_id = server.id;
        server.settings.credentials.inherit = true;
        server.settings.credentials.value.password = Some(blob("server"));
        group.groups.push(nested);
        group.servers.push(server);
        payload.groups.push(group);

        let locations: Vec<CredentialLocation> = payload
            .stored_credentials()
            .into_iter()
            .map(|stored| stored.location)
            .collect();
        assert_eq!(
            locations,
            vec![
                CredentialLocation::Profile {
                    name: "Lab".to_owned()
                },
                CredentialLocation::Group {
                    path: "Prod".to_owned()
                },
                CredentialLocation::Group {
                    path: "Prod / Nested".to_owned()
                },
                CredentialLocation::Server {
                    display_name: "Web01".to_owned(),
                    host: "10.0.0.10".to_owned(),
                },
            ],
            "inactive overrides are still stored credentials"
        );

        assert_eq!(
            payload.credential_location_for_server(server_id),
            Some(CredentialLocation::Profile {
                name: "Lab".to_owned()
            }),
            "an inheriting Server takes the root credential"
        );
        payload.groups[0].settings.credentials.inherit = false;
        assert_eq!(
            payload.credential_location_for_server(server_id),
            Some(CredentialLocation::Group {
                path: "Prod".to_owned()
            })
        );
        payload.groups[0].servers[0].settings.credentials.inherit = false;
        assert_eq!(
            payload.credential_location_for_server(server_id),
            Some(CredentialLocation::Server {
                display_name: "Web01".to_owned(),
                host: "10.0.0.10".to_owned()
            })
        );
        assert_eq!(payload.credential_location_for_server(NodeId::new_v4()), None);
    }

    #[test]
    fn only_the_matching_trust_record_is_removed() {
        let mut payload = ProfilePayload::new("Lab");
        payload.trust_certificate("host.example", 3389, "AA:BB", "CN=one");
        payload.trust_certificate("host.example", 3390, "AA:BB", "CN=two");
        assert!(payload.remove_trusted_certificate("HOST.example", 3389, "aa:bb"));
        assert!(!payload.is_certificate_trusted("host.example", 3389, "AA:BB"));
        assert!(payload.is_certificate_trusted("host.example", 3390, "AA:BB"));
        assert!(!payload.remove_trusted_certificate("host.example", 3389, "AA:BB"));
    }
}
