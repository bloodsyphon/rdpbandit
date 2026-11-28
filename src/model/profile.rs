use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::settings::{NodeSettings, ServerIdentity};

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

/// Collapsible folder node containing subgroups and servers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupNode {
    pub id: NodeId,
    pub name: String,
    #[serde(default = "default_true")]
    pub expanded: bool,
    #[serde(default)]
    pub settings: NodeSettings,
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
            groups: Vec::new(),
            servers: Vec::new(),
        }
    }

    pub fn canonicalize(&mut self) {
        self.settings.canonicalize();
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
        self.trusted_certs.iter().any(|c| {
            c.host.eq_ignore_ascii_case(host)
                && c.port == port
                && c.sha256_fingerprint.eq_ignore_ascii_case(sha256_fingerprint)
        })
    }

    /// Persist a trusted certificate fingerprint inside the portable profile payload.
    pub fn trust_certificate(
        &mut self,
        host: impl Into<String>,
        port: u16,
        sha256_fingerprint: impl Into<String>,
        subject: impl Into<String>,
    ) {
        let host = host.into();
        let fp = sha256_fingerprint.into();
        if self.is_certificate_trusted(&host, port, &fp) {
            return;
        }
        self.trusted_certs.push(TrustedCert {
            host,
            port,
            sha256_fingerprint: fp,
            subject: subject.into(),
            trusted_at_utc: Utc::now().to_rfc3339(),
        });
    }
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
}
