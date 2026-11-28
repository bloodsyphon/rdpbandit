use serde::{Deserialize, Serialize};

use super::resolution::ResolutionMode;

/// AEAD-encrypted secret stored inside portable profile files.
/// Never holds plaintext passwords.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedBlob {
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

fn default_true() -> bool {
    true
}

/// Wrapper for any settings tab supporting downward hierarchical inheritance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(bound(deserialize = "T: Deserialize<'de> + Default"))]
pub struct Inheritable<T> {
    #[serde(default = "default_true")]
    pub inherit: bool,
    #[serde(default)]
    pub value: T,
}

impl<T: Default> Default for Inheritable<T> {
    fn default() -> Self {
        Self {
            inherit: true,
            value: T::default(),
        }
    }
}

impl<T> Inheritable<T> {
    /// Create a root/overridden setting block with inheritance disabled.
    #[must_use]
    pub fn own(value: T) -> Self {
        Self {
            inherit: false,
            value,
        }
    }
}

/// Server connection target identity (Server Settings tab).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerIdentity {
    pub host: String,
    pub port: u16,
    pub display_name: String,
    #[serde(default)]
    pub show_ip_in_tree: bool,
}

impl Default for ServerIdentity {
    fn default() -> Self {
        Self {
            host: String::new(),
            port: 3389,
            display_name: "New Server".to_owned(),
            show_ip_in_tree: false,
        }
    }
}

impl ServerIdentity {
    /// Display label shown in the server tree (falls back to host if display name is blank).
    #[must_use]
    pub fn tree_label(&self) -> &str {
        let trimmed = self.display_name.trim();
        if !trimmed.is_empty() {
            trimmed
        } else if !self.host.trim().is_empty() {
            self.host.trim()
        } else {
            "Unnamed Server"
        }
    }

    /// Label rendered in the left navigation tree, appending `({host})` when `show_ip_in_tree`
    /// is enabled and distinct from `display_name`.
    #[must_use]
    pub fn tree_display_label(&self) -> String {
        let name = self.display_name.trim();
        let host = self.host.trim();
        if self.show_ip_in_tree
            && !name.is_empty()
            && !host.is_empty()
            && !name.eq_ignore_ascii_case(host)
        {
            format!("{name} ({host})")
        } else {
            self.tree_label().to_owned()
        }
    }
}

/// Credentials tab settings. Password is always stored encrypted with the profile CEK.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct CredentialsData {
    pub username: String,
    pub password: Option<EncryptedBlob>,
    pub domain: String,
}

/// Where remote session audio should be routed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum AudioMode {
    #[default]
    Local,
    Remote,
    Disabled,
}

/// How system/window-manager shortcuts are handled while the RDP canvas is focused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum KeyboardPassthrough {
    Local,
    #[default]
    RemoteWhenFocused,
    RemoteAlways,
}

/// Resources tab settings (redirection & input passthrough).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ResourcesData {
    pub audio_redirection: AudioMode,
    pub clipboard: bool,
    pub smart_cards: bool,
    pub ports: bool,
    pub printers: bool,
    pub drives: bool,
    pub shared_drive_path: Option<String>,
    pub keyboard_passthrough: KeyboardPassthrough,
}

impl Default for ResourcesData {
    fn default() -> Self {
        Self {
            audio_redirection: AudioMode::Local,
            clipboard: true,
            smart_cards: false,
            ports: false,
            printers: false,
            drives: false,
            shared_drive_path: None,
            keyboard_passthrough: KeyboardPassthrough::RemoteWhenFocused,
        }
    }
}

/// Behavior when the RDP display pane / window is resized while connected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum ResizeBehavior {
    /// Dynamically resize or reconnect the remote session to match the new pane aspect ratio.
    AutoReconnectNewAspectRatio,
    /// Keep the current session resolution and scale with black bars to preserve aspect ratio.
    #[default]
    MaintainAspectRatio,
}

/// Display Settings tab configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisplayData {
    #[serde(default)]
    pub resolution_mode: ResolutionMode,
    /// Legacy field preserved for deserializing previously saved `.rdpprof` profiles.
    #[serde(default)]
    pub dynamic_resize: bool,
    /// Explicit behavior when the application window/pane is resized.
    #[serde(default)]
    pub resize_behavior: Option<ResizeBehavior>,
}

impl DisplayData {
    /// Effective resize behavior, falling back cleanly for legacy profiles that only stored
    /// `dynamic_resize`.
    #[must_use]
    pub fn effective_resize_behavior(&self) -> ResizeBehavior {
        self.resize_behavior.unwrap_or(if self.dynamic_resize {
            ResizeBehavior::AutoReconnectNewAspectRatio
        } else {
            ResizeBehavior::MaintainAspectRatio
        })
    }

    /// Upgrade legacy resize fields in place so subsequent saves write the canonical form.
    pub fn canonicalize(&mut self) {
        let effective = self.effective_resize_behavior();
        self.resize_behavior = Some(effective);
        self.dynamic_resize = effective == ResizeBehavior::AutoReconnectNewAspectRatio;
    }
}

impl Default for DisplayData {
    fn default() -> Self {
        Self {
            resolution_mode: ResolutionMode::DynamicPane,
            dynamic_resize: false,
            resize_behavior: Some(ResizeBehavior::MaintainAspectRatio),
        }
    }
}

/// Quick connection quality/speed presets on the Experience / Performance tab.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum ExperiencePreset {
    #[default]
    LanHighQuality,
    BroadbandBalanced,
    LowSpeedFast,
    Custom,
}

/// Negotiated RDP color depth.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum ColorDepth {
    Bpp16,
    Bpp24,
    #[default]
    Bpp32,
}

impl ColorDepth {
    #[must_use]
    pub const fn bits(self) -> u16 {
        match self {
            Self::Bpp16 => 16,
            Self::Bpp24 => 24,
            Self::Bpp32 => 32,
        }
    }
}

/// Graphics pipeline codec preference (MS-RDPEGFX).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum CodecPreference {
    #[default]
    Auto,
    Avc444Quality,
    Avc420Smooth,
    RemoteFxProgressive,
    Uncompressed,
}

/// Experience / Performance tab configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ExperienceData {
    pub preset: ExperiencePreset,
    pub color_depth: ColorDepth,
    pub desktop_wallpaper: bool,
    pub font_smoothing: bool,
    pub full_window_drag: bool,
    pub menu_animations: bool,
    pub visual_themes: bool,
    pub codec_preference: CodecPreference,
    pub bitmap_caching: bool,
    pub bulk_compression: bool,
}

impl Default for ExperienceData {
    fn default() -> Self {
        Self::from_preset(ExperiencePreset::LanHighQuality)
    }
}

impl ExperienceData {
    /// Construct settings matching one of the built-in quality/performance presets.
    #[must_use]
    pub fn from_preset(preset: ExperiencePreset) -> Self {
        match preset {
            ExperiencePreset::LanHighQuality | ExperiencePreset::Custom => Self {
                preset,
                color_depth: ColorDepth::Bpp32,
                desktop_wallpaper: true,
                font_smoothing: true,
                full_window_drag: true,
                menu_animations: true,
                visual_themes: true,
                codec_preference: CodecPreference::Auto,
                bitmap_caching: true,
                bulk_compression: true,
            },
            ExperiencePreset::BroadbandBalanced => Self {
                preset,
                color_depth: ColorDepth::Bpp32,
                desktop_wallpaper: false,
                font_smoothing: true,
                full_window_drag: false,
                menu_animations: false,
                visual_themes: true,
                codec_preference: CodecPreference::Avc420Smooth,
                bitmap_caching: true,
                bulk_compression: true,
            },
            ExperiencePreset::LowSpeedFast => Self {
                preset,
                color_depth: ColorDepth::Bpp16,
                desktop_wallpaper: false,
                font_smoothing: false,
                full_window_drag: false,
                menu_animations: false,
                visual_themes: false,
                codec_preference: CodecPreference::RemoteFxProgressive,
                bitmap_caching: true,
                bulk_compression: true,
            },
        }
    }
}

/// Uniform settings block attached to Profile, Group, and Server nodes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct NodeSettings {
    pub credentials: Inheritable<CredentialsData>,
    pub resources: Inheritable<ResourcesData>,
    pub display: Inheritable<DisplayData>,
    pub experience: Inheritable<ExperienceData>,
}

impl NodeSettings {
    /// Settings for a root Profile node, where inheritance is off by default.
    #[must_use]
    pub fn root_default() -> Self {
        Self {
            credentials: Inheritable::own(CredentialsData::default()),
            resources: Inheritable::own(ResourcesData::default()),
            display: Inheritable::own(DisplayData::default()),
            experience: Inheritable::own(ExperienceData::default()),
        }
    }

    /// Upgrade legacy setting fields in place so subsequent saves write the canonical form.
    pub fn canonicalize(&mut self) {
        self.display.value.canonicalize();
    }
}

/// Fully resolved settings after walking Profile -> ancestor Groups -> target node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectiveSettings {
    pub credentials: CredentialsData,
    pub resources: ResourcesData,
    pub display: DisplayData,
    pub experience: ExperienceData,
}

impl Default for EffectiveSettings {
    fn default() -> Self {
        Self {
            credentials: CredentialsData::default(),
            resources: ResourcesData::default(),
            display: DisplayData::default(),
            experience: ExperienceData::default(),
        }
    }
}

/// Resolve effective settings from an ancestor chain `[root_profile, ..., target_node]`.
/// Each tab overrides the accumulated setting whenever `inherit == false`.
/// Index 0 (root profile) always seeds the base values even if marked inherit.
#[must_use]
pub fn resolve_effective_settings(chain: &[&NodeSettings]) -> EffectiveSettings {
    let mut effective = EffectiveSettings::default();
    for (idx, node) in chain.iter().enumerate() {
        let is_root = idx == 0;
        if is_root || !node.credentials.inherit {
            effective.credentials = node.credentials.value.clone();
        }
        if is_root || !node.resources.inherit {
            effective.resources = node.resources.value.clone();
        }
        if is_root || !node.display.inherit {
            effective.display = node.display.value.clone();
        }
        if is_root || !node.experience.inherit {
            effective.experience = node.experience.value.clone();
        }
    }
    effective
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn downward_inheritance_and_per_tab_override() {
        let mut root = NodeSettings::root_default();
        root.credentials.value.username = "admin".to_owned();
        root.credentials.value.domain = "CORP".to_owned();
        root.resources.value.printers = true;
        root.display.value.resolution_mode =
            ResolutionMode::Preset(super::super::resolution::StandardResolution::R1920x1080);

        let mut group = NodeSettings::default(); // inherit=true on all tabs
        group.resources.inherit = false;
        group.resources.value.clipboard = false;
        group.resources.value.printers = false;

        let mut server = NodeSettings::default();
        server.display.inherit = false;
        server.display.value.resolution_mode = ResolutionMode::Custom {
            width: 1601,
            height: 900,
        };

        let resolved = resolve_effective_settings(&[&root, &group, &server]);
        // Credentials inherited all the way from root
        assert_eq!(resolved.credentials.username, "admin");
        assert_eq!(resolved.credentials.domain, "CORP");
        // Resources overridden at group level
        assert!(!resolved.resources.clipboard);
        assert!(!resolved.resources.printers);
        // Display overridden at server level
        assert_eq!(
            resolved.display.resolution_mode.resolve_dimensions(800, 600),
            (1600, 900)
        );
        // Experience inherited from root default (LanHighQuality)
        assert_eq!(resolved.experience.color_depth, ColorDepth::Bpp32);
    }

    #[test]
    fn experience_presets_update_flags() {
        let exp = ExperienceData::from_preset(ExperiencePreset::LowSpeedFast);
        assert_eq!(exp.color_depth, ColorDepth::Bpp16);
        assert!(!exp.desktop_wallpaper);
        assert!(!exp.font_smoothing);
        assert_eq!(exp.codec_preference, CodecPreference::RemoteFxProgressive);
    }

    #[test]
    fn resize_behavior_legacy_deserialization_and_inheritance() {
        let legacy_true: DisplayData =
            serde_json::from_str(r#"{"resolution_mode":"DynamicPane","dynamic_resize":true}"#)
                .expect("legacy true");
        assert_eq!(
            legacy_true.effective_resize_behavior(),
            ResizeBehavior::AutoReconnectNewAspectRatio
        );

        let legacy_false: DisplayData =
            serde_json::from_str(r#"{"resolution_mode":"DynamicPane","dynamic_resize":false}"#)
                .expect("legacy false");
        assert_eq!(
            legacy_false.effective_resize_behavior(),
            ResizeBehavior::MaintainAspectRatio
        );

        let mut root = NodeSettings::root_default();
        root.display.value.resize_behavior = Some(ResizeBehavior::AutoReconnectNewAspectRatio);
        let group = NodeSettings::default(); // inherits from root
        let mut server = NodeSettings::default();
        server.display.inherit = false;
        server.display.value.resize_behavior = Some(ResizeBehavior::MaintainAspectRatio);

        let eff_group = resolve_effective_settings(&[&root, &group]);
        assert_eq!(
            eff_group.display.effective_resize_behavior(),
            ResizeBehavior::AutoReconnectNewAspectRatio
        );

        let eff_server = resolve_effective_settings(&[&root, &group, &server]);
        assert_eq!(
            eff_server.display.effective_resize_behavior(),
            ResizeBehavior::MaintainAspectRatio
        );
    }

    #[test]
    fn server_tree_display_label_respects_show_ip_toggle_and_legacy_json() {
        let mut srv = ServerIdentity {
            host: "10.0.0.25".to_owned(),
            port: 3389,
            display_name: "DC01".to_owned(),
            show_ip_in_tree: false,
        };
        assert_eq!(srv.tree_display_label(), "DC01");

        srv.show_ip_in_tree = true;
        assert_eq!(srv.tree_display_label(), "DC01 (10.0.0.25)");

        // Same display name as host should not duplicate
        let same_name = ServerIdentity {
            host: "10.0.0.25".to_owned(),
            port: 3389,
            display_name: "10.0.0.25".to_owned(),
            show_ip_in_tree: true,
        };
        assert_eq!(same_name.tree_display_label(), "10.0.0.25");

        // Blank display name falls back to host cleanly without empty prefix
        let blank_name = ServerIdentity {
            host: "10.0.0.25".to_owned(),
            port: 3389,
            display_name: "  ".to_owned(),
            show_ip_in_tree: true,
        };
        assert_eq!(blank_name.tree_display_label(), "10.0.0.25");

        // Empty host falls back to display name cleanly
        let empty_host = ServerIdentity {
            host: String::new(),
            port: 3389,
            display_name: "DC01".to_owned(),
            show_ip_in_tree: true,
        };
        assert_eq!(empty_host.tree_display_label(), "DC01");

        // Legacy profile JSON without `show_ip_in_tree` defaults to false
        let legacy: ServerIdentity =
            serde_json::from_str(r#"{"host":"10.0.0.25","port":3389,"display_name":"DC01"}"#)
                .expect("legacy ServerIdentity");
        assert!(!legacy.show_ip_in_tree);
        assert_eq!(legacy.tree_display_label(), "DC01");
    }
}
