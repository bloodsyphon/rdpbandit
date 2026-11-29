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
    /// Resize the remote desktop in place through the RDP Display Control channel.
    ///
    /// This is the default for newly created Match Pane Size configurations. If the server
    /// does not negotiate Display Control, or refuses the request, the session stays connected
    /// and the last framebuffer is scaled locally.
    #[default]
    DynamicResize,
    /// Keep the current session resolution and scale with black bars to preserve aspect ratio.
    MaintainAspectRatio,
    /// Legacy behavior: reconnect the session at the new pane size.
    ///
    /// Retained as an explicit choice for profiles saved with `dynamic_resize: true`; new
    /// configurations never select it implicitly.
    AutoReconnectNewAspectRatio,
}

/// Resolved action for a pane-size change on an established session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResizePolicy {
    /// Resolution is fixed; ignore pane changes and scale the framebuffer locally.
    Fixed,
    /// Send a Display Control monitor-layout update over the existing connection.
    InPlace,
    /// Legacy explicit reconnect at the new pane size.
    Reconnect,
}

impl ResizePolicy {
    /// Whether a pane-size change should be sent to the running session at all.
    #[must_use]
    pub const fn resizes_remote(self) -> bool {
        !matches!(self, Self::Fixed)
    }
}

/// Display Settings tab configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "SavedDisplayData")]
pub struct DisplayData {
    pub resolution_mode: ResolutionMode,
    /// Legacy field preserved for deserializing previously saved `.rdpprof` profiles.
    pub dynamic_resize: bool,
    /// Explicit behavior when the application window/pane is resized.
    pub resize_behavior: Option<ResizeBehavior>,
}

#[derive(Deserialize)]
struct SavedDisplayData {
    #[serde(default)]
    resolution_mode: ResolutionMode,
    dynamic_resize: Option<bool>,
    resize_behavior: Option<ResizeBehavior>,
}

impl From<SavedDisplayData> for DisplayData {
    fn from(saved: SavedDisplayData) -> Self {
        // A missing legacy flag is not an explicit choice to scale locally.
        let resize_behavior = saved.resize_behavior.or_else(|| {
            if saved.dynamic_resize.is_none() {
                Self::default().resize_behavior
            } else {
                None
            }
        });
        Self {
            resolution_mode: saved.resolution_mode,
            dynamic_resize: saved.dynamic_resize.unwrap_or_default(),
            resize_behavior,
        }
    }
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

    /// Resolve what a pane-size change should do for this display configuration.
    ///
    /// Fixed presets and custom dimensions are stable: moving the divider never reinterprets
    /// them as Match Pane Size. A saved explicit aspect-ratio choice likewise stays local-only.
    #[must_use]
    pub fn resize_policy(&self) -> ResizePolicy {
        if self.resolution_mode != ResolutionMode::DynamicPane {
            return ResizePolicy::Fixed;
        }
        match self.effective_resize_behavior() {
            ResizeBehavior::DynamicResize => ResizePolicy::InPlace,
            ResizeBehavior::MaintainAspectRatio => ResizePolicy::Fixed,
            ResizeBehavior::AutoReconnectNewAspectRatio => ResizePolicy::Reconnect,
        }
    }

    /// Upgrade legacy resize fields in place so subsequent saves write the canonical form.
    ///
    /// `dynamic_resize` remains the legacy wire flag for the explicit reconnect behavior only.
    /// The new in-place mode writes `dynamic_resize: false`, so an older build that only knows
    /// the legacy flag falls back to local scaling instead of reconnecting.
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
            resize_behavior: Some(ResizeBehavior::DynamicResize),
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
///
/// The pinned IronRDP connector only advertises the RemoteFX bitmap codec; it has no H.264/AVC
/// codec capability and no progressive-RemoteFX advertisement. [`Self::Avc444Quality`],
/// [`Self::Avc420Smooth`], and [`Self::RemoteFxProgressive`] are kept so profiles written by
/// older builds still open and round-trip their saved value. Connections use the documented
/// fallback from [`Self::effective_codec`] until the operator chooses a supported codec.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum CodecPreference {
    /// Advertise RemoteFX when the server offers it; the server still chooses the final codec.
    #[default]
    Auto,
    /// Legacy preference saved by older builds. This client cannot advertise H.264/AVC 444.
    Avc444Quality,
    /// Legacy preference saved by older builds. This client cannot advertise H.264/AVC 420.
    Avc420Smooth,
    /// Legacy preference saved by older builds. This client cannot advertise RemoteFX Progressive.
    RemoteFxProgressive,
    /// Advertise no bitmap codecs so the server falls back to uncompressed bitmap updates.
    Uncompressed,
}

/// A bitmap-codec choice that the pinned IronRDP connector can actually advertise.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EffectiveCodec {
    /// Advertise the RemoteFX bitmap codec; the server still decides whether to use it.
    Automatic,
    /// Advertise no bitmap codecs; the server falls back to uncompressed bitmap updates.
    /// The `qoi`/`qoiz` IronRDP features are not enabled in this build, so no bitmap codec
    /// remains advertised for this choice.
    Uncompressed,
}

impl CodecPreference {
    /// Whether this build can advertise the saved preference without changing its meaning.
    #[must_use]
    pub const fn is_supported(self) -> bool {
        matches!(self, Self::Auto | Self::Uncompressed)
    }

    /// Codec advertisement actually used for this saved preference.
    ///
    /// Documented fallbacks for values that the pinned connector cannot advertise:
    /// * `Avc444Quality` -> [`EffectiveCodec::Uncompressed`], the sharpest supported option.
    /// * `Avc420Smooth` and `RemoteFxProgressive` -> [`EffectiveCodec::Automatic`] (RemoteFX).
    #[must_use]
    pub const fn effective_codec(self) -> EffectiveCodec {
        match self {
            Self::Auto | Self::Avc420Smooth | Self::RemoteFxProgressive => EffectiveCodec::Automatic,
            Self::Avc444Quality | Self::Uncompressed => EffectiveCodec::Uncompressed,
        }
    }

    /// Whether the advertised drawing flags allow lossy bitmap compression.
    ///
    /// This mirrors the mapping used before the codec list was reduced, so opening an old
    /// profile does not silently change its visual-fidelity intent.
    #[must_use]
    pub const fn allows_lossy_bitmap_compression(self) -> bool {
        matches!(
            self,
            Self::Auto | Self::Avc420Smooth | Self::RemoteFxProgressive
        )
    }
}

/// Effective graphics advertisement derived from the Experience preferences.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GraphicsCapabilities {
    pub codec: EffectiveCodec,
    /// Advertise `ALLOW_DYNAMIC_COLOR_FIDELITY` and `ALLOW_COLOR_SUBSAMPLING` drawing flags.
    pub lossy_bitmap_compression: bool,
    /// Whether a persistent bitmap cache is advertised. The pinned `ironrdp-connector` 0.10
    /// hard-codes an empty bitmap cache and offers no configuration for it, so this is always
    /// `false`; the saved preference is retained in the profile but has no connection effect.
    pub persistent_bitmap_caching: bool,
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
    /// Effective graphics capability advertisement for this saved preference.
    ///
    /// This is the single mapping shared by the Experience settings UI and connector
    /// construction. Unsupported saved codec preferences are mapped to a supported fallback for
    /// connection purposes here, while the stored [`Self::codec_preference`] stays untouched so
    /// the original value round-trips across open/save and unrelated edits.
    #[must_use]
    pub fn graphics_capabilities(&self) -> GraphicsCapabilities {
        GraphicsCapabilities {
            codec: self.codec_preference.effective_codec(),
            lossy_bitmap_compression: self.codec_preference.allows_lossy_bitmap_compression(),
            persistent_bitmap_caching: false,
        }
    }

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
                codec_preference: CodecPreference::Auto,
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
                codec_preference: CodecPreference::Auto,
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
        assert_eq!(exp.codec_preference, CodecPreference::Auto);
        assert_eq!(exp.graphics_capabilities().codec, EffectiveCodec::Automatic);
        assert!(exp.graphics_capabilities().lossy_bitmap_compression);
    }

    #[test]
    fn legacy_codec_preferences_keep_saved_values_and_use_documented_fallbacks() {
        // Every legacy value must still deserialize, round-trip unchanged through JSON, and map
        // to the same supported advertisement the connector consumes.
        let cases = [
            (
                "Avc444Quality",
                CodecPreference::Avc444Quality,
                EffectiveCodec::Uncompressed,
                false,
            ),
            (
                "Avc420Smooth",
                CodecPreference::Avc420Smooth,
                EffectiveCodec::Automatic,
                true,
            ),
            (
                "RemoteFxProgressive",
                CodecPreference::RemoteFxProgressive,
                EffectiveCodec::Automatic,
                true,
            ),
            (
                "Auto",
                CodecPreference::Auto,
                EffectiveCodec::Automatic,
                true,
            ),
            (
                "Uncompressed",
                CodecPreference::Uncompressed,
                EffectiveCodec::Uncompressed,
                false,
            ),
        ];

        for (saved, expected_preference, expected_codec, expected_lossy) in cases {
            let json = format!(r#"{{"codec_preference":"{saved}","bitmap_caching":false}}"#);
            let exp: ExperienceData = serde_json::from_str(&json).expect("legacy experience");
            assert_eq!(exp.codec_preference, expected_preference);
            assert!(!exp.bitmap_caching, "saved caching value is preserved");
            let graphics = exp.graphics_capabilities();
            assert_eq!(graphics.codec, expected_codec, "fallback for {saved}");
            assert_eq!(graphics.lossy_bitmap_compression, expected_lossy);
            assert!(!graphics.persistent_bitmap_caching);

            let round_trip = serde_json::to_string(&exp).expect("serialize experience");
            let reopened: ExperienceData =
                serde_json::from_str(&round_trip).expect("reopened experience");
            assert_eq!(
                reopened.codec_preference, expected_preference,
                "saved preference is not silently rewritten"
            );
        }
    }

    #[test]
    fn legacy_graphics_preferences_survive_profile_save_and_open() {
        use crate::crypto::file_format::{save_profile_with_keys_dir, try_open_profile_with_keys_dir};
        use crate::crypto::{OpenOutcome, OpenProfile, ProtectionMode};

        let dir = std::env::temp_dir().join(format!("rdpbandit-graphics-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("graphics.rdpprof");
        let keys = dir.join("keys");
        let mut profile = OpenProfile::create_new("Graphics", ProtectionMode::Unprotected, None)
            .unwrap();
        for preference in [CodecPreference::Avc444Quality, CodecPreference::Avc420Smooth, CodecPreference::RemoteFxProgressive] {
            let experience = &mut profile.payload.settings.experience.value;
            experience.codec_preference = preference;
            experience.bitmap_caching = true;
            experience.color_depth = ColorDepth::Bpp16;
            save_profile_with_keys_dir(&profile, &path, &keys).unwrap();
            let OpenOutcome::Opened(reopened) = try_open_profile_with_keys_dir(&path, &keys).unwrap() else {
                panic!("unprotected Profile should open without a password");
            };
            let experience = reopened.payload.settings.experience.value;
            assert_eq!(experience.codec_preference, preference);
            assert!(experience.bitmap_caching);
            assert!(!experience.graphics_capabilities().persistent_bitmap_caching);
            assert_eq!(experience.color_depth, ColorDepth::Bpp16);
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn unrelated_edits_do_not_rewrite_legacy_graphics_preferences() {
        let mut root = NodeSettings::root_default();
        root.experience.value.codec_preference = CodecPreference::RemoteFxProgressive;
        root.experience.value.bitmap_caching = false;

        // An unrelated color-depth edit leaves the saved graphics preference alone.
        root.experience.value.color_depth = ColorDepth::Bpp16;
        let group = NodeSettings::default(); // inherits the edited Experience tab

        let resolved = resolve_effective_settings(&[&root, &group]);
        assert_eq!(resolved.experience.color_depth, ColorDepth::Bpp16);
        assert_eq!(
            resolved.experience.codec_preference,
            CodecPreference::RemoteFxProgressive
        );
        assert!(!resolved.experience.bitmap_caching);
        assert_eq!(
            resolved.experience.graphics_capabilities().codec,
            EffectiveCodec::Automatic
        );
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
        assert_eq!(legacy_true.resize_policy(), ResizePolicy::Reconnect);

        let legacy_false: DisplayData =
            serde_json::from_str(r#"{"resolution_mode":"DynamicPane","dynamic_resize":false}"#)
                .expect("legacy false");
        assert_eq!(
            legacy_false.effective_resize_behavior(),
            ResizeBehavior::MaintainAspectRatio
        );
        assert_eq!(legacy_false.resize_policy(), ResizePolicy::Fixed);

        // Profiles without a saved resize choice use the current default.
        let unspecified: DisplayData =
            serde_json::from_str(r#"{"resolution_mode":"DynamicPane"}"#).expect("unspecified");
        assert_eq!(unspecified, DisplayData::default());
        assert_eq!(unspecified.resize_policy(), ResizePolicy::InPlace);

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
        assert_eq!(eff_server.display.resize_policy(), ResizePolicy::Fixed);
    }

    #[test]
    fn new_display_defaults_to_in_place_resize_without_reinterpreting_saved_modes() {
        let defaults = DisplayData::default();
        assert_eq!(
            defaults.effective_resize_behavior(),
            ResizeBehavior::DynamicResize
        );
        assert_eq!(defaults.resize_policy(), ResizePolicy::InPlace);
        assert!(!defaults.dynamic_resize, "legacy reconnect flag stays false");
        assert_eq!(
            defaults.resolution_mode.resolve_dimensions(1355, 767),
            (1354, 767),
            "Match Pane Size uses the normalized pane dimensions"
        );

        let explicit_aspect = DisplayData {
            resize_behavior: Some(ResizeBehavior::MaintainAspectRatio),
            ..DisplayData::default()
        };
        assert_eq!(explicit_aspect.resize_policy(), ResizePolicy::Fixed);

        let explicit_legacy_reconnect = DisplayData {
            resize_behavior: Some(ResizeBehavior::AutoReconnectNewAspectRatio),
            ..DisplayData::default()
        };
        assert_eq!(
            explicit_legacy_reconnect.resize_policy(),
            ResizePolicy::Reconnect
        );

        // Fixed presets and custom dimensions are never reinterpreted as Match Pane Size,
        // even when an older or newer profile stored a dynamic resize preference.
        let fixed_preset = DisplayData {
            resolution_mode: ResolutionMode::Preset(super::super::resolution::StandardResolution::R1920x1080),
            resize_behavior: Some(ResizeBehavior::DynamicResize),
            ..DisplayData::default()
        };
        assert_eq!(fixed_preset.resize_policy(), ResizePolicy::Fixed);

        let custom = DisplayData {
            resolution_mode: ResolutionMode::Custom {
                width: 1440,
                height: 900,
            },
            resize_behavior: Some(ResizeBehavior::AutoReconnectNewAspectRatio),
            ..DisplayData::default()
        };
        assert_eq!(custom.resize_policy(), ResizePolicy::Fixed);
    }

    #[test]
    fn canonicalize_keeps_in_place_mode_out_of_the_legacy_reconnect_flag() {
        let mut defaults = DisplayData::default();
        defaults.canonicalize();
        assert_eq!(
            defaults.resize_behavior,
            Some(ResizeBehavior::DynamicResize)
        );
        assert!(!defaults.dynamic_resize);

        let mut legacy_reconnect = DisplayData {
            resize_behavior: None,
            dynamic_resize: true,
            ..DisplayData::default()
        };
        legacy_reconnect.canonicalize();
        assert_eq!(
            legacy_reconnect.resize_behavior,
            Some(ResizeBehavior::AutoReconnectNewAspectRatio)
        );
        assert!(legacy_reconnect.dynamic_resize);

        let mut explicit_aspect = DisplayData {
            resize_behavior: Some(ResizeBehavior::MaintainAspectRatio),
            dynamic_resize: true,
            ..DisplayData::default()
        };
        explicit_aspect.canonicalize();
        assert_eq!(
            explicit_aspect.resize_behavior,
            Some(ResizeBehavior::MaintainAspectRatio)
        );
        assert!(!explicit_aspect.dynamic_resize);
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
