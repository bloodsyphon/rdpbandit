pub mod profile;
pub mod resolution;
pub mod settings;

pub use profile::{
    BoxColor, GroupNode, MoveOutcome, NodeId, NodeKind, ProfilePayload, ServerNode, TrustedCert,
};
pub use resolution::{ResolutionMode, StandardResolution, normalize_rdp_dimensions};
pub use settings::{
    AudioMode, CodecPreference, ColorDepth, DisplayData, EffectiveSettings, EncryptedBlob,
    ExperienceData, ExperiencePreset, KeyboardPassthrough, NodeSettings, ResizeBehavior,
    ResourcesData, ServerIdentity, resolve_effective_settings,
};
