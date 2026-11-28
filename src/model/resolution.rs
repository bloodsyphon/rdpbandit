use std::fmt;

use serde::{Deserialize, Serialize};

/// Standard fixed desktop resolution presets exposed in Display Settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StandardResolution {
    R800x600,
    R1024x768,
    R1280x720,
    R1280x1024,
    R1440x900,
    R1600x900,
    R1920x1080,
    R2560x1440,
    R3840x2160,
}

impl StandardResolution {
    /// All standard resolution presets in ascending order.
    pub const ALL: &'static [Self] = &[
        Self::R800x600,
        Self::R1024x768,
        Self::R1280x720,
        Self::R1280x1024,
        Self::R1440x900,
        Self::R1600x900,
        Self::R1920x1080,
        Self::R2560x1440,
        Self::R3840x2160,
    ];

    /// Width and height in pixels.
    #[must_use]
    pub const fn dimensions(self) -> (u16, u16) {
        match self {
            Self::R800x600 => (800, 600),
            Self::R1024x768 => (1024, 768),
            Self::R1280x720 => (1280, 720),
            Self::R1280x1024 => (1280, 1024),
            Self::R1440x900 => (1440, 900),
            Self::R1600x900 => (1600, 900),
            Self::R1920x1080 => (1920, 1080),
            Self::R2560x1440 => (2560, 1440),
            Self::R3840x2160 => (3840, 2160),
        }
    }

    /// Human-readable resolution label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::R800x600 => "800 x 600",
            Self::R1024x768 => "1024 x 768",
            Self::R1280x720 => "1280 x 720",
            Self::R1280x1024 => "1280 x 1024",
            Self::R1440x900 => "1440 x 900",
            Self::R1600x900 => "1600 x 900",
            Self::R1920x1080 => "1920 x 1080",
            Self::R2560x1440 => "2560 x 1440",
            Self::R3840x2160 => "3840 x 2160",
        }
    }
}

impl fmt::Display for StandardResolution {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// How the remote session resolution is determined on initial connection and resize.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum ResolutionMode {
    /// Automatically match the right-side RDP display pane dimensions (default).
    #[default]
    DynamicPane,
    /// Use a standard resolution preset.
    Preset(StandardResolution),
    /// Use an arbitrary user-entered resolution.
    Custom { width: u16, height: u16 },
}

impl ResolutionMode {
    /// Resolve initial desktop dimensions given the current right-pane pixel allocation.
    /// Ensures even width and minimum bounds expected by RDP servers.
    #[must_use]
    pub fn resolve_dimensions(self, pane_width: u16, pane_height: u16) -> (u16, u16) {
        let (w, h) = match self {
            Self::DynamicPane => (pane_width, pane_height),
            Self::Preset(preset) => preset.dimensions(),
            Self::Custom { width, height } => (width, height),
        };
        normalize_rdp_dimensions(w, h)
    }
}

/// Clamp dimensions to safe RDP bounds and even horizontal alignment.
#[must_use]
pub fn normalize_rdp_dimensions(width: u16, height: u16) -> (u16, u16) {
    let clamped_w = width.clamp(200, 8192);
    let clamped_h = height.clamp(200, 8192);
    // RDP desktop widths are required by many servers/codecs to be even.
    let even_w = if clamped_w % 2 == 1 {
        clamped_w.saturating_sub(1).max(200)
    } else {
        clamped_w
    };
    (even_w, clamped_h)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_dynamic_preset_and_custom_resolutions() {
        assert_eq!(
            ResolutionMode::DynamicPane.resolve_dimensions(1355, 768),
            (1354, 768)
        );
        assert_eq!(
            ResolutionMode::Preset(StandardResolution::R1920x1080).resolve_dimensions(800, 600),
            (1920, 1080)
        );
        assert_eq!(
            ResolutionMode::Custom {
                width: 100,
                height: 9000
            }
            .resolve_dimensions(800, 600),
            (200, 8192)
        );
    }
}
