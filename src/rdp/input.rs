use ironrdp::input::{Database, MouseButton, Operation, Scancode, WheelRotations};
use ironrdp::pdu::input::fast_path::FastPathInputEvent;

/// Translate a GTK4 hardware keycode (X11/Wayland evdev + 8) to an RDP PS/2 Set 1 scancode.
#[must_use]
pub fn gtk_keycode_to_scancode(gtk_keycode: u32) -> Option<Scancode> {
    let evdev = gtk_keycode.checked_sub(8)?;
    evdev_to_scancode(evdev)
}

/// Map a Linux evdev keycode to an RDP PS/2 Set 1 scancode.
#[must_use]
pub const fn evdev_to_scancode(evdev: u32) -> Option<Scancode> {
    // Standard AT Set 1 scancodes match Linux evdev directly for 1..=88.
    let (extended, code) = match evdev {
        1..=83 => (false, evdev as u8),
        85 => (false, 0x55),
        86 => (false, 0x56), // KEY_102ND
        87 => (false, 0x57), // F11
        88 => (false, 0x58), // F12
        96 => (true, 0x1C),  // KP Enter
        97 => (true, 0x1D),  // Right Ctrl
        98 => (true, 0x35),  // KP Slash
        99 => (true, 0x37),  // SysRq / PrintScreen
        100 => (true, 0x38), // Right Alt
        102 => (true, 0x47), // Home
        103 => (true, 0x48), // Up
        104 => (true, 0x49), // PageUp
        105 => (true, 0x4B), // Left
        106 => (true, 0x4D), // Right
        107 => (true, 0x4F), // End
        108 => (true, 0x50), // Down
        109 => (true, 0x51), // PageDown
        110 => (true, 0x52), // Insert
        111 => (true, 0x53), // Delete
        119 => (false, 0x45), // Pause (basic approximation)
        125 => (true, 0x5B), // Left Super / Meta
        126 => (true, 0x5C), // Right Super / Meta
        127 => (true, 0x5D), // Compose / Menu
        _ => return None,
    };
    Some(Scancode::from_u8(extended, code))
}

/// Map a GTK mouse button index (1=Left, 2=Middle, 3=Right, 8=X1, 9=X2) to IronRDP.
#[must_use]
pub fn gtk_button_to_rdp(button: u32) -> Option<MouseButton> {
    u16::try_from(button).ok().and_then(MouseButton::from_native_button)
}

/// Generate the FastPath Ctrl+Alt+Del press & release sequence.
pub fn ctrl_alt_del_events(db: &mut Database) -> Vec<FastPathInputEvent> {
    let lctrl = Scancode::from_u8(false, 0x1D);
    let lalt = Scancode::from_u8(false, 0x38);
    let del = Scancode::from_u8(true, 0x53);

    db.apply([
        Operation::KeyPressed(lctrl),
        Operation::KeyPressed(lalt),
        Operation::KeyPressed(del),
        Operation::KeyReleased(del),
        Operation::KeyReleased(lalt),
        Operation::KeyReleased(lctrl),
    ])
    .into_iter()
    .collect()
}

/// Build wheel scroll operations from GTK scroll deltas.
#[must_use]
pub fn scroll_operations(dx: f64, dy: f64) -> Vec<Operation> {
    let mut ops = Vec::new();
    if dy.abs() > f64::EPSILON {
        let units = (-dy * 120.0).round().clamp(-32767.0, 32767.0) as i16;
        if units != 0 {
            ops.push(Operation::WheelRotations(WheelRotations {
                is_vertical: true,
                rotation_units: units,
            }));
        }
    }
    if dx.abs() > f64::EPSILON {
        let units = (dx * 120.0).round().clamp(-32767.0, 32767.0) as i16;
        if units != 0 {
            ops.push(Operation::WheelRotations(WheelRotations {
                is_vertical: false,
                rotation_units: units,
            }));
        }
    }
    ops
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_standard_and_extended_scancodes() {
        // GTK keycode for Esc is 9 (evdev 1)
        assert_eq!(gtk_keycode_to_scancode(9), Some(Scancode::from_u8(false, 1)));
        // GTK keycode for Delete is 119 (evdev 111 -> 0x53 extended)
        assert_eq!(
            gtk_keycode_to_scancode(119),
            Some(Scancode::from_u8(true, 0x53))
        );
        // Left Super (evdev 125 -> GTK 133)
        assert_eq!(
            gtk_keycode_to_scancode(133),
            Some(Scancode::from_u8(true, 0x5B))
        );
    }

    #[test]
    fn generates_ctrl_alt_del_sequence() {
        let mut db = Database::new();
        let events = ctrl_alt_del_events(&mut db);
        assert_eq!(events.len(), 6);
    }
}
