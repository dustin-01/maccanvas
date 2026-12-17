use std::collections::HashMap;

use maccanvas::{
    error::Result,
    input::{self, Command},
    profiles::Settings,
};

// Apple's Screen Sharing server accepts XK_Meta_L as Option. Leave physical Alt
// on its existing XK_Alt_L mapping; some Macs interpret that keysym as Command.
const WORD_OPTION: u32 = 0xffe7;
const MODIFIERS: [u32; 5] = [
    input::SHIFT,
    input::CONTROL,
    input::OPTION,
    input::COMMAND,
    WORD_OPTION,
];

fn word_edit_key(symbol: u32) -> bool {
    matches!(symbol, 0xff08 | 0xff51 | 0xff53) // Backspace, Left, Right
}

#[derive(Default)]
pub(super) struct Keyboard {
    keys: HashMap<String, u32>,
    modifiers: [bool; MODIFIERS.len()],
}

impl Keyboard {
    pub(super) fn is_held(&self, identifier: &str) -> bool {
        self.keys.contains_key(identifier)
    }

    pub(super) fn paste(&self, mut send: impl FnMut(Command) -> Result<()>) -> Result<()> {
        let [shift, control, alt, command, word] = self.modifiers;
        if !self.keys.is_empty() || shift || control || alt || word {
            return Ok(());
        }
        if !command {
            send(Command::Key {
                keysym: input::COMMAND,
                down: true,
            })?;
        }
        for down in [true, false] {
            send(Command::Key {
                keysym: u32::from(b'v'),
                down,
            })?;
        }
        if !command {
            send(Command::Key {
                keysym: input::COMMAND,
                down: false,
            })?;
        }
        Ok(())
    }

    pub(super) fn release(self, mut send: impl FnMut(Command) -> Result<()>) -> Result<()> {
        for keysym in self.keys.into_values() {
            send(Command::Key {
                keysym,
                down: false,
            })?;
        }
        for (pressed, keysym) in self.modifiers.into_iter().zip(MODIFIERS) {
            if pressed {
                send(Command::Key {
                    keysym,
                    down: false,
                })?;
            }
        }
        Ok(())
    }

    pub(super) fn forward(
        &mut self,
        key: Option<(String, u32)>,
        down: bool,
        [shift, ctrl, alt, meta]: [bool; 4],
        settings: &Settings,
        mut send: impl FnMut(Command) -> Result<()>,
    ) -> Result<()> {
        let mut restore = false;
        if !down
            && let Some((id, _)) = &key
            && let Some(keysym) = self.keys.remove(id)
        {
            // Release Backspace before restoring Command, including when Ctrl stays held.
            send(Command::Key {
                keysym,
                down: false,
            })?;
            restore = self.modifiers[4];
        }
        let word = settings.windows_word_editing
            && ctrl
            && !alt
            && !meta
            && match &key {
                Some((_, symbol)) if down => word_edit_key(*symbol),
                _ => self.keys.values().copied().any(word_edit_key),
            };
        let next = [
            shift,
            ctrl && !settings.ctrl_as_command && !word,
            alt,
            meta || (ctrl && settings.ctrl_as_command && !word),
            word,
        ];
        // Release the previous modifier before pressing its replacement.
        for pressed in [false, true] {
            if pressed && !down && !restore {
                break;
            }
            for ((held, wanted), keysym) in self.modifiers.iter_mut().zip(next).zip(MODIFIERS) {
                if wanted == pressed && *held != wanted {
                    send(Command::Key {
                        keysym,
                        down: wanted,
                    })?;
                    *held = wanted;
                }
            }
        }
        if down && let Some((id, keysym)) = key {
            self.keys.insert(id, keysym);
            send(Command::Key { keysym, down: true })?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(
        keyboard: &mut Keyboard,
        key: Option<u32>,
        down: bool,
        modifiers: [bool; 4],
        prefs: &Settings,
    ) -> Vec<(u32, bool)> {
        let mut events = Vec::new();
        keyboard
            .forward(
                key.map(|symbol| (symbol.to_string(), symbol)),
                down,
                modifiers,
                prefs,
                |command| {
                    let Command::Key { keysym, down } = command else {
                        panic!("expected a key")
                    };
                    events.push((keysym, down));
                    Ok(())
                },
            )
            .unwrap();
        events
    }

    #[test]
    fn deferred_clipboard_paste_restores_the_remote_modifier_state() {
        let settings = Settings {
            ctrl_as_command: true,
            ..Settings::default()
        };
        let mut keyboard = Keyboard::default();
        let mut packets = Vec::new();
        let mut paste = |keyboard: &Keyboard| {
            packets.clear();
            keyboard
                .paste(|command| {
                    let Command::Key { keysym, down } = command else {
                        panic!("expected a key");
                    };
                    packets.push((keysym, down));
                    Ok(())
                })
                .unwrap();
            packets.clone()
        };
        assert_eq!(
            paste(&keyboard),
            [
                (input::COMMAND, true),
                (118, true),
                (118, false),
                (input::COMMAND, false)
            ]
        );
        event(
            &mut keyboard,
            None,
            true,
            [false, true, false, false],
            &settings,
        );
        assert_eq!(paste(&keyboard), [(118, true), (118, false)]);
        event(
            &mut keyboard,
            Some(u32::from(b'a')),
            true,
            [false, true, false, false],
            &settings,
        );
        assert!(paste(&keyboard).is_empty());
    }

    #[test]
    fn word_chords_repeat_and_restore_the_held_ctrl_mapping_before_copy() {
        let ctrl = [false, true, false, false];
        for as_command in [false, true] {
            let prefs = Settings {
                ctrl_as_command: as_command,
                windows_word_editing: true,
                ..Settings::default()
            };
            let base = if as_command {
                input::COMMAND
            } else {
                input::CONTROL
            };
            for symbol in [0xff08, 0xff51, 0xff53] {
                let mut kb = Keyboard::default();
                assert_eq!(event(&mut kb, None, true, ctrl, &prefs), [(base, true)]);
                assert_eq!(
                    event(&mut kb, Some(symbol), true, ctrl, &prefs),
                    [(base, false), (WORD_OPTION, true), (symbol, true)]
                );
                assert_eq!(
                    event(&mut kb, Some(symbol), true, ctrl, &prefs),
                    [(symbol, true)]
                );
                assert_eq!(
                    event(&mut kb, Some(symbol), false, ctrl, &prefs),
                    [(symbol, false), (WORD_OPTION, false), (base, true)]
                );
                assert_eq!(event(&mut kb, Some(99), true, ctrl, &prefs), [(99, true)]);
            }
        }
    }

    #[test]
    fn selection_keeps_shift_and_releases_cleanly_when_focus_changes() {
        let prefs = Settings {
            windows_word_editing: true,
            ..Settings::default()
        };
        let mut kb = Keyboard::default();
        let selected = [true, true, false, false];
        assert_eq!(
            event(&mut kb, Some(0xff53), true, selected, &prefs),
            [(input::SHIFT, true), (WORD_OPTION, true), (0xff53, true)]
        );
        assert_eq!(
            event(&mut kb, None, false, [false, true, false, false], &prefs),
            [(input::SHIFT, false)]
        );
        let mut releases = Vec::new();
        kb.release(|command| {
            let Command::Key {
                keysym,
                down: false,
            } = command
            else {
                panic!("expected key up")
            };
            releases.push(keysym);
            Ok(())
        })
        .unwrap();
        assert_eq!(releases, [0xff53, WORD_OPTION]);
    }

    #[test]
    fn disabling_word_editing_or_holding_an_extra_modifier_keeps_the_original_shortcut() {
        for (enabled, alt, meta) in [
            (false, false, false),
            (true, true, false),
            (true, false, true),
        ] {
            let prefs = Settings {
                windows_word_editing: enabled,
                ctrl_as_command: true,
                ..Settings::default()
            };
            let sent = event(
                &mut Keyboard::default(),
                Some(0xff08),
                true,
                [false, true, alt, meta],
                &prefs,
            );
            assert!(sent.contains(&(input::COMMAND, true)));
            assert!(!sent.contains(&(WORD_OPTION, true)));
        }
    }
}
