use std::fs::File;
use std::io::{self, Read, Write};

use lunalockbox::{Error, Result};
use rustix::termios::{
    InputModes, LocalModes, OptionalActions, SpecialCodeIndex, Termios, tcgetattr, tcsetattr,
};
use zeroize::{Zeroize, Zeroizing};

// Bound each private field independently of the larger streaming import limits.
const MAX_INPUT: usize = 256 * 256 + 255;

struct Terminal {
    file: File,
    saved: Option<Termios>,
}

impl Terminal {
    fn private() -> io::Result<Self> {
        let file = File::options().read(true).write(true).open("/dev/tty")?;
        let original = tcgetattr(&file)?;
        let mut settings = original.clone();
        let terminal = Self {
            file,
            saved: Some(original),
        };

        // Configure before displaying the prompt. Canonical mode can silently
        // truncate long input. Read Ctrl-C as a byte so cleanup runs on abort.
        let disabled = LocalModes::ECHO
            | LocalModes::ECHONL
            | LocalModes::ICANON
            | LocalModes::ISIG
            | LocalModes::IEXTEN;
        settings.local_modes.remove(disabled);
        settings.input_modes = InputModes::empty();
        settings.special_codes[SpecialCodeIndex::VMIN] = 1;
        settings.special_codes[SpecialCodeIndex::VTIME] = 0;
        tcsetattr(&terminal.file, OptionalActions::Flush, &settings)?;
        if tcgetattr(&terminal.file)?.local_modes.intersects(disabled) {
            return Err(io::Error::other("private input unavailable"));
        }
        Ok(terminal)
    }

    fn restore(&mut self) -> io::Result<()> {
        if let Some(saved) = &self.saved {
            // Discard pending keystrokes before handing the terminal back.
            tcsetattr(&self.file, OptionalActions::Flush, saved)?;
            self.saved = None;
        }
        Ok(())
    }
}

impl Drop for Terminal {
    fn drop(&mut self) {
        let _ = self.restore();
    }
}

/// Read one hidden UTF-8 field on the controlling terminal. Ctrl-C and Ctrl-D
/// cancel input. A field longer than 65,791 bytes fails without truncation.
pub fn prompt(label: &str) -> Result<Zeroizing<String>> {
    let mut terminal = Terminal::private()?;
    terminal.file.write_all(label.as_bytes())?;
    let answer = read_line(&mut terminal.file);
    terminal.file.write_all(b"\n")?;
    terminal.restore()?;
    answer
}

fn read_line(input: &mut impl Read) -> Result<Zeroizing<String>> {
    // Never grow a secret buffer into a second allocation.
    let mut line = Zeroizing::new(Vec::with_capacity(MAX_INPUT));
    let mut byte = Zeroizing::new([0u8]);
    let mut failure = None;
    let mut pasting = false;
    let mut matched = 0;
    loop {
        input.read_exact(&mut byte[..])?;
        // Some terminals delimit pasted input. A newline or Ctrl-C inside a
        // paste must never end a prompt while the rest of the paste arrives.
        let marker = if pasting { b"\x1b[201~" } else { b"\x1b[200~" };
        if byte[0] == marker[matched] {
            matched += 1;
            if matched == marker.len() {
                pasting = !pasting;
                matched = 0;
            }
            continue;
        }
        if matched != 0 {
            failure = Some(Error::InvalidInput);
            matched = usize::from(byte[0] == 0x1b);
        }
        match byte[0] {
            c if pasting && c.is_ascii_control() => failure = Some(Error::InvalidInput),
            3 | 4 => return Err(Error::InvalidInput), // Ctrl-C, Ctrl-D
            b'\n' | b'\r' => break,
            // Keep echo off through Enter even when rejecting a long paste.
            _ if failure.is_some() => continue,
            21 => line.zeroize(), // Ctrl-U
            8 | 127 | 23 => {
                let Ok(text) = std::str::from_utf8(&line) else {
                    failure = Some(Error::InvalidInput);
                    continue;
                };
                let keep = if byte[0] == 23 {
                    // Ctrl-W
                    text.trim_end()
                        .trim_end_matches(|c: char| !c.is_whitespace())
                        .len()
                } else {
                    text.char_indices().next_back().map_or(0, |(i, _)| i)
                };
                line[keep..].zeroize();
                line.truncate(keep);
            }
            c if c.is_ascii_control() => failure = Some(Error::InvalidInput),
            _ if line.len() == MAX_INPUT => failure = Some(Error::TooLarge),
            c => line.push(c),
        }
    }
    if let Some(error) = failure {
        return Err(error);
    }
    String::from_utf8(std::mem::take(&mut *line))
        .map(Zeroizing::new)
        .map_err(|error| {
            error.into_bytes().zeroize();
            Error::InvalidInput
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_fields_preserve_utf8_and_support_line_editing() {
        let mut input = "x\u{15}  field Å\u{7f}text \u{17}été \r".as_bytes();
        assert_eq!(read_line(&mut input).unwrap().as_str(), "  field été ");
        let mut input = "été🌙\u{8}\n".as_bytes();
        assert_eq!(read_line(&mut input).unwrap().as_str(), "été");
        for mut bad in [
            &b"partial"[..],
            b"stop\x04\n",
            b"bad\xff\n",
            b"bad\0\n",
            b"\x1b[A\n",
            b"\xc3\x7f\n",
        ] {
            assert!(read_line(&mut bad).is_err());
        }
    }

    #[test]
    fn bracketed_paste_never_submits_more_than_one_field() {
        let mut valid = &b"\x1b[200~one field\x1b[201~\n"[..];
        assert_eq!(read_line(&mut valid).unwrap().as_str(), "one field");
        let mut invalid = &b"\x1b[200~start\r\nstop\x03more\x1b[201~\nnext"[..];
        assert!(matches!(read_line(&mut invalid), Err(Error::InvalidInput)));
        assert_eq!(invalid, b"next");
    }

    #[test]
    fn long_lines_are_bounded_and_consumed_through_enter() {
        let line = "x".repeat(MAX_INPUT);
        assert_eq!(
            read_line(&mut format!("{line}\n").as_bytes())
                .unwrap()
                .len(),
            MAX_INPUT
        );
        let pasted = format!("{line}more\nnext\n");
        let mut bytes = pasted.as_bytes();
        assert!(matches!(read_line(&mut bytes), Err(Error::TooLarge)));
        assert_eq!(bytes, b"next\n");
    }
}
