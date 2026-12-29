//! Safe interactive paste-mode reader with bracketed paste and input flushing.
//!
//! Security properties on Unix terminals:
//! - Uses non-canonical terminal mode via `rustix::termios` (zero `unsafe` code),
//!   avoiding the 4,095-byte Linux canonical line buffer truncation limit.
//! - Enables xterm bracketed paste (`\x1b[?2004h`) when `TERM` supports it so
//!   multi-line pastes are captured as a single command block and an embedded
//!   `exit` line inside a paste never terminates Coffee prematurely.
//! - On every exit path (normal exit, Ctrl-C, Ctrl-D, invalid UTF-8, oversized
//!   input, or panic), flushes pending kernel terminal input with
//!   `tcflush(IFlush)` and restores original terminal settings so leftover
//!   pasted lines can never spill into the user's parent shell.

use std::io::{self, Read, Write};

use crate::parser::DEFAULT_MAX_INPUT_BYTES;

/// Result of reading one entry in interactive paste mode.
#[derive(Debug, PartialEq, Eq)]
pub enum PasteEvent {
    /// A single typed line (may be `exit`/`quit` when `from_bracketed_paste` is false).
    Input {
        text: String,
        from_bracketed_paste: bool,
    },
    /// User pressed Ctrl-D / reached EOF or Ctrl-C.
    Eof,
    /// Input exceeded `DEFAULT_MAX_INPUT_BYTES`.
    TooLarge,
    /// Input contained invalid UTF-8 bytes.
    InvalidUtf8,
}

const BRACKET_START: &[u8] = b"\x1b[200~";
const BRACKET_END: &[u8] = b"\x1b[201~";

#[cfg(unix)]
pub struct PasteSession {
    original: Option<rustix::termios::Termios>,
    bracketed_enabled: bool,
    pending: Vec<u8>,
}

#[cfg(not(unix))]
pub struct PasteSession;

impl PasteSession {
    /// Starts an interactive paste session on the controlling terminal.
    pub fn enter() -> io::Result<Self> {
        #[cfg(unix)]
        {
            use rustix::termios::{tcgetattr, tcsetattr, LocalModes, OptionalActions};

            let stdin = io::stdin();
            let original = tcgetattr(&stdin).ok();
            if let Some(ref orig) = original {
                let mut raw = orig.clone();
                // Disable canonical line buffering (fixes 4,095-byte Linux truncation)
                // and local echo (we echo sanitized printable input ourselves).
                // Disable ISIG so Ctrl-C routes cleanly through our Drop/tcflush guard.
                raw.local_modes
                    .remove(LocalModes::ICANON | LocalModes::ECHO | LocalModes::ISIG);
                raw.special_codes[rustix::termios::SpecialCodeIndex::VMIN] = 1;
                raw.special_codes[rustix::termios::SpecialCodeIndex::VTIME] = 0;
                let _ = tcsetattr(&stdin, OptionalActions::Now, &raw);
            }

            let bracketed_enabled = std::env::var("TERM")
                .is_ok_and(|t| !t.is_empty() && !t.eq_ignore_ascii_case("dumb"));
            if bracketed_enabled {
                let mut stdout = io::stdout().lock();
                let _ = stdout.write_all(b"\x1b[?2004h");
                let _ = stdout.flush();
            }

            Ok(Self {
                original,
                bracketed_enabled,
                pending: Vec::new(),
            })
        }

        #[cfg(not(unix))]
        {
            Ok(Self)
        }
    }

    /// Explicitly discards any queued bytes in both userspace and kernel TTY input buffers.
    pub fn flush_input(&mut self) {
        #[cfg(unix)]
        {
            self.pending.clear();
            let stdin = io::stdin();
            let _ = rustix::termios::tcflush(&stdin, rustix::termios::QueueSelector::IFlush);
        }
    }

    /// Reads one typed line or one bracketed-paste block up to `DEFAULT_MAX_INPUT_BYTES`.
    pub fn read_entry(&mut self) -> io::Result<PasteEvent> {
        #[cfg(unix)]
        {
            self.read_entry_unix()
        }

        #[cfg(not(unix))]
        {
            use std::io::BufRead;
            let stdin = io::stdin();
            let mut reader = stdin.lock();
            let mut line = String::new();
            let bytes = (&mut reader)
                .take((DEFAULT_MAX_INPUT_BYTES + 1) as u64)
                .read_line(&mut line)?;
            if bytes == 0 {
                return Ok(PasteEvent::Eof);
            }
            if line.len() > DEFAULT_MAX_INPUT_BYTES {
                return Ok(PasteEvent::TooLarge);
            }
            let text = line.trim_end_matches(['\r', '\n']).to_string();
            Ok(PasteEvent::Input {
                text,
                from_bracketed_paste: false,
            })
        }
    }

    #[cfg(unix)]
    fn read_byte(&mut self) -> io::Result<Option<u8>> {
        if !self.pending.is_empty() {
            return Ok(Some(self.pending.remove(0)));
        }
        let mut buf = [0u8; 1];
        let mut stdin = io::stdin().lock();
        let n = stdin.read(&mut buf)?;
        if n == 0 {
            Ok(None)
        } else {
            Ok(Some(buf[0]))
        }
    }

    #[cfg(unix)]
    fn read_entry_unix(&mut self) -> io::Result<PasteEvent> {
        let mut buf: Vec<u8> = Vec::new();
        let mut in_paste = false;
        let mut saw_bracket_paste = false;
        let mut too_large = false;
        let mut submitted = false;
        let mut esc_buf: Vec<u8> = Vec::new();

        while let Some(b) = self.read_byte()? {
            if in_paste {
                // Inside bracketed paste: accumulate everything until `\x1b[201~`.
                if !esc_buf.is_empty() || b == 0x1b {
                    esc_buf.push(b);
                    if BRACKET_END.starts_with(&esc_buf) {
                        if esc_buf.len() == BRACKET_END.len() {
                            esc_buf.clear();
                            // End of paste block -> immediately submit whole block for analysis!
                            let _ = io::stdout().write_all(b"\n");
                            let _ = io::stdout().flush();
                            submitted = true;
                            break;
                        }
                        continue;
                    }
                    // Not the end marker: append accumulated bytes into paste payload.
                    for eb in esc_buf.drain(..) {
                        if buf.len() < DEFAULT_MAX_INPUT_BYTES {
                            buf.push(eb);
                        } else {
                            too_large = true;
                        }
                    }
                    continue;
                }

                // Normalize CR to LF inside pasted blocks.
                let normalized = if b == b'\r' { b'\n' } else { b };
                if buf.len() < DEFAULT_MAX_INPUT_BYTES {
                    buf.push(normalized);
                } else {
                    too_large = true;
                }
            } else {
                // Handle ESC prefix to detect bracketed paste start `\x1b[200~`
                // and swallow harmless terminal CSI navigation sequences.
                if !esc_buf.is_empty() || b == 0x1b {
                    esc_buf.push(b);
                    if BRACKET_START.starts_with(&esc_buf) {
                        if esc_buf.len() == BRACKET_START.len() {
                            in_paste = true;
                            saw_bracket_paste = true;
                            esc_buf.clear();
                        }
                        continue;
                    }
                    // Consume any other CSI sequence (`\x1b[...<final byte 0x40..=0x7e>`) cleanly.
                    if esc_buf.len() >= 2 && esc_buf[1] == b'[' {
                        if esc_buf.len() >= 3 && (0x40..=0x7e).contains(&b) || esc_buf.len() > 16 {
                            esc_buf.clear();
                        }
                        continue;
                    }
                    // Non-CSI escape: drop raw ESC bytes instead of injecting into command.
                    esc_buf.clear();
                    continue;
                }

                match b {
                    // Ctrl-C -> flush and exit cleanly.
                    0x03 => {
                        let _ = io::stdout().write_all(b"^C\n");
                        let _ = io::stdout().flush();
                        self.flush_input();
                        return Ok(PasteEvent::Eof);
                    }
                    // Ctrl-D -> EOF on empty buffer; otherwise submit buffer.
                    0x04 => {
                        if buf.is_empty() {
                            let _ = io::stdout().write_all(b"\n");
                            let _ = io::stdout().flush();
                            return Ok(PasteEvent::Eof);
                        }
                        let _ = io::stdout().write_all(b"\n");
                        let _ = io::stdout().flush();
                        submitted = true;
                        break;
                    }
                    // Enter (\r or \n) -> submit current input.
                    b'\r' | b'\n' => {
                        let _ = io::stdout().write_all(b"\n");
                        let _ = io::stdout().flush();
                        submitted = true;
                        break;
                    }
                    // Backspace / DEL
                    0x7f | 0x08 => {
                        if let Some(popped) = buf.pop() {
                            // Pop UTF-8 continuation bytes cleanly.
                            if (popped & 0b1100_0000) == 0b1000_0000 {
                                while let Some(&last) = buf.last() {
                                    buf.pop();
                                    if (last & 0b1100_0000) != 0b1000_0000 {
                                        break;
                                    }
                                }
                            }
                            let _ = io::stdout().write_all(b"\x08 \x08");
                            let _ = io::stdout().flush();
                        }
                    }
                    // Ctrl-U -> clear current line.
                    0x15 => {
                        buf.clear();
                        too_large = false;
                    }
                    byte => {
                        if buf.len() < DEFAULT_MAX_INPUT_BYTES {
                            buf.push(byte);
                            if (0x20..=0x7e).contains(&byte) || byte == b'\t' {
                                let _ = io::stdout().write_all(&[byte]);
                                let _ = io::stdout().flush();
                            }
                        } else {
                            too_large = true;
                        }
                    }
                }
            }
        }

        if !submitted && buf.is_empty() && !saw_bracket_paste && !too_large {
            return Ok(PasteEvent::Eof);
        }

        if buf.is_empty() && !saw_bracket_paste && !too_large {
            return Ok(PasteEvent::Input {
                text: String::new(),
                from_bracketed_paste: false,
            });
        }

        if too_large {
            self.flush_input();
            return Ok(PasteEvent::TooLarge);
        }

        if let Ok(raw) = String::from_utf8(buf) {
            let text = raw.trim_end_matches(['\r', '\n']).to_string();
            Ok(PasteEvent::Input {
                text,
                from_bracketed_paste: saw_bracket_paste,
            })
        } else {
            self.flush_input();
            Ok(PasteEvent::InvalidUtf8)
        }
    }
}

impl Drop for PasteSession {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            if self.bracketed_enabled {
                let mut stdout = io::stdout().lock();
                let _ = stdout.write_all(b"\x1b[?2004l");
                let _ = stdout.flush();
            }
            // Discard any remaining unconsumed terminal input so leftover lines
            // from a multi-line paste NEVER spill into the user's parent shell.
            self.flush_input();
            if let Some(ref orig) = self.original {
                let stdin = io::stdin();
                let _ = rustix::termios::tcsetattr(
                    &stdin,
                    rustix::termios::OptionalActions::Flush,
                    orig,
                );
            }
        }
    }
}
