//! Asking for secrets, which must not be arguments: other users see those.

use std::io::{self, IsTerminal, Stdin, Write};

use nix::sys::termios::{LocalFlags, SetArg, Termios, tcgetattr, tcsetattr};
use zeroize::Zeroizing;

/// Hides what is typed at a terminal; otherwise reads one line. Without the
/// line ending.
pub fn read_hidden(prompt: &str) -> io::Result<Zeroizing<String>> {
    let mut line = Zeroizing::new(String::new());
    let stdin = io::stdin();
    if stdin.is_terminal() {
        eprint!("{prompt}");
        io::stderr().flush()?;
        let _hidden = Hidden::new(&stdin)?;
        stdin.read_line(&mut line)?;
    } else {
        stdin.read_line(&mut line)?;
    }
    let length = line.trim_end_matches(['\r', '\n']).len();
    line.truncate(length);
    Ok(line)
}

/// Does not show what is typed, for as long as this lives.
struct Hidden<'a> {
    terminal: &'a Stdin,
    before: Termios,
}

impl<'a> Hidden<'a> {
    fn new(terminal: &'a Stdin) -> io::Result<Self> {
        let before = tcgetattr(terminal)?;
        let mut hidden = before.clone();
        hidden.local_flags.remove(LocalFlags::ECHO);
        // Only the line ending, so that the output begins on a line of its own.
        hidden.local_flags.insert(LocalFlags::ECHONL);
        // Drops what was typed before the prompt, which was visible.
        tcsetattr(terminal, SetArg::TCSAFLUSH, &hidden)?;
        Ok(Self { terminal, before })
    }
}

impl Drop for Hidden<'_> {
    fn drop(&mut self) {
        let _ = tcsetattr(self.terminal, SetArg::TCSANOW, &self.before);
    }
}
