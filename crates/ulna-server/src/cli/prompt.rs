//! Asking for secrets, which must not be arguments: other users see those.

use std::io::{self, IsTerminal};

use zeroize::Zeroizing;

/// Hides what is typed at a terminal; otherwise reads one line. Without the
/// line ending.
pub fn read_hidden(prompt: &str) -> io::Result<Zeroizing<String>> {
    let mut line = Zeroizing::new(String::new());
    if io::stdin().is_terminal() {
        line = rpassword::prompt_password(prompt).map(Zeroizing::new)?;
    } else {
        io::stdin().read_line(&mut line)?;
    }
    let length = line.trim_end_matches(['\r', '\n']).len();
    line.truncate(length);
    Ok(line)
}
