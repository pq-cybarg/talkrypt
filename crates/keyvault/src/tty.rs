//! Controlling-terminal I/O: the keyvault reads the passphrase and shows the
//! recordable secret (mnemonic/hexseed) via **`/dev/tty`**, never stdin/stdout.
//!
//! This is the isolation boundary. `/dev/tty` is the process's CONTROLLING terminal
//! — the human's keyboard+screen. An automation agent that launches the keyvault
//! drives it through piped stdin/stdout and has **no controlling terminal**, so
//! every function here FAILS for such a caller: it cannot type the passphrase and
//! cannot read the secret. Only a human at a real terminal can.

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::io::AsRawFd;

use zeroize::Zeroizing;

fn open_tty() -> std::io::Result<File> {
    OpenOptions::new().read(true).write(true).open("/dev/tty")
}

/// Read one line from `/dev/tty` with terminal echo DISABLED (so the passphrase is
/// not shown on screen and not recoverable from a screen scrape of the keystrokes).
/// Fails if there is no controlling terminal — the isolation guarantee.
pub fn read_passphrase(prompt: &str) -> std::io::Result<Zeroizing<String>> {
    let tty = open_tty()?;
    let fd = tty.as_raw_fd();

    // Save the current terminal attributes, then clear ECHO.
    let mut term: libc::termios = unsafe { std::mem::zeroed() };
    if unsafe { libc::tcgetattr(fd, &mut term) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let saved = term;
    term.c_lflag &= !libc::ECHO;
    if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &term) } != 0 {
        return Err(std::io::Error::last_os_error());
    }

    // Prompt, read one line, then ALWAYS restore the saved attributes (even on error).
    {
        let mut w = &tty;
        let _ = write!(w, "{prompt}");
        let _ = w.flush();
    }
    let mut line = Zeroizing::new(String::new());
    let read_res = BufReader::new(&tty).read_line(&mut line);
    unsafe {
        libc::tcsetattr(fd, libc::TCSANOW, &saved);
    }
    let _ = writeln!(&tty); // the user's Enter wasn't echoed; move to a fresh line
    read_res?;

    while line.ends_with('\n') || line.ends_with('\r') {
        line.pop();
    }
    Ok(line)
}

/// Number of interactive passphrase attempts before giving up. A mistyped
/// passphrase should not abort a whole signed build on the first keystroke slip;
/// retrying a few times at the terminal is a usability win with no security cost
/// (a wrong passphrase simply fails to unseal — it reveals nothing).
pub const MAX_PASSPHRASE_TRIES: u32 = 3;

/// Read a passphrase twice and require the two to match (for key GENERATION, where a
/// typo would lock the key forever). Re-prompts up to [`MAX_PASSPHRASE_TRIES`] times
/// on an empty entry or a mismatch; fails closed only after they are exhausted. A
/// terminal-I/O error (no controlling terminal) is not retryable and propagates at once.
pub fn read_new_passphrase() -> std::io::Result<Zeroizing<String>> {
    for tries_left in (0..MAX_PASSPHRASE_TRIES).rev() {
        let a = read_passphrase("New passphrase (not echoed): ")?;
        if a.is_empty() {
            if tries_left > 0 {
                eprintln_tty(&format!("  empty passphrase refused — {tries_left} attempt(s) left"));
                continue;
            }
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "empty passphrase refused",
            ));
        }
        let b = read_passphrase("Confirm passphrase: ")?;
        if *a == *b {
            return Ok(a);
        }
        if tries_left > 0 {
            eprintln_tty(&format!("  passphrases did not match — {tries_left} attempt(s) left"));
            continue;
        }
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "passphrases did not match",
        ));
    }
    unreachable!("loop returns on the final iteration")
}

/// Prompt for a passphrase and hand it to `attempt` up to [`MAX_PASSPHRASE_TRIES`]
/// times, re-prompting on a recoverable failure (e.g. a wrong passphrase on an
/// unseal). Returns the first success, or the last error once attempts are
/// exhausted. A terminal-I/O error (no controlling terminal) is not retryable and
/// propagates immediately as the outer `Err`. Each passphrase lives in a
/// `Zeroizing` buffer wiped before the next prompt.
pub fn unlock_with_retries<T, E: std::fmt::Display>(
    prompt: &str,
    mut attempt: impl FnMut(&[u8]) -> Result<T, E>,
) -> std::io::Result<Result<T, E>> {
    let mut last_err: Option<E> = None;
    for tries_left in (0..MAX_PASSPHRASE_TRIES).rev() {
        let pw = read_passphrase(prompt)?;
        match attempt(pw.as_bytes()) {
            Ok(v) => return Ok(Ok(v)),
            Err(e) => {
                if tries_left > 0 {
                    eprintln_tty(&format!("  {e} — {tries_left} attempt(s) left"));
                }
                last_err = Some(e);
            }
        }
    }
    Ok(Err(last_err.expect("MAX_PASSPHRASE_TRIES >= 1 guarantees one attempt")))
}

/// Print a line to `/dev/tty` (the human's screen), NOT stdout. Used for the
/// recordable secret (mnemonic/hexseed) so it can never be captured from a piped
/// stdout. Silently does nothing if there is no controlling terminal.
pub fn eprintln_tty(line: &str) {
    if let Ok(tty) = open_tty() {
        let _ = writeln!(&tty, "{line}");
    }
}
