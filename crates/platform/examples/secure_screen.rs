//! Shows the Linux secure screen once, for `tools/test-linux-secure-screen.py`, which runs it
//! in a disposable compositor and types into it: `secure_screen <font.ttf> <expected>` prints
//! whether the screen is available, then how the prompt ended and, on Enter, only whether
//! what was typed is the expected test value and how many characters it has (never the text).
//! Elsewhere than Linux with the `linux-prompt` feature it does nothing.

#[global_allocator]
static ALLOCATOR: vault_platform::wiping_alloc::WipingAllocator =
    vault_platform::wiping_alloc::WipingAllocator;

#[cfg(all(target_os = "linux", feature = "linux-prompt"))]
fn main() -> anyhow::Result<()> {
    use vault_platform::secure_desktop::{self, PromptWords, Prompted};

    let mut args = std::env::args().skip(1);
    let (Some(font), Some(expected)) = (args.next(), args.next()) else {
        anyhow::bail!("usage: secure_screen <font.ttf> <expected>");
    };
    let font: &'static [u8] = Box::leak(std::fs::read(font)?.into_boxed_slice());
    secure_desktop::use_font(font);
    println!("available {}", secure_desktop::available());
    let words = PromptWords {
        title: "Master password".into(),
        lead: "Entropy covered your desktop with a screen of its own and holds the keyboard, so \
               no other program gets the keys you type. Type your master password. Your \
               desktop comes back right after."
            .into(),
        keys: "Enter unlocks · Esc or the Super key goes back without unlocking · after 2 \
               minutes it goes back by itself"
            .into(),
        caps: "Caps Lock is on".into(),
        ..PromptWords::default()
    };
    match secure_desktop::ask(&words) {
        Ok(Prompted::Typed(typed)) => println!(
            "typed {} {}",
            if typed.as_str() == expected {
                "match"
            } else {
                "differs"
            },
            typed.char_count()
        ),
        Ok(Prompted::Cancelled) => println!("cancelled"),
        Ok(Prompted::SwitchedAway) => println!("away"),
        Err(err) => println!("failed {err:#}"),
    }
    Ok(())
}

#[cfg(not(all(target_os = "linux", feature = "linux-prompt")))]
fn main() {}
