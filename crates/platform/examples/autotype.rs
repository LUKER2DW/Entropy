//! Auto-type on Wayland, for `tools/test-linux-autotype.py`: follows the windows from its
//! start, and on each line on stdin types a test login (test values only) into the window
//! behind the app's own, saying which window it chose and how it went. Elsewhere than Linux
//! with the `linux-autotype` feature it does nothing.

#[global_allocator]
static ALLOCATOR: vault_platform::wiping_alloc::WipingAllocator =
    vault_platform::wiping_alloc::WipingAllocator;

#[cfg(all(target_os = "linux", feature = "linux-autotype"))]
fn main() {
    use vault_platform::autotype::{self, Desktop, System, login_steps, type_into};

    println!("available {}", autotype::start_watching());
    let mut line = String::new();
    while std::io::stdin()
        .read_line(&mut line)
        .is_ok_and(|read| read > 0)
    {
        line.clear();
        let Some(target) = System.window_behind(0) else {
            println!("no window");
            continue;
        };
        println!("target {}", target.title);
        // codeql[rust/hard-coded-cryptographic-value] A made-up test login, typed into the test's own window for tools/test-linux-autotype.py; it protects nothing.
        let steps = login_steps("test-user", "test pass 42");
        match type_into(&System, 0, &target, &steps) {
            Ok(()) => println!("typed"),
            Err(problem) => println!("stopped {problem:?}"),
        }
    }
}

#[cfg(not(all(target_os = "linux", feature = "linux-autotype")))]
fn main() {}
