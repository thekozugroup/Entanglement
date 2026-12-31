//! A native plugin that shows its limits, compiled by `tests/native_limits.rs`
//! with rustc alone. One request, one answer:
//!
//! - `getrlimit:<number>`: the soft limit
//! - `threads:<n>`: how many of n threads it can start
//! - `sleep:<ms>`
//! - `spin:<n>`: compute without end in n processes

use std::io::{Read, Write};

#[repr(C)]
struct Rlimit {
    soft: u64,
    hard: u64,
}

extern "C" {
    fn getrlimit(resource: i32, limit: *mut Rlimit) -> i32;
    fn fork() -> i32;
}

fn main() {
    let mut request = Vec::new();
    std::io::stdin().read_to_end(&mut request).unwrap();
    let request = String::from_utf8(request.split_off(4)).unwrap();
    let (command, n) = request.split_once(':').unwrap();
    let n: u64 = n.parse().unwrap();
    let answer = match command {
        "getrlimit" => {
            let mut limit = Rlimit { soft: 0, hard: 0 };
            // SAFETY: a valid out-pointer.
            assert_eq!(unsafe { getrlimit(n as i32, &mut limit) }, 0);
            assert_eq!(limit.soft, limit.hard);
            limit.soft
        }
        "threads" => (0..n)
            .take_while(|_| {
                std::thread::Builder::new()
                    .stack_size(64 * 1024)
                    .spawn(|| loop {
                        std::thread::park();
                    })
                    .is_ok()
            })
            .count() as u64,
        "sleep" => {
            std::thread::sleep(std::time::Duration::from_millis(n));
            n
        }
        "spin" => {
            for _ in 1..n {
                // SAFETY: there is one thread; the child only computes.
                if unsafe { fork() } == 0 {
                    break;
                }
            }
            loop {
                std::hint::spin_loop();
            }
        }
        other => panic!("unknown command {other:?}"),
    };
    let answer = answer.to_string();
    let mut out = std::io::stdout();
    out.write_all(&(answer.len() as u32 + 1).to_be_bytes()).unwrap();
    out.write_all(&[0]).unwrap();
    out.write_all(answer.as_bytes()).unwrap();
}
