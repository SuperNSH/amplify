use nsh_amplify_core::{AmplifyError, error::UNAVAILABLE};

pub trait RandomSource: Send + Sync {
    fn fill(&self, bytes: &mut [u8]) -> Result<(), AmplifyError>;
}

/// The OS generator natively; Web Crypto through the nsh-js loader on wasm32.
pub struct SystemRandom;

#[cfg(target_arch = "wasm32")]
#[link(wasm_import_module = "env")]
unsafe extern "C" {
    fn __nsh_random_fill(ptr: *mut u8, len: usize) -> i32;
}

impl RandomSource for SystemRandom {
    #[cfg(not(target_arch = "wasm32"))]
    fn fill(&self, bytes: &mut [u8]) -> Result<(), AmplifyError> {
        getrandom::fill(bytes).map_err(|_| no_entropy())
    }

    #[cfg(target_arch = "wasm32")]
    fn fill(&self, bytes: &mut [u8]) -> Result<(), AmplifyError> {
        // SAFETY: the loader writes exactly `len` bytes into the given range before returning.
        if unsafe { __nsh_random_fill(bytes.as_mut_ptr(), bytes.len()) } == 0 {
            Ok(())
        } else {
            Err(no_entropy())
        }
    }
}

fn no_entropy() -> AmplifyError {
    AmplifyError::new(UNAVAILABLE, "the platform gave no random bytes")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_system_source_fills_the_buffer() {
        let mut first = [0_u8; 32];
        let mut second = [0_u8; 32];
        SystemRandom.fill(&mut first).unwrap();
        SystemRandom.fill(&mut second).unwrap();
        assert_ne!(first, second);
    }
}
