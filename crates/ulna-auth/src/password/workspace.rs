//! The memory that Argon2 works in: about 19 MiB for each hash.
//!
//! Getting it from the system takes a third of the time of a hash, so it is
//! used again while there is work. It goes back when there is none: left to
//! the allocator, each thread would keep its own forever.

use std::sync::{Mutex, MutexGuard, PoisonError};

use argon2::Block;

/// More than 32 MiB, from where on glibc always gives memory back to the system
/// when it is freed. What a hash does not touch takes no memory.
const RESERVED_BLOCKS: usize = 33 * 1024 * 1024 / Block::SIZE;

#[derive(Debug, Default)]
pub(super) struct Workspaces {
    state: Mutex<State>,
}

#[derive(Debug, Default)]
struct State {
    in_use: usize,
    spare: Vec<Vec<Block>>,
}

impl Workspaces {
    pub fn get(&self) -> Workspace<'_> {
        let mut state = self.lock();
        state.in_use += 1;
        Workspace {
            owner: self,
            blocks: state.spare.pop().unwrap_or_default(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

pub(super) struct Workspace<'a> {
    owner: &'a Workspaces,
    blocks: Vec<Block>,
}

impl Workspace<'_> {
    /// They hold anything: Argon2 writes each before it reads it.
    pub fn blocks(&mut self, count: usize) -> &mut [Block] {
        if self.blocks.capacity() < count {
            self.blocks = Vec::with_capacity(count.max(RESERVED_BLOCKS));
        }
        self.blocks.resize(count, Block::new());
        &mut self.blocks
    }
}

impl Drop for Workspace<'_> {
    fn drop(&mut self) {
        let mut state = self.owner.lock();
        state.in_use -= 1;
        state.spare.push(std::mem::take(&mut self.blocks));
        if state.in_use == 0 {
            let unused = std::mem::take(&mut state.spare);
            // Freeing takes a while; others need not wait for it.
            drop(state);
            drop(unused);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_used_again_while_there_is_work_and_freed_after_it() {
        let workspaces = Workspaces::default();
        let mut first = workspaces.get();
        let mut second = workspaces.get();
        let address = first.blocks(8).as_ptr();
        second.blocks(8);

        drop(first);
        let mut third = workspaces.get();
        assert_eq!(third.blocks(8).as_ptr(), address);

        drop(second);
        assert_eq!(workspaces.lock().spare.len(), 1);
        drop(third);
        assert!(workspaces.lock().spare.is_empty());
    }

    #[test]
    fn grows_for_a_larger_hash() {
        let workspaces = Workspaces::default();
        let mut workspace = workspaces.get();
        assert_eq!(workspace.blocks(8).len(), 8);
        assert_eq!(workspace.blocks(16).len(), 16);
        let large = RESERVED_BLOCKS + 1;
        assert_eq!(workspace.blocks(large).len(), large);
        assert_eq!(workspace.blocks(8).len(), 8);
    }
}
