// SPDX-License-Identifier: GPL-2.0-only
//! Original packet-owner list for deferred native terminal processing.
//!
//! The platform embeds a link in its original allocated packet owner.
//! No retirement callback needs a second allocation or capacity check.
//! A producer can detach its LIFO list under an IRQ lock and reverse it
//! into a worker-owned FIFO batch outside that lock.

/// One allocated original owner with an embedded optional successor.
/// Implementations must return the actual mutable embedded link.
pub trait Node: Sized {
    /// Borrow the successor storage, which is empty outside a list.
    fn next(&mut self) -> &mut Option<Self>;
}

/// An allocation-free intrusive list, owning every original node.
#[derive(Debug)]
pub struct Retained<T: Node>(Option<T>);

impl<T: Node> Default for Retained<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: Node> Retained<T> {
    /// Empty list.
    #[must_use = "retain the original owners in this list"]
    pub const fn new() -> Self {
        Self(None)
    }

    /// Whether there are original owners still pending.
    #[must_use = "join every retained original owner"]
    pub const fn is_empty(&self) -> bool {
        self.0.is_none()
    }

    /// Push an individual detached owner onto the head.
    ///
    /// The caller must pass a node returned by allocation or by pop,
    /// never a node containing another live list.
    pub fn push(&mut self, mut node: T) {
        *node.next() = self.0.take();
        self.0 = Some(node);
    }

    /// Detach the original head, clearing its embedded next link.
    #[must_use = "consume or retain the original owner"]
    pub fn pop(&mut self) -> Option<T> {
        let mut node = self.0.take()?;
        self.0 = node.next().take();
        Some(node)
    }

    /// Reverse a detached batch, preserving the original node allocations.
    /// No synchronization is performed; the caller owns the detached batch.
    #[must_use = "process the reversed FIFO batch"]
    pub fn reversed(mut self) -> Self {
        let mut output = Self::new();
        while let Some(node) = self.pop() {
            output.push(node);
        }
        output
    }
}

impl<T: Node> Drop for Retained<T> {
    fn drop(&mut self) {
        // Even error containment must not recurse through a large list.
        while self.pop().is_some() {}
    }
}
