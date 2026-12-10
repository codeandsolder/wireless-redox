// SPDX-License-Identifier: GPL-2.0-only
use std::{cell::RefCell, rc::Rc};
use wireless_mac80211::runtime::terminal::{Node, Retained};

struct Packet {
    id: u32,
    next: Option<Box<Self>>,
    retired: Rc<RefCell<Vec<u32>>>,
}

impl Node for Box<Packet> {
    fn next(&mut self) -> &mut Option<Self> {
        &mut self.next
    }
}

impl Drop for Packet {
    fn drop(&mut self) {
        self.retired.borrow_mut().push(self.id);
    }
}

#[test]
fn detached_batches_preserve_fifo_and_retry_the_original_head() -> Result<(), &'static str> {
    let retired = Rc::new(RefCell::new(Vec::new()));
    let packet = |id| {
        Box::new(Packet {
            id,
            next: None,
            retired: retired.clone(),
        })
    };
    let mut incoming = Retained::new();
    for id in 0..4 {
        incoming.push(packet(id));
    }
    let mut ready = core::mem::take(&mut incoming).reversed();
    drop(ready.pop().ok_or("first completion missing")?);
    let rejected = ready.pop().ok_or("retry owner missing")?;
    let original = core::ptr::from_ref(&*rejected);
    incoming.push(packet(4));
    incoming.push(packet(5));
    ready.push(rejected);
    let retry = ready.pop().ok_or("retry lost")?;
    assert_eq!(core::ptr::from_ref(&*retry), original);
    assert!(retry.next.is_none());
    drop(retry);
    while let Some(owner) = ready.pop() {
        drop(owner);
    }
    let mut ready = incoming.reversed();
    while let Some(owner) = ready.pop() {
        drop(owner);
    }
    assert_eq!(*retired.borrow(), [0, 1, 2, 3, 4, 5]);
    Ok(())
}

#[test]
fn large_retained_list_retires_each_owner_iteratively() {
    let retired = Rc::new(RefCell::new(Vec::new()));
    let mut queue = Retained::new();
    for id in 0..20_000 {
        queue.push(Box::new(Packet {
            id,
            next: None,
            retired: retired.clone(),
        }));
    }
    drop(queue);
    assert_eq!(retired.borrow().len(), 20_000);
    assert!(retired.borrow().iter().copied().eq((0..20_000).rev()));
}
