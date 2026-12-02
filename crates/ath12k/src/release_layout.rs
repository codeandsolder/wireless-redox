// SPDX-License-Identifier: GPL-2.0-only
//! Validated physical WBM release routing and RX return managers.
//!
//! Patch 733 assigns Wave 7 consecutive TX release rings and RX ring 5.
//! The logical TCL index is not necessarily the physical WBM index.

const SW0: u8 = 5;
const SOFTWARE_RINGS: u8 = 7;

/// Invalid assignment of physical WBM rings or RXDMA managers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Physical ring or logical TX queue is outside its configured range.
    InvalidRing,
    /// RXDMA refill manager is not a supported software manager.
    InvalidManager,
    /// Two completion paths claim the same physical WBM ring.
    DuplicateRing,
    /// TX queue count is outside the supported range.
    InvalidTxCount,
}

/// RXDMA's buffer manager and WBM's exception-release manager are
/// separate hardware configuration fields even when their values agree.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RxManagers {
    refill: u8,
    release_ring: u8,
}

impl RxManagers {
    /// Return-buffer manager encoded in RXDMA refill descriptors.
    #[must_use = "encode the configured RXDMA refill manager"]
    pub const fn refill(self) -> u8 {
        self.refill
    }

    /// Return-buffer manager associated with the WBM RX release ring.
    #[must_use = "accept releases only from the configured WBM RX ring"]
    pub const fn release(self) -> u8 {
        SW0 + self.release_ring
    }

    /// Physical WBM ring index carrying receive error completions.
    #[must_use = "configure the physical RX release ring"]
    pub const fn release_ring(self) -> u8 {
        self.release_ring
    }
}

/// Physical WBM ring and manager assigned to a logical TX queue.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TxRelease {
    /// Physical release-ring index.
    pub ring: u8,
    /// Return-buffer manager value encoded for this ring.
    pub manager: u8,
}

/// Runtime completion path selected by a physical WBM ring.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Route {
    /// Transmit completion for the corresponding logical TCL queue.
    Tx(u8),
    /// Receive error or exception completion path.
    Rx,
}

/// Validated mapping of logical TX and RX paths to physical release rings.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Layout<'a> {
    tx: &'a [u8],
    rx: RxManagers,
}

impl<'a> Layout<'a> {
    /// # Errors
    /// Requires unique physical release rings in the supported hardware
    /// domain, one to four TX queues, and a valid software RXDMA manager.
    pub const fn new(tx: &'a [u8], refill: u8, rx_ring: u8, ring_count: u8) -> Result<Self, Error> {
        if tx.is_empty() || tx.len() > 4 {
            return Err(Error::InvalidTxCount);
        }
        if refill < SW0 || refill >= SW0 + SOFTWARE_RINGS {
            return Err(Error::InvalidManager);
        }
        if rx_ring >= SOFTWARE_RINGS || rx_ring >= ring_count {
            return Err(Error::InvalidRing);
        }
        let mut ring_mask = 1u8 << rx_ring;
        let mut index = 0;
        while index < tx.len() {
            let ring = tx[index];
            if ring >= SOFTWARE_RINGS || ring >= ring_count {
                return Err(Error::InvalidRing);
            }
            let bit = 1u8 << ring;
            if ring_mask & bit != 0 {
                return Err(Error::DuplicateRing);
            }
            ring_mask |= bit;
            index += 1;
        }
        Ok(Self {
            tx,
            rx: RxManagers {
                refill,
                release_ring: rx_ring,
            },
        })
    }

    /// # Errors
    /// Rejects a logical TCL index outside the configured TX queues.
    pub fn tx(self, index: u8) -> Result<TxRelease, Error> {
        let ring = *self.tx.get(usize::from(index)).ok_or(Error::InvalidRing)?;
        Ok(TxRelease {
            ring,
            manager: SW0 + ring,
        })
    }

    /// # Errors
    /// Rejects a WBM ring not assigned to a software completion path.
    pub fn route(self, ring: u8) -> Result<Route, Error> {
        if ring == self.rx.release_ring() {
            return Ok(Route::Rx);
        }
        let index = self
            .tx
            .iter()
            .position(|&physical| physical == ring)
            .ok_or(Error::InvalidRing)?;
        Ok(Route::Tx(
            u8::try_from(index).map_err(|_| Error::InvalidRing)?,
        ))
    }

    /// RXDMA refill and WBM RX release configuration.
    #[must_use = "configure refill and error release from the same hardware profile"]
    pub const fn rx(self) -> RxManagers {
        self.rx
    }

    /// Bit mask selecting hardware cookie conversion for every used release ring.
    #[must_use = "program the per-ring hardware cookie-conversion enable bits"]
    pub const fn conversion_mask(self) -> u32 {
        let mut mask = 1u32 << (self.rx.release_ring() + 1);
        let mut index = 0;
        while index < self.tx.len() {
            mask |= 1u32 << (self.tx[index] + 1);
            index += 1;
        }
        mask
    }
}

/// The Wave 7 IPQ5332 and hybrid QCN6432 configuration (patch 733).
pub const WAVE7: Layout<'static> = Layout {
    tx: &[0, 1, 2, 3],
    rx: RxManagers {
        refill: SW0 + 5,
        release_ring: 5,
    },
};

/// QCN9274 reference configuration, with nonconsecutive TX completions.
pub const QCN9274: Layout<'static> = Layout {
    tx: &[0, 1, 2, 4],
    rx: RxManagers {
        refill: SW0 + 3,
        release_ring: 3,
    },
};
