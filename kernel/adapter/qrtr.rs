// SPDX-License-Identifier: GPL-2.0-only
//! Native WLFW over one original Linux QRTR socket. The C boundary only
//! owns socket operations and the callback lock, not discovery or QMI.

use core::{num::NonZeroU64, ptr::NonNull};
use kernel::{prelude::*, sync::Arc};
use wireless_ath12k::{
    firmware_boot::{self, Boot},
    qmi::Datagram,
    qmi_session::{Endpoint, Identity, Ticket},
    qrtr::{self, Discovery, Event, Instance, Phase},
    transport::BootIdentity,
};

unsafe extern "C" {
    fn wireless_redox_qrtr_create(handle: *mut *mut c_void, node: *mut u32) -> c_int;
    fn wireless_redox_qrtr_attach(
        handle: *mut c_void,
        cookie: *mut c_void,
        wake: unsafe extern "C" fn(*mut c_void),
    ) -> c_int;
    fn wireless_redox_qrtr_send(
        handle: *mut c_void,
        node: u32,
        port: u32,
        bytes: *const u8,
        len: usize,
    ) -> c_int;
    fn wireless_redox_qrtr_receive(
        handle: *mut c_void,
        bytes: *mut u8,
        capacity: usize,
        node: *mut u32,
        port: *mut u32,
    ) -> c_int;
    fn wireless_redox_qrtr_destroy(handle: *mut c_void);
}

/// Callback runs under the socket callback read lock, potentially in
/// atomic context. Queue the original owner's work only; never take a
/// sleeping lock, reenter the socket, or synchronously recover.
pub(crate) trait Wake: Send + Sync + 'static {
    fn wake(&self);
}

struct Handle(NonNull<c_void>);

// SAFETY: all socket calls are serialized by the exclusive process owner;
// only the kernel callback wakes the independently shared Rust worker.
unsafe impl Send for Handle {}

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: original unique socket owner, in process context.
        unsafe { wireless_redox_qrtr_destroy(self.0.as_ptr()) };
    }
}

fn status(result: c_int) -> Result {
    if result == 0 {
        Ok(())
    } else {
        Err(Error::from_errno(result))
    }
}

/// A receive buffer must be large enough for a full QRTR datagram. The
/// platform may retain the received bytes to defer an indication until the
/// current command completes; this owner never overwrites that storage.
pub(crate) const RECEIVE_BYTES: usize = 65_535;

pub(crate) enum ReceiveError {
    Inactive,
    Buffer,
    Connection {
        origin: Option<Identity>,
        reason: ConnectionError,
    },
}

pub(crate) enum ConnectionError {
    Socket(Error),
    Discovery(qrtr::Error),
}

pub(crate) enum SendError {
    Inactive,
    Header,
    Boot(firmware_boot::Error),
    Published {
        origin: Identity,
        error: Error,
        fault: Option<firmware_boot::Error>,
    },
}

/// One lookup, one original socket, one selected service. All operations
/// except the wake callback run in serialized process context.
pub(crate) struct Socket<W: Wake> {
    handle: Option<Handle>,
    discovery: Discovery,
    wake: Arc<W>,
}

impl<W: Wake> Socket<W> {
    pub(crate) fn new(
        boot: BootIdentity,
        incarnation: NonZeroU64,
        instance: Instance,
        wake: Arc<W>,
    ) -> Result<Self> {
        let mut raw = core::ptr::null_mut();
        let mut node = 0;
        // SAFETY: valid output pointers; the helper returns a unique socket.
        status(unsafe { wireless_redox_qrtr_create(&mut raw, &mut node) })?;
        let handle = Handle(NonNull::new(raw).ok_or(EIO)?);
        let discovery = Discovery::new(boot, incarnation, node, instance).map_err(|_| EAGAIN)?;
        Ok(Self {
            handle: Some(handle),
            discovery,
            wake,
        })
    }

    unsafe extern "C" fn notify(cookie: *mut c_void) {
        // SAFETY: attachment retains the Arc through callback-lock join.
        let wake = unsafe { &*cookie.cast::<W>() };
        wake.wake();
    }

    /// Register the wake callback only after the platform owns this socket
    /// and has installed its serialized process worker. Then publish the
    /// only lookup. A failed send invalidates the socket, never retries it.
    pub(crate) fn start(&mut self) -> Result {
        let lookup = self.discovery.lookup().map_err(|_| EINVAL)?;
        let cookie = core::ptr::from_ref(&*self.wake).cast_mut().cast();
        // SAFETY: stable Arc pointee, retained until detach joins callbacks.
        let raw = self.handle.as_ref().ok_or(EINVAL)?.0.as_ptr();
        let attached = status(unsafe { wireless_redox_qrtr_attach(raw, cookie, Self::notify) });
        if let Err(error) = attached {
            self.close();
            return Err(error);
        }
        if let Err(error) = self.send(lookup.destination, &lookup.bytes) {
            self.close();
            return Err(error);
        }
        // Also service notifications/errors that were queued before attach.
        self.wake.wake();
        Ok(())
    }

    fn send(&mut self, endpoint: Endpoint, bytes: &[u8]) -> Result {
        let raw = self.handle.as_ref().ok_or(EINVAL)?.0.as_ptr();
        // SAFETY: original exclusive socket, borrowed initialized bytes.
        status(unsafe {
            wireless_redox_qrtr_send(
                raw,
                endpoint.node,
                endpoint.port,
                bytes.as_ptr(),
                bytes.len(),
            )
        })
    }

    pub(crate) const fn phase(&self) -> Phase {
        self.discovery.phase()
    }

    /// Publish the exact prepared native ticket immediately before the
    /// actual datagram submission. Failed sends fault the boot; a caller
    /// must never retry or refund the transaction.
    pub(crate) fn publish(
        &mut self,
        boot: &mut Boot<'_>,
        ticket: Ticket,
        bytes: &[u8],
    ) -> core::result::Result<(), SendError> {
        let Phase::Connected(origin) = self.phase() else {
            return Err(SendError::Inactive);
        };
        if origin != boot.identity() {
            return Err(SendError::Inactive);
        }
        if Datagram::parse(bytes)
            .map_err(|_| SendError::Header)?
            .header
            != ticket.header()
        {
            return Err(SendError::Header);
        }
        boot.publish(ticket).map_err(SendError::Boot)?;
        if let Err(error) = self.send(origin.endpoint, bytes) {
            // The exact published ticket remains pending on failure.
            let fault = boot.fault(ticket).err();
            self.close();
            return Err(SendError::Published {
                origin,
                error,
                fault,
            });
        }
        Ok(())
    }

    fn connection_failure(&mut self, reason: ConnectionError) -> ReceiveError {
        ReceiveError::Connection {
            origin: self.close(),
            reason,
        }
    }

    /// Nonblocking receive of a complete datagram. The original socket
    /// is permanently closed on any network, truncation or framing error,
    /// with the selected identity returned for boot/group invalidation.
    pub(crate) fn receive<'a>(
        &mut self,
        buffer: &'a mut [u8],
    ) -> core::result::Result<Option<Event<'a>>, ReceiveError> {
        if buffer.len() < RECEIVE_BYTES {
            return Err(ReceiveError::Buffer);
        }
        if matches!(self.phase(), Phase::New | Phase::Lost) {
            return Err(ReceiveError::Inactive);
        }
        let raw = self
            .handle
            .as_ref()
            .ok_or(ReceiveError::Inactive)?
            .0
            .as_ptr();
        let mut node = 0;
        let mut port = 0;
        // SAFETY: exclusive original socket, writable receive storage and
        // valid output pointers. The helper rejects truncated datagrams.
        let count = unsafe {
            wireless_redox_qrtr_receive(
                raw,
                buffer.as_mut_ptr(),
                buffer.len(),
                &mut node,
                &mut port,
            )
        };
        if count < 0 {
            let error = Error::from_errno(count);
            if error == EAGAIN {
                return Ok(None);
            }
            return Err(self.connection_failure(ConnectionError::Socket(error)));
        }
        let Some(bytes) = usize::try_from(count)
            .ok()
            .and_then(|count| buffer.get(..count))
        else {
            return Err(self.connection_failure(ConnectionError::Socket(EIO)));
        };
        match self.discovery.receive(Endpoint { node, port }, bytes) {
            Ok(event @ Event::Lost(_)) => {
                self.close();
                Ok(Some(event))
            }
            Ok(event) => Ok(Some(event)),
            Err(reason) => Err(self.connection_failure(ConnectionError::Discovery(reason))),
        }
    }

    /// Permanently close callback admission, join callback invocations
    /// and destroy the original socket (including its lookup). The external
    /// process worker separately joins before device DMA is fenced.
    pub(crate) fn close(&mut self) -> Option<Identity> {
        // Handle destruction detaches and joins every original callback,
        // before wake can be released or a replacement socket is created.
        drop(self.handle.take());
        self.discovery.close()
    }
}

impl<W: Wake> Drop for Socket<W> {
    fn drop(&mut self) {
        self.close();
    }
}
