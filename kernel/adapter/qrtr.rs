// SPDX-License-Identifier: GPL-2.0-only
//! Native WLFW over one original Linux QRTR socket. The C boundary only
//! owns socket operations and the original wait queue, not discovery or QMI.

use core::{num::NonZeroU64, ptr::NonNull};
use kernel::{
    prelude::*,
    sync::{Arc, ArcBorrow},
};
use wireless_ath12k::{
    qmi_session::{Endpoint, Identity},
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
    fn wireless_redox_qrtr_wait(handle: *mut c_void, timeout_ms: u32) -> c_int;
    fn wireless_redox_qrtr_detach(handle: *mut c_void);
    fn wireless_redox_qrtr_destroy(handle: *mut c_void);
}

/// Callback runs under the original socket waitqueue lock, potentially
/// in hard IRQ context. Queue the original owner's work only; never take a
/// sleeping lock, reenter the socket, or synchronously recover.
pub(crate) trait Wake: Send + Sync + Sized + 'static {
    fn wake(this: ArcBorrow<'_, Self>);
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

#[derive(Debug)]
pub(crate) enum ReceiveError {
    Inactive,
    Buffer,
    Connection {
        origin: Option<Identity>,
        reason: ConnectionError,
    },
}

#[derive(Debug)]
pub(crate) enum ConnectionError {
    Socket(Error),
    Discovery(qrtr::Error),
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
        // SAFETY: attachment retains the Arc until waitqueue removal joins the callback.
        let wake = unsafe { ArcBorrow::from_raw(cookie.cast::<W>()) };
        W::wake(wake);
    }

    /// Register the wake callback only after the platform owns this socket
    /// and has installed its serialized process worker. Then publish the
    /// only lookup. A failed send invalidates the socket, never retries it.
    pub(crate) fn start(&mut self) -> Result {
        let lookup = self.discovery.lookup().map_err(|_| EINVAL)?;
        let cookie = Arc::as_ptr(&self.wake).cast_mut().cast();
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
        W::wake(self.wake.as_arc_borrow());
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

    /// Submit only to the original discovered connection. The native WLFW
    /// lane owns transaction publication, timeout and fault state.
    pub(super) fn send_command(&mut self, origin: Identity, bytes: &[u8]) -> Result {
        if self.phase() != Phase::Connected(origin) {
            return Err(ENODEV);
        }
        let result = self.send(origin.endpoint, bytes);
        if result.is_err() {
            self.close();
        }
        result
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

    /// Wait for original receive data or socket error after wake detachment.
    /// Only the retirement owner calls this; it owns the socket until the
    /// wait returns and supplies the remaining original command deadline.
    pub(super) fn wait_retirement(&self, timeout_ms: u32) -> Result {
        let raw = self.handle.as_ref().ok_or(ENODEV)?.0.as_ptr();
        // SAFETY: exclusive process owner, original socket retained.
        // The helper refuses a socket with an attached wake callback.
        status(unsafe { wireless_redox_qrtr_wait(raw, timeout_ms) })
    }

    /// Join the original wake callbacks without changing the selected
    /// service or destroying its socket. The serialized retirement owner
    /// may still exchange the final WLAN OFF transaction.
    pub(super) fn detach_wake(&mut self) {
        if let Some(handle) = &self.handle {
            // SAFETY: the unique process owner retains the socket and wake Arc.
            unsafe { wireless_redox_qrtr_detach(handle.0.as_ptr()) };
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
