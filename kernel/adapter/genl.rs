// SPDX-License-Identifier: GPL-2.0-only
//! Exclusive native nl80211 registration and kernel generic-netlink transport.
//! The C ABI bridge owns only Linux transport structures. The native dispatch
//! crate owns validation and command semantics, and the runtime owns inventory
//! and reservations. All callbacks run in process context.

use core::{
    ffi::c_void,
    marker::PhantomData,
    num::{NonZeroU32, NonZeroU64},
    ptr::{self, NonNull},
};
use kernel::{
    alloc::{KBox, KVVec, flags::GFP_KERNEL},
    error::{Result, to_result},
};
use wireless_cfg80211::{
    dispatch::{
        self, Command, Consumer, Context, Policy, Socket,
        replies::{Destination, Encoding, Event},
    },
    inventory::{Namespace, ProfileSource, Registry},
    nl80211::{
        Multicast,
        decoder::{self, ACK_TEXT_LEN, AckText, Diagnostic, Features, INDEX_LEN, PolicyRef},
    },
    runtime::connection::Transport,
};

#[repr(C)]
struct View {
    bytes: *const u8,
    len: usize,
    net: *mut c_void,
    nlh: *const c_void,
    extack: *mut c_void,
    namespace_cookie: u64,
    socket_cookie: u64,
    port: u32,
    seq: u32,
    flags: u16,
    features: u8,
    namespace_admin: bool,
    global_admin: bool,
}

#[repr(C)]
struct Callbacks {
    request: unsafe extern "C" fn(*const c_void, *const View) -> i32,
    start: unsafe extern "C" fn(*const c_void, *const View, *mut *mut c_void) -> i32,
    dump: unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void) -> i32,
    done: unsafe extern "C" fn(*mut c_void),
    closed: unsafe extern "C" fn(*const c_void, u64, u64, u32),
}

unsafe extern "C" {
    fn wireless_redox_genl_register(owner: *const c_void, callbacks: *const Callbacks) -> i32;
    fn wireless_redox_genl_unregister();
    fn wireless_redox_genl_initial_net(cookie: *mut u64) -> *mut c_void;
    fn wireless_redox_genl_net_get(net: *mut c_void);
    fn wireless_redox_genl_net_put(net: *mut c_void);
    fn wireless_redox_genl_netdev_exists(net: *mut c_void, ifindex: i32) -> bool;
    fn wireless_redox_genl_clear(bytes: *mut u8, len: usize);
    fn wireless_redox_genl_cookie(view: *const View, cookie: u64);
    fn wireless_redox_genl_send(
        net: *mut c_void,
        cookie: u64,
        port: u32,
        seq: u32,
        group: i32,
        payload: *const u8,
        len: usize,
    ) -> i32;
    fn wireless_redox_genl_extack(
        view: *const View,
        message: *const u8,
        offset: usize,
        policy: u32,
    );
    fn wireless_redox_genl_dump_extack(
        cb: *mut c_void,
        message: *const u8,
        offset: usize,
        policy: u32,
    );
    fn wireless_redox_genl_align64() -> bool;
    fn wireless_redox_genl_dump_position(skb: *const c_void) -> usize;
    fn wireless_redox_genl_dump_room(skb: *const c_void) -> usize;
    fn wireless_redox_genl_dump_interrupt(cb: *mut c_void);
    fn wireless_redox_genl_dump_append(
        skb: *mut c_void,
        cb: *mut c_void,
        payload: *const u8,
        len: usize,
    ) -> i32;
}

fn diagnostic_ptr(text: &Option<AckText>) -> *const u8 {
    text.as_ref()
        .map_or(ptr::null(), |message| message.nul_terminated().as_ptr())
}

// The generated nla_policy metadata retains real validation callbacks.
// These invoke the identical Rust implementation if called by the kernel.
// SAFETY: the C bridge passes a checked nla payload and two writable,
// nonaliasing output objects for the entire call.
#[unsafe(no_mangle)]
unsafe extern "C" fn wireless_redox_genl_custom(
    kind: u8,
    bytes: *const u8,
    len: usize,
    message: *mut u8,
    bad_attr: *mut bool,
) -> i32 {
    // SAFETY: guaranteed by the C bridge; the bytes are borrowed only here.
    let bytes = unsafe { core::slice::from_raw_parts(bytes, len) };
    match decoder::validate_custom_payload(kind, bytes) {
        Ok(()) => 0,
        Err(error) => {
            // SAFETY: output objects are writable and disjoint for this call.
            unsafe {
                if let Some(diagnostic) = error.diagnostic {
                    message
                        .cast::<[u8; ACK_TEXT_LEN]>()
                        .write(*diagnostic.text().nul_terminated());
                }
                bad_attr.write(error.offset.is_some());
            }
            error.errno.linux()
        }
    }
}

fn socket(namespace: u64, incarnation: u64, port: u32) -> Option<Socket> {
    Some(Socket {
        namespace: NonZeroU64::new(namespace)?,
        incarnation: NonZeroU64::new(incarnation)?,
        port: NonZeroU32::new(port)?,
    })
}

fn status(result: i32) -> dispatch::Result<()> {
    if result == 0 {
        Ok(())
    } else {
        Err(dispatch::Error::platform(result))
    }
}

/// Refcounted network namespace for an asynchronous owner. The runtime
/// must release this along with the owning registration on teardown.
pub(crate) struct Net {
    ptr: NonNull<c_void>,
    id: Namespace,
}

// SAFETY: this owns a kernel net reference; the namespace is thread-safe
// and its fields are accessed only by the checked generic-netlink helpers.
unsafe impl Send for Net {}
// SAFETY: shared access can only take another reference or send a message.
unsafe impl Sync for Net {}

impl Net {
    /// Own the initial network namespace for initial physical publication.
    pub(crate) fn initial() -> Result<Self> {
        let mut cookie = 0;
        // SAFETY: the C helper returns one owned get_net reference.
        let ptr = NonNull::new(unsafe { wireless_redox_genl_initial_net(&mut cookie) })
            .ok_or(kernel::error::code::EINVAL)?;
        let Some(id) = NonZeroU64::new(cookie) else {
            // SAFETY: balance the reference if the kernel identity is invalid.
            unsafe { wireless_redox_genl_net_put(ptr.as_ptr()) };
            return Err(kernel::error::code::EINVAL);
        };
        Ok(Self { ptr, id })
    }

    fn acquire(ptr: NonNull<c_void>, id: Namespace) -> Self {
        // SAFETY: the request's namespace remains alive throughout the call.
        unsafe { wireless_redox_genl_net_get(ptr.as_ptr()) };
        Self { ptr, id }
    }

    /// Query the actual namespace-local netdev table, including loopback
    /// and other non-wireless devices. No borrowed netdev escapes RCU.
    pub(crate) fn netdev_exists(&self, ifindex: NonZeroU32) -> bool {
        i32::try_from(ifindex.get()).is_ok_and(|index| {
            // SAFETY: this Net holds a reference throughout the RCU lookup.
            unsafe { wireless_redox_genl_netdev_exists(self.raw().as_ptr(), index) }
        })
    }

    /// Borrow the original namespace for a synchronous Linux registration.
    /// The caller retains this Net until the call returns.
    pub(crate) const fn raw(&self) -> NonNull<c_void> {
        self.ptr
    }

    pub(crate) const fn id(&self) -> Namespace {
        self.id
    }
}

impl Clone for Net {
    fn clone(&self) -> Self {
        Self::acquire(self.ptr, self.id)
    }
}

impl Drop for Net {
    fn drop(&mut self) {
        // SAFETY: balances precisely one get_net for this owner.
        unsafe { wireless_redox_genl_net_put(self.ptr.as_ptr()) };
    }
}

/// Retained exact request bytes with their original namespace reference.
/// Credentials/IEs never outlive their allocation and no skb/extack pointer
/// crosses the callback boundary.
pub(crate) struct RequestBuffer {
    bytes: KVVec<u8>,
    net: Net,
}

impl AsRef<[u8]> for RequestBuffer {
    fn as_ref(&self) -> &[u8] {
        self.bytes.as_slice()
    }
}

impl RequestBuffer {
    pub(crate) const fn namespace(&self) -> &Net {
        &self.net
    }
}

impl Drop for RequestBuffer {
    fn drop(&mut self) {
        // SAFETY: this is the unique initialized allocation, never exposed
        // to DMA. The kernel's explicit erase cannot be optimized away.
        unsafe {
            wireless_redox_genl_clear(self.bytes.as_mut_ptr(), self.bytes.len());
        }
    }
}

/// Caller-owned heap scratch, allocated before taking runtime owner locks.
pub(crate) struct Scratch(KBox<[u32; INDEX_LEN]>);

impl Scratch {
    pub(crate) fn index_mut(&mut self) -> &mut [u32; INDEX_LEN] {
        &mut self.0
    }

    pub(crate) fn new() -> Result<Self> {
        let mut storage = KBox::<[u32; INDEX_LEN]>::new_uninit(GFP_KERNEL)?;
        // SAFETY: zero is a valid u32; initialize the entire allocation
        // in place, avoiding a 1468-byte temporary on the kernel stack.
        unsafe {
            ptr::write_bytes(storage.as_mut_ptr(), 0, 1);
            Ok(Self(storage.assume_init()))
        }
    }
}

/// Borrowed, bounded original generic-netlink request. No skb or extack
/// pointer can be retained by safe runtime code.
pub(crate) struct Request<'a> {
    view: &'a View,
    payload: &'a [u8],
    net: NonNull<c_void>,
    context: Context,
}

impl<'a> Request<'a> {
    fn new(view: &'a View) -> dispatch::Result<Self> {
        let net = NonNull::new(view.net).ok_or(dispatch::Error::INVALID)?;
        let socket = socket(view.namespace_cookie, view.socket_cookie, view.port)
            .ok_or(dispatch::Error::INVALID)?;
        if view.bytes.is_null() || view.len < 4 || view.len > isize::MAX as usize {
            return Err(dispatch::Error::INVALID);
        }
        // SAFETY: View is private and constructed exclusively from a
        // kernel-checked nlmsg_len, borrowing the original skb for this call.
        let payload = unsafe { core::slice::from_raw_parts(view.bytes, view.len) };
        Ok(Self {
            view,
            payload,
            net,
            context: Context {
                socket,
                namespace_admin: view.namespace_admin,
                global_admin: view.global_admin,
            },
        })
    }

    pub(crate) fn transport(&self) -> Transport {
        Transport {
            context: self.context,
            features: self.features(),
            flags: self.view.flags,
        }
    }

    pub(crate) const fn payload(&self) -> &'a [u8] {
        self.payload
    }

    pub(crate) fn warning(&self, warning: Option<Diagnostic>) {
        if let Some(warning) = warning {
            self.report(Some(warning), None, None);
        }
    }

    pub(crate) fn namespace(&self) -> Net {
        Net::acquire(self.net, self.context.socket.namespace)
    }

    /// Publication token; unlike this borrowed request it can be retained.
    pub(crate) const fn publisher(&self) -> Publisher {
        Publisher { private: () }
    }

    fn features(&self) -> Features {
        Features {
            power_management: self.view.features & 1 != 0,
            crda: self.view.features & 2 != 0,
            testmode: self.view.features & 4 != 0,
        }
    }

    /// Transfer the exact checked transport context and a single owned
    /// immutable copy of the asynchronous request payload. The kernel
    /// callback only lends its skb; data-plane packet ownership is separate.
    /// Allocate before taking the runtime owner lock. On drop erase the
    /// retained credential bytes and release the namespace reference.
    pub(crate) fn retain(&self) -> dispatch::Result<(Transport, RequestBuffer)> {
        let mut bytes = KVVec::with_capacity(self.payload.len(), GFP_KERNEL)
            .map_err(|_| dispatch::Error::NO_MEMORY)?;
        bytes
            .extend_from_slice(self.payload, GFP_KERNEL)
            .map_err(|_| dispatch::Error::NO_MEMORY)?;
        Ok((
            self.transport(),
            RequestBuffer {
                bytes,
                net: self.namespace(),
            },
        ))
    }

    fn report(
        &self,
        diagnostic: Option<Diagnostic>,
        offset: Option<usize>,
        policy: Option<PolicyRef>,
    ) {
        let text = diagnostic.map(Diagnostic::text);
        // SAFETY: extack and the original outer header remain valid for
        // this request; the C bridge checks the supplied offset.
        unsafe {
            wireless_redox_genl_extack(
                self.view,
                diagnostic_ptr(&text),
                offset.unwrap_or(usize::MAX),
                policy.map_or(0, PolicyRef::wire),
            );
        }
    }

    /// Parse and resolve under the runtime's inventory serialization.
    /// The caller reserves the resulting command before releasing its lock.
    pub(crate) fn prepare<P: ProfileSource>(
        &self,
        scratch: &mut Scratch,
        registry: &Registry<'_, P>,
        policy: &impl Policy,
    ) -> dispatch::Result<Command<'a>> {
        let command = dispatch::prepare(
            self.context,
            self.features(),
            self.payload(),
            self.view.flags,
            &mut scratch.0,
            registry,
            policy,
        );
        if let Ok(ref command) = command {
            self.warning(command.warning);
        }
        command
    }

    /// Single-pass native typed dispatch and reservation under one lock.
    /// Returned work must be executed after unlocking.
    pub(crate) fn dispatch<P: ProfileSource, C: Consumer<P>>(
        &self,
        scratch: &mut Scratch,
        registry: &mut Registry<'_, P>,
        consumer: &mut C,
    ) -> dispatch::Result<C::Accepted> {
        let command = self.prepare(scratch, registry, consumer)?;
        consumer.accept(registry, command)
    }

    /// Reply using the exact original sender incarnation and sequence.
    pub(crate) fn reply(&self, payload: &[u8]) -> dispatch::Result<()> {
        // SAFETY: net is live for this callback, payload is borrowed only
        // until copied into the skb. The kernel checks the exact cookie.
        status(unsafe {
            wireless_redox_genl_send(
                self.net.as_ptr(),
                self.context.socket.incarnation.get(),
                self.context.socket.port.get(),
                self.view.seq,
                -1,
                payload.as_ptr(),
                payload.len(),
            )
        })
    }
}

/// Outcome of a single multipart producer invocation.
pub(crate) enum Progress {
    More,
    Complete,
}

/// Owned cursor independent of the registration owner. Kernel serializes
/// dump callbacks per socket. Destruction can occur on socket close; it
/// must not access the old registered owner through a borrowed pointer.
pub(crate) trait Dump: Send + 'static {
    fn emit(&mut self, writer: &mut Writer<'_>) -> dispatch::Result<Progress>;
}

/// Encode a standalone reply or notification using the target kernel's
/// actual alignment requirement.
pub(crate) fn standalone_encoding(output: &mut [u8]) -> Encoding<'_> {
    // SAFETY: this helper returns an immutable compile-time kernel property.
    Encoding::new(output, 0, unsafe { wireless_redox_genl_align64() })
}

/// Whether the active generic-netlink implementation uses 64-bit NLA
/// alignment for this kernel build.
pub(crate) fn align64() -> bool {
    // SAFETY: this helper returns an immutable compile-time kernel property.
    unsafe { wireless_redox_genl_align64() }
}

/// Borrowed output skb and callback. No pointer escapes the call.
pub(crate) struct Writer<'a> {
    skb: NonNull<c_void>,
    cb: NonNull<c_void>,
    borrow: PhantomData<&'a mut ()>,
}

impl Writer<'_> {
    /// Bind private scratch to the current outer record start. The next
    /// append must be the one for this encoding; no intervening record.
    pub(crate) fn encoding<'a>(&self, output: &'a mut [u8]) -> Encoding<'a> {
        // SAFETY: live borrowed skb and immutable target property.
        let (position, align64) = unsafe {
            (
                wireless_redox_genl_dump_position(self.skb.as_ptr()),
                wireless_redox_genl_align64(),
            )
        };
        Encoding::new(output, position, align64)
    }

    pub(crate) fn room(&self) -> usize {
        // SAFETY: this is the current dump skb.
        unsafe { wireless_redox_genl_dump_room(self.skb.as_ptr()) }
    }

    /// Mark every later record and NLMSG_DONE interrupted, including an
    /// empty final batch, when the inventory generation has changed.
    pub(crate) fn interrupt(&mut self) {
        // SAFETY: this callback owns the callback context exclusively.
        unsafe { wireless_redox_genl_dump_interrupt(self.cb.as_ptr()) };
    }

    /// Commit one complete record. EMSGSIZE leaves skb and cursor unchanged;
    /// the producer should commit its own cursor only after success.
    pub(crate) fn append(&mut self, payload: &[u8]) -> dispatch::Result<()> {
        // SAFETY: exclusive skb, live callback and borrowed payload.
        status(unsafe {
            wireless_redox_genl_dump_append(
                self.skb.as_ptr(),
                self.cb.as_ptr(),
                payload.as_ptr(),
                payload.len(),
            )
        })
    }

    fn report(&mut self, error: dispatch::Error) {
        let text = error.diagnostic.map(Diagnostic::text);
        // SAFETY: cb retains its original request header and current extack.
        unsafe {
            wireless_redox_genl_dump_extack(
                self.cb.as_ptr(),
                diagnostic_ptr(&text),
                error.offset.unwrap_or(usize::MAX),
                error.policy.map_or(0, PolicyRef::wire),
            );
        }
    }
}

/// Native runtime boundary. Implementations serialize real inventory/MAC
/// owners; no C cfg80211 operation is involved. Callbacks may run in
/// parallel. All borrowed inputs expire on return.
pub(crate) trait Handler: Send + Sync + 'static {
    type Cursor: Dump;
    /// Return a status cookie only after actual accepted TX ownership.
    fn request(
        &self,
        request: &Request<'_>,
        scratch: &mut Scratch,
    ) -> dispatch::Result<Option<NonZeroU64>>;
    fn start(
        &self,
        request: &Request<'_>,
        scratch: &mut Scratch,
    ) -> dispatch::Result<KBox<Self::Cursor>>;
    /// Close only resources belonging to this exact socket incarnation.
    /// Must be idempotent and ignore sockets which own no wireless state.
    fn closed(&self, socket: Socket);
}

unsafe extern "C" fn request<T: Handler>(owner: *const c_void, view: *const View) -> i32 {
    // SAFETY: C joins all synchronous callbacks before releasing owner;
    // view is valid for this call.
    let (owner, view) = unsafe { (&*owner.cast::<T>(), &*view) };
    let request = match Request::new(view) {
        Ok(request) => request,
        Err(error) => return error.linux(),
    };
    let mut scratch = match Scratch::new() {
        Ok(scratch) => scratch,
        Err(error) => return error.to_errno(),
    };
    match owner.request(&request, &mut scratch) {
        Ok(cookie) => {
            if let Some(cookie) = cookie {
                // SAFETY: the original request view/extack remains live.
                unsafe { wireless_redox_genl_cookie(view, cookie.get()) };
            }
            0
        }
        Err(error) => {
            request.report(error.diagnostic, error.offset, error.policy);
            error.linux()
        }
    }
}

unsafe extern "C" fn start<T: Handler>(
    owner: *const c_void,
    view: *const View,
    state: *mut *mut c_void,
) -> i32 {
    // SAFETY: same callback lifetime as request; C retains only a
    // successfully published owned cursor.
    let (owner, view) = unsafe { (&*owner.cast::<T>(), &*view) };
    let request = match Request::new(view) {
        Ok(request) => request,
        Err(error) => return error.linux(),
    };
    let mut scratch = match Scratch::new() {
        Ok(scratch) => scratch,
        Err(error) => return error.to_errno(),
    };
    match owner.start(&request, &mut scratch) {
        Ok(cursor) => {
            // SAFETY: state is a writable slot in the kernel callback.
            unsafe { state.write(KBox::into_raw(cursor).cast()) };
            0
        }
        Err(error) => {
            request.report(error.diagnostic, error.offset, error.policy);
            error.linux()
        }
    }
}

unsafe extern "C" fn dump<T: Handler>(
    state: *mut c_void,
    skb: *mut c_void,
    cb: *mut c_void,
) -> i32 {
    let (Some(skb), Some(cb)) = (NonNull::new(skb), NonNull::new(cb)) else {
        return dispatch::Error::INVALID.linux();
    };
    // SAFETY: state is the KBox published by start and the kernel
    // serializes each dump and done. It remains alive until done.
    let cursor = unsafe { &mut *state.cast::<T::Cursor>() };
    let mut writer = Writer {
        skb,
        cb,
        borrow: PhantomData,
    };
    match cursor.emit(&mut writer) {
        Ok(Progress::More) => 1,
        Ok(Progress::Complete) => 0,
        Err(error) => {
            writer.report(error);
            error.linux()
        }
    }
}

unsafe extern "C" fn done<T: Handler>(state: *mut c_void) {
    // SAFETY: done is invoked exactly once after a successful start,
    // including socket close. The cursor owns all its retained resources.
    drop(unsafe { KBox::<T::Cursor>::from_raw(state.cast()) });
}

unsafe extern "C" fn closed<T: Handler>(
    owner: *const c_void,
    namespace: u64,
    incarnation: u64,
    port: u32,
) {
    if let Some(socket) = socket(namespace, incarnation, port) {
        // SAFETY: blocking notifier unregistration joins this callback.
        unsafe { &*owner.cast::<T>() }.closed(socket);
    }
}

/// Sole family owner. Registration is exclusive; no other nl80211 family
/// can coexist. Closing joins request and socket-close callbacks. Kernel
/// module references protect independent dump states through completion.
pub(crate) struct Registered<T: Handler> {
    owner: KBox<T>,
}

impl<T: Handler> Registered<T> {
    /// Register the actual native handler. It must not depend on the
    /// registration handle having been returned before callbacks begin.
    pub(crate) fn register(owner: KBox<T>) -> Result<Self> {
        let callbacks = Callbacks {
            request: request::<T>,
            start: start::<T>,
            dump: dump::<T>,
            done: done::<T>,
            closed: closed::<T>,
        };
        // SAFETY: the box has a stable address, callbacks are copied by C;
        // a failed registration removes all callbacks before returning.
        to_result(unsafe {
            wireless_redox_genl_register(ptr::from_ref(&*owner).cast(), &callbacks)
        })?;
        Ok(Self { owner })
    }

    pub(crate) fn handler(&self) -> &T {
        &self.owner
    }

    pub(crate) const fn publisher(&self) -> Publisher {
        Publisher { private: () }
    }
}

/// Non-owning publication capability. It does not keep the registered
/// handler alive or form a reference cycle. The C send gate joins active
/// sends on close and all later calls fail with ESHUTDOWN. The runtime
/// must still join its kernel workers before module unload.
#[derive(Clone, Copy)]
pub(crate) struct Publisher {
    private: (),
}

impl Publisher {
    /// Deliver only to the explicitly selected destination. A namespace
    /// reference is mandatory for local multicast and unicast, and absent
    /// for all-namespace multicast. A stale socket cannot receive another
    /// incarnation's notification.
    pub(crate) fn notify(
        &self,
        net: Option<&Net>,
        event: Event,
        output: &[u8],
    ) -> dispatch::Result<()> {
        let Self { private: () } = *self;
        let payload = output
            .get(..event.length)
            .ok_or(dispatch::Error::MESSAGE_SIZE)?;
        let group_index = |group| match group {
            Multicast::Config => 0,
            Multicast::Scan => 1,
            Multicast::Regulatory => 2,
            Multicast::Mlme => 3,
        };
        let (net, cookie, port, group) = match (event.destination, net) {
            (Destination::Multicast(namespace, group), Some(net)) if namespace == net.id() => {
                (net.ptr.as_ptr(), 0, 0, group_index(group))
            }
            (Destination::AllNamespaces(group), None) => {
                (ptr::null_mut(), 0, 0, group_index(group))
            }
            (Destination::Unicast(socket), Some(net)) if socket.namespace == net.id() => (
                net.ptr.as_ptr(),
                socket.incarnation.get(),
                socket.port.get(),
                -1,
            ),
            _ => return Err(dispatch::Error::STALE),
        };
        // SAFETY: C serializes publication with unregister. Non-null net
        // owns a reference; null selects explicit all-namespace multicast.
        // C copies payload before returning and consumes its skb.
        let result = unsafe {
            wireless_redox_genl_send(net, cookie, port, 0, group, payload.as_ptr(), payload.len())
        };
        // Linux multicast without subscribers is not an owner failure.
        if group >= 0 && result == -3 {
            Ok(())
        } else {
            status(result)
        }
    }
}

impl<T: Handler> Drop for Registered<T> {
    fn drop(&mut self) {
        // SAFETY: this handle uniquely owns the registration. The C
        // bridge joins all owner callbacks before the box is released.
        unsafe { wireless_redox_genl_unregister() };
    }
}
