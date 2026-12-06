// SPDX-License-Identifier: GPL-2.0-only
//! Checked, borrowed netlink request decoding. Linux 6.18 lib/nlattr.c
//! and net/netlink/genetlink.c define the validation semantics.

use super::{schema, uapi};

/// Netlink nested-attribute flag.
pub const NESTED: u16 = 1 << 15;
/// Netlink network-byte-order flag.
pub const NET_BYTEORDER: u16 = 1 << 14;
/// Mask selecting the attribute ID independently of flags.
pub const TYPE_MASK: u16 = !(NESTED | NET_BYTEORDER);
const HEADER: usize = 4;
const OUTER_HEADER: usize = 16;
const DUMP: u16 = 0x300;
const MAX_DEPTH: usize = 10;

/// Linux errno returned by structural and policy validation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Errno {
    /// EINVAL.
    Invalid,
    /// ERANGE.
    Range,
    /// EOPNOTSUPP.
    Unsupported,
}

impl Errno {
    /// Negative Linux errno.
    #[must_use = "return the Linux ABI error value"]
    pub const fn linux(self) -> i32 {
        match self {
            Self::Invalid => -22,
            Self::Range => -34,
            Self::Unsupported => -95,
        }
    }
}

mod diagnostic;
pub use diagnostic::{ACK_TEXT_LEN, AckText, Diagnostic, PolicyRef};

/// Exact family-parser failure and original extended ACK metadata.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DecodeError {
    /// Linux errno.
    pub errno: Errno,
    /// Original message, if the reference sets one.
    pub diagnostic: Option<Diagnostic>,
    /// Byte offset of the offending attribute relative to the outer header.
    pub offset: Option<usize>,
    /// Original static policy descriptor, if the reference sets one.
    pub policy: Option<PolicyRef>,
}

impl DecodeError {
    const fn new(errno: Errno, diagnostic: Option<Diagnostic>, offset: Option<usize>) -> Self {
        Self {
            errno,
            diagnostic,
            offset,
            policy: None,
        }
    }

    const fn invalid(diagnostic: Option<Diagnostic>) -> Self {
        Self::new(Errno::Invalid, diagnostic, None)
    }

    const fn with_policy(mut self, policy: Option<PolicyRef>) -> Self {
        self.policy = policy;
        self
    }
}

/// Borrowed attribute with its original flags and message-relative position.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Attribute<'a> {
    raw_type: u16,
    payload: &'a [u8],
    offset: usize,
}

impl<'a> Attribute<'a> {
    /// Attribute ID, with both wire flags removed.
    #[must_use = "identify the decoded attribute"]
    pub const fn kind(self) -> u16 {
        self.raw_type & TYPE_MASK
    }

    /// Attribute type including both wire flags.
    #[must_use = "preserve the original attribute flags"]
    pub const fn raw_type(self) -> u16 {
        self.raw_type
    }

    /// Offset relative to the outer netlink header.
    #[must_use = "locate the offending attribute for extack"]
    pub const fn offset(self) -> usize {
        self.offset
    }

    /// Original borrowed payload, excluding the header and padding.
    #[must_use = "consume the checked borrowed payload"]
    pub const fn bytes(self) -> &'a [u8] {
        self.payload
    }

    /// Native-endian unsigned byte. Liberal scalar policies permit extra bytes.
    #[must_use = "use or handle the decoded scalar"]
    pub const fn u8(self) -> Option<u8> {
        match self.payload.first() {
            Some(&value) => Some(value),
            None => None,
        }
    }

    /// Native-endian unsigned 16-bit value.
    #[must_use = "use or handle the decoded scalar"]
    pub fn u16(self) -> Option<u16> {
        Some(u16::from_ne_bytes(
            self.payload.first_chunk::<2>().copied()?,
        ))
    }

    /// Native-endian unsigned 32-bit value.
    #[must_use = "use or handle the decoded scalar"]
    pub fn u32(self) -> Option<u32> {
        Some(u32::from_ne_bytes(
            self.payload.first_chunk::<4>().copied()?,
        ))
    }

    /// Native-endian unsigned 64-bit value.
    #[must_use = "use or handle the decoded scalar"]
    pub fn u64(self) -> Option<u64> {
        Some(u64::from_ne_bytes(
            self.payload.first_chunk::<8>().copied()?,
        ))
    }

    /// Native-endian signed byte.
    #[must_use = "use or handle the decoded scalar"]
    pub fn i8(self) -> Option<i8> {
        Some(i8::from_ne_bytes(self.payload.first_chunk::<1>().copied()?))
    }

    /// Native-endian signed 16-bit value.
    #[must_use = "use or handle the decoded scalar"]
    pub fn i16(self) -> Option<i16> {
        Some(i16::from_ne_bytes(
            self.payload.first_chunk::<2>().copied()?,
        ))
    }

    /// Native-endian signed 32-bit value.
    #[must_use = "use or handle the decoded scalar"]
    pub fn i32(self) -> Option<i32> {
        Some(i32::from_ne_bytes(
            self.payload.first_chunk::<4>().copied()?,
        ))
    }

    /// Native-endian signed 64-bit value.
    #[must_use = "use or handle the decoded scalar"]
    pub fn i64(self) -> Option<i64> {
        Some(i64::from_ne_bytes(
            self.payload.first_chunk::<8>().copied()?,
        ))
    }

    /// String bytes through the first NUL, if present. Netlink strings
    /// are byte strings, not necessarily UTF-8.
    #[must_use = "use or handle the decoded byte string"]
    pub fn nul_string(self) -> Option<&'a [u8]> {
        self.payload
            .split(|&byte| byte == 0)
            .next()
            .filter(|s| s.len() < self.payload.len())
    }

    /// Iterate the well-formed child prefix, preserving original offsets.
    /// For an untyped nested attribute, the handler must additionally check
    /// the appropriate child policy or list semantics.
    #[must_use = "consume or validate the child attribute stream"]
    pub const fn children(self) -> AttributeIter<'a> {
        AttributeIter::new(self.payload, self.offset + HEADER)
    }

    const fn error(self, errno: Errno, diagnostic: Diagnostic) -> DecodeError {
        DecodeError::new(errno, Some(diagnostic), Some(self.offset))
    }
}

/// Iterator matching Linux `nla_ok`/`nla_next`: final omitted alignment padding
/// is permitted, while a positive malformed remainder is reported separately.
#[derive(Debug)]
pub struct AttributeIter<'a> {
    remaining: &'a [u8],
    offset: usize,
}

impl<'a> AttributeIter<'a> {
    /// Iterate an untyped attribute stream, including reply payloads that
    /// do not have an inbound request policy. The offset is relative to
    /// the original message; callers validate schema and malformed tails.
    #[must_use = "consume or validate the original attribute stream"]
    pub const fn new(remaining: &'a [u8], offset: usize) -> Self {
        Self { remaining, offset }
    }

    /// Positive unparsed remainder after exhaustion. Zero includes a final
    /// valid attribute whose alignment padding was not transmitted.
    #[must_use = "check the unparsed remainder"]
    pub const fn remaining(&self) -> &'a [u8] {
        self.remaining
    }
}

impl<'a> Iterator for AttributeIter<'a> {
    type Item = Attribute<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        let header = self.remaining.first_chunk::<HEADER>()?;
        let length = usize::from(u16::from_ne_bytes([header[0], header[1]]));
        let payload = self.remaining.get(HEADER..length)?;
        let attribute = Attribute {
            raw_type: u16::from_ne_bytes([header[2], header[3]]),
            payload,
            offset: self.offset,
        };
        let consumed = length.next_multiple_of(4).min(self.remaining.len());
        self.remaining = &self.remaining[consumed..];
        self.offset += consumed;
        Some(attribute)
    }
}

impl core::iter::FusedIterator for AttributeIter<'_> {}

/// Optional operations depend on the target kernel configuration.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Features {
    /// `CONFIG_PM`.
    pub power_management: bool,
    /// `CPTCFG_CFG80211_CRDA_SUPPORT`.
    pub crda: bool,
    /// `CPTCFG_NL80211_TESTMODE`.
    pub testmode: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Feature {
    Always,
    PowerManagement,
    Crda,
    Testmode,
}

impl Feature {
    const fn enabled(self, features: Features) -> bool {
        match self {
            Self::Always => true,
            Self::PowerManagement => features.power_management,
            Self::Crda => features.crda,
            Self::Testmode => features.testmode,
        }
    }
}

/// Credentials required by the original registered generic-netlink operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Permission {
    /// Unprivileged operation.
    None,
    /// `CAP_NET_ADMIN` in the network namespace's owning user namespace.
    NamespaceAdmin,
    /// `CAP_NET_ADMIN` in the initial user namespace.
    GlobalAdmin,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Validation {
    Strict,
    Liberal,
    Unchecked,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Operation {
    pub(super) doit: Option<Validation>,
    pub(super) dumpit: Option<Validation>,
    pub(super) permission: Permission,
    pub(super) feature: Feature,
}

/// Checked header and operation selection. The kernel adapter must enforce
/// the operation's credentials before calling validate, as Linux does.
#[derive(Clone, Copy, Debug)]
pub struct RequestHeader<'a> {
    command: u8,
    version: u8,
    dump: bool,
    permission: Permission,
    validation: Validation,
    attributes: &'a [u8],
}

impl<'a> RequestHeader<'a> {
    /// Select the original operation from the generic-netlink payload and
    /// outer netlink flags. Linux ignores the generic-netlink version.
    /// # Errors
    /// Truncated header, reserved fields on new commands, or missing operation.
    pub fn parse(payload: &'a [u8], flags: u16, features: Features) -> Result<Self, DecodeError> {
        let (header, attributes) = payload
            .split_first_chunk::<HEADER>()
            .ok_or(DecodeError::invalid(None))?;
        let command = header[0];
        let dump = flags & DUMP == DUMP;
        if command > uapi::NL80211_CMD_REMOVE_LINK_STA {
            if header[2] != 0 || header[3] != 0 {
                return Err(DecodeError::invalid(Some(Diagnostic::Reserved)));
            }
            let remaining_flags = if dump { flags & !DUMP } else { flags };
            if remaining_flags & !7 != 0 {
                return Err(DecodeError::invalid(Some(Diagnostic::Flags)));
            }
        }
        let operation = schema::operation(command)
            .filter(|op| op.feature.enabled(features))
            .ok_or(DecodeError::new(Errno::Unsupported, None, None))?;
        let validation = if dump {
            operation.dumpit
        } else {
            operation.doit
        }
        .ok_or(DecodeError::new(Errno::Unsupported, None, None))?;
        Ok(Self {
            command,
            version: header[1],
            dump,
            permission: operation.permission,
            validation,
            attributes,
        })
    }

    /// Exact UAPI command ID.
    #[must_use = "select the requested UAPI operation"]
    pub const fn command(self) -> u8 {
        self.command
    }

    /// Original generic-netlink version, not used as an ABI discriminator.
    #[must_use = "preserve the original generic-netlink version"]
    pub const fn version(self) -> u8 {
        self.version
    }

    /// Whether both `NLM_F_DUMP` bits were set.
    #[must_use = "select request or dump semantics"]
    pub const fn is_dump(self) -> bool {
        self.dump
    }

    /// Credentials to enforce before attribute validation.
    #[must_use = "enforce the operation credentials before validation"]
    pub const fn permission(self) -> Permission {
        self.permission
    }

    /// Legacy dump operations skip family-level policy validation. Their
    /// individual dump handler must apply its original parsing rules.
    #[must_use = "apply the operation-specific legacy dump parser"]
    pub const fn unchecked_dump(self) -> bool {
        matches!(self.validation, Validation::Unchecked)
    }

    /// Iterate the original attributes, including duplicates and unknown IDs.
    #[must_use = "consume or validate the original attribute stream"]
    pub const fn attributes(self) -> AttributeIter<'a> {
        AttributeIter::new(self.attributes, OUTER_HEADER + HEADER)
    }

    /// Validate every attribute in wire order and index the last occurrence
    /// of each known ID. Caller owns the storage, avoiding heap allocation
    /// and large automatic arrays in kernel context. Legacy unvalidated dumps
    /// deliberately leave the index empty; use their raw attribute stream.
    /// # Errors
    /// Invalid policy or insufficient index storage.
    pub fn validate<'s>(
        self,
        index: &'s mut [u32; INDEX_LEN],
    ) -> Result<Request<'a, 's>, DecodeError> {
        self.validate_with(index, self.validation)
    }

    /// Apply the family policy in a legacy dump handler which explicitly
    /// calls Linux's deprecated netlink parser (e.g. `GET_WIPHY`).
    /// This is separate from automatic generic-netlink validation.
    /// # Errors
    /// Not an unchecked dump, or an attribute fails the family policy.
    pub fn validate_legacy_dump<'s>(
        self,
        index: &'s mut [u32; INDEX_LEN],
    ) -> Result<Request<'a, 's>, DecodeError> {
        if !self.unchecked_dump() {
            return Err(DecodeError::invalid(None));
        }
        self.validate_with(index, Validation::Liberal)
    }

    fn validate_with<'s>(
        self,
        index: &'s mut [u32; INDEX_LEN],
        validation: Validation,
    ) -> Result<Request<'a, 's>, DecodeError> {
        index.fill(0);
        let mut warning = None;
        if !matches!(validation, Validation::Unchecked) {
            let strict = matches!(validation, Validation::Strict);
            if let Err(mut error) = validate_policy(
                self.attributes(),
                &schema::NL80211_POLICY,
                strict,
                0,
                Some(index),
                &mut warning,
            ) {
                // A silent callback does not erase an earlier liberal
                // nested-parser warning in the same Linux extack object.
                if error.diagnostic.is_none() {
                    error.diagnostic = warning;
                }
                return Err(error);
            }
        }
        Ok(Request {
            header: self,
            index,
            warning,
        })
    }
}

/// Required number of caller-owned u32 attribute offsets.
pub const INDEX_LEN: usize = uapi::NL80211_ATTR_MAX as usize + 1;

/// Validated request with constant-time last-occurrence attribute lookup.
#[derive(Debug)]
pub struct Request<'a, 's> {
    header: RequestHeader<'a>,
    index: &'s [u32; INDEX_LEN],
    warning: Option<Diagnostic>,
}

impl<'a> Request<'a, '_> {
    /// Original checked header.
    #[must_use = "use the checked operation metadata"]
    pub const fn header(&self) -> RequestHeader<'a> {
        self.header
    }

    /// Last occurrence of a known attribute. Every duplicate was independently
    /// checked during parsing, matching Linux's attribute table behavior.
    #[must_use = "use or handle the requested checked attribute"]
    pub fn get(&self, kind: u16) -> Option<Attribute<'a>> {
        let offset = usize::try_from(*self.index.get(usize::from(kind))?).ok()?;
        let start = offset.checked_sub(OUTER_HEADER + HEADER)?;
        AttributeIter::new(self.header.attributes.get(start..)?, offset).next()
    }

    /// Nonfatal extended ACK diagnostic from liberal parsing, if present.
    #[must_use = "preserve any nonfatal extack diagnostic"]
    pub const fn warning(&self) -> Option<Diagnostic> {
        self.warning
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) enum Kind {
    Unspecified,
    Unsigned(u8),
    Signed(u8),
    Flag,
    NulString,
    Binary,
    Nested(Option<&'static PolicySet>),
    NestedArray(&'static PolicySet),
    Reject,
}

#[derive(Clone, Copy, Debug)]
pub(super) enum Check {
    None,
    Min(i64),
    Max(i64),
    Range(i64, i64),
    WarnLong(i64, i64),
    Custom(Custom),
}

#[derive(Clone, Copy, Debug)]
pub(super) enum Custom {
    Ie,
    Beacon,
    He,
    Selectors,
    NanCluster,
    NanAvailability,
    NanUlw,
    UhrCapability,
    UhrOperation,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Rule {
    pub(super) kind: Kind,
    pub(super) len: u16,
    pub(super) check: Check,
}

#[derive(Debug)]
pub(super) struct PolicySet {
    pub(super) id: u16,
    pub(super) strict_start: u16,
    pub(super) rules: &'static [Rule],
}

fn validate_policy(
    mut attributes: AttributeIter<'_>,
    policy: &PolicySet,
    strict: bool,
    depth: usize,
    mut index: Option<&mut [u32]>,
    warning: &mut Option<Diagnostic>,
) -> Result<(), DecodeError> {
    if depth >= MAX_DEPTH {
        return Err(DecodeError::invalid(Some(Diagnostic::Recursion)));
    }
    for attr in attributes.by_ref() {
        let kind = attr.kind();
        let rule = policy.rules.get(usize::from(kind)).filter(|_| kind != 0);
        let Some(rule) = rule else {
            if strict {
                return Err(attr.error(Errno::Invalid, Diagnostic::Unknown));
            }
            continue;
        };
        let strict_attr = strict || (policy.strict_start != 0 && kind >= policy.strict_start);
        validate_rule(
            attr,
            *rule,
            PolicyRef::new(policy.id, kind),
            strict_attr,
            depth,
            warning,
        )?;
        if let Some(slots) = index.as_deref_mut() {
            slots[usize::from(kind)] =
                u32::try_from(attr.offset).map_err(|_| DecodeError::invalid(None))?;
        }
    }
    if !attributes.remaining().is_empty() {
        if strict {
            return Err(DecodeError::invalid(Some(Diagnostic::Trailing)));
        }
        *warning = Some(Diagnostic::Trailing);
    }
    Ok(())
}

fn validate_rule(
    attr: Attribute<'_>,
    rule: Rule,
    policy: Option<PolicyRef>,
    strict: bool,
    depth: usize,
    warning: &mut Option<Diagnostic>,
) -> Result<(), DecodeError> {
    let len = attr.payload.len();
    let nested = matches!(rule.kind, Kind::Nested(_) | Kind::NestedArray(_));
    if let Kind::Unsigned(width) | Kind::Signed(width) = rule.kind
        && len != usize::from(width)
        && strict
    {
        return Err(attr
            .error(Errno::Invalid, Diagnostic::Length)
            .with_policy(policy));
    }
    if strict && !matches!(rule.kind, Kind::Unspecified) && nested != (attr.raw_type & NESTED != 0)
    {
        let diagnostic = if nested {
            Diagnostic::NestedMissing
        } else {
            Diagnostic::NestedUnexpected
        };
        return Err(attr.error(Errno::Invalid, diagnostic).with_policy(policy));
    }
    let valid = match rule.kind {
        Kind::Unsigned(width) | Kind::Signed(width) => len >= usize::from(width),
        Kind::Flag => len == 0,
        Kind::NulString => {
            let limit = if rule.len == 0 {
                len
            } else {
                len.min(usize::from(rule.len) + 1)
            };
            if !attr.payload[..limit].contains(&0) {
                return Err(attr
                    .error(Errno::Invalid, Diagnostic::Policy)
                    .with_policy(policy));
            }
            let actual = len - usize::from(attr.payload.last() == Some(&0));
            rule.len == 0 || actual <= usize::from(rule.len)
        }
        Kind::Binary => rule.len == 0 || len <= usize::from(rule.len),
        Kind::Reject => {
            return Err(attr
                .error(Errno::Invalid, Diagnostic::Policy)
                .with_policy(policy));
        }
        Kind::Unspecified => {
            if strict {
                return Err(attr.error(Errno::Invalid, Diagnostic::Unspecified));
            }
            len >= usize::from(rule.len)
        }
        Kind::Nested(child) => {
            if len != 0 && len < HEADER {
                false
            } else {
                if len != 0
                    && let Some(child) = child
                {
                    validate_policy(attr.children(), child, strict, depth + 1, None, warning)?;
                }
                true
            }
        }
        Kind::NestedArray(child) => {
            if len != 0 && len < HEADER {
                false
            } else {
                for entry in attr.children() {
                    if !entry.payload.is_empty() {
                        if entry.payload.len() < HEADER {
                            return Err(entry
                                .error(Errno::Range, Diagnostic::ArrayEntry)
                                .with_policy(PolicyRef::new(child.id, 0)));
                        }
                        validate_policy(entry.children(), child, strict, depth + 1, None, warning)?;
                    }
                }
                true
            }
        }
    };
    if !valid {
        return Err(attr
            .error(Errno::Range, Diagnostic::Policy)
            .with_policy(policy));
    }
    validate_check(attr, rule, policy, strict)
}

fn number(attr: Attribute<'_>, kind: Kind) -> Option<i128> {
    match kind {
        Kind::Unsigned(1) => attr.u8().map(i128::from),
        Kind::Unsigned(2) => attr.u16().map(i128::from),
        Kind::Unsigned(4) => attr.u32().map(i128::from),
        Kind::Unsigned(8) => attr.u64().map(i128::from),
        Kind::Signed(1) => attr.i8().map(i128::from),
        Kind::Signed(2) => attr.i16().map(i128::from),
        Kind::Signed(4) => attr.i32().map(i128::from),
        Kind::Signed(8) => attr.i64().map(i128::from),
        Kind::Binary => i128::try_from(attr.payload.len()).ok(),
        _ => None,
    }
}

fn validate_check(
    attr: Attribute<'_>,
    rule: Rule,
    policy: Option<PolicyRef>,
    strict: bool,
) -> Result<(), DecodeError> {
    let (min, max) = match rule.check {
        Check::None => return Ok(()),
        Check::Custom(custom) => return custom.validate(attr),
        Check::Min(min) => (i128::from(min), i128::MAX),
        Check::Max(max) => (i128::MIN, i128::from(max)),
        Check::Range(min, max) | Check::WarnLong(min, max) => (i128::from(min), i128::from(max)),
    };
    let value = number(attr, rule.kind).ok_or_else(|| DecodeError::invalid(None))?;
    if matches!(rule.check, Check::WarnLong(..)) && value > max {
        if strict {
            return Err(attr
                .error(Errno::Invalid, Diagnostic::Length)
                .with_policy(policy));
        }
        return Ok(());
    }
    if (min..=max).contains(&value) {
        Ok(())
    } else {
        let diagnostic = if matches!(rule.kind, Kind::Binary) {
            Diagnostic::BinaryRange
        } else {
            Diagnostic::IntegerRange
        };
        Err(attr.error(Errno::Range, diagnostic).with_policy(policy))
    }
}

fn valid_ies(mut bytes: &[u8]) -> bool {
    while !bytes.is_empty() {
        let Some(header) = bytes.first_chunk::<2>() else {
            return false;
        };
        let Some(rest) = bytes.get(2 + usize::from(header[1])..) else {
            return false;
        };
        bytes = rest;
    }
    true
}

fn valid_beacon(bytes: &[u8]) -> bool {
    let Some(fc) = bytes.first_chunk::<2>().copied().map(u16::from_le_bytes) else {
        return false;
    };
    let fixed = if fc & 0xfc == 0x1c {
        15 + 3 * usize::from(fc & 0x100 != 0)
            + 4 * usize::from(fc & 0x200 != 0)
            + usize::from(fc & 0x400 != 0)
    } else {
        // ieee80211_hdrlen() accepts ordinary data/management headers of
        // exactly 24 bytes here; the handler separately checks subtype.
        let normal_header = match fc & 0xc {
            0 => fc & 0x8000 == 0,
            8 => fc & 0x300 != 0x300 && fc & 0x80 == 0,
            _ => false,
        };
        if !normal_header {
            return false;
        }
        36
    };
    bytes.get(fixed..).is_some_and(valid_ies)
}

fn valid_he(bytes: &[u8]) -> bool {
    let Some(fixed) = bytes.first_chunk::<17>() else {
        return false;
    };
    let mut needed = 21 + 4 * usize::from(fixed[6] & 8 != 0) + 4 * usize::from(fixed[6] & 16 != 0);
    if fixed[12] & 0x80 != 0 {
        let Some(&ppe) = bytes.get(needed) else {
            return false;
        };
        let bits = 7 + 6 * (usize::from(ppe & 7) + 1) * (ppe & 0x78).count_ones() as usize;
        needed += bits.div_ceil(8);
    }
    bytes.len() >= needed
}

fn valid_uhr_operation(bytes: &[u8]) -> bool {
    // The pinned C helper accepts an 8-bit length. Match that conversion.
    let bytes = &bytes[..usize::from(bytes.len().to_le_bytes()[0])];
    let Some(fixed) = bytes.first_chunk::<6>() else {
        return false;
    };
    let flags = fixed[0];
    let mut needed = 6 + 4 * usize::from(flags & 1 != 0);
    if flags & 2 != 0 {
        let Some(npca) = bytes.get(needed..needed + 4) else {
            return false;
        };
        needed += 4 + 2 * usize::from(npca[2] & 0x80 != 0);
    }
    needed += 3 * usize::from(flags & 4 != 0);
    if flags & 8 != 0 {
        let Some(&dbe) = bytes.get(needed) else {
            return false;
        };
        needed += 1 + 2 * usize::from(dbe & 8 != 0);
    }
    bytes.len() >= needed
}

fn payload_len(bytes: &[u8]) -> u16 {
    // All attributes have u16 wire lengths. The public custom entry point
    // also checks the bound before constructing an Attribute.
    u16::try_from(bytes.len()).unwrap_or(u16::MAX)
}

fn validate_nan_availability(bytes: &[u8]) -> Result<(), Diagnostic> {
    let Some(header) = bytes.first_chunk::<3>() else {
        return Err(Diagnostic::AvailabilityShort(payload_len(bytes)));
    };
    if header[0] != 0x12 {
        return Err(Diagnostic::AvailabilityId(header[0]));
    }
    let declared = u16::from_le_bytes([header[1], header[2]]);
    let actual = payload_len(bytes) - 3;
    if declared != actual {
        return Err(Diagnostic::AvailabilityLength(declared, actual));
    }
    Ok(())
}

fn validate_nan_ulw(mut bytes: &[u8]) -> Result<(), Diagnostic> {
    while !bytes.is_empty() {
        let Some((header, rest)) = bytes.split_first_chunk::<3>() else {
            return Err(Diagnostic::UlwHeader(payload_len(bytes)));
        };
        if header[0] != 0x17 {
            return Err(Diagnostic::UlwId(header[0]));
        }
        let len = u16::from_le_bytes([header[1], header[2]]);
        if !matches!(len, 16 | 18 | 21 | 23) {
            return Err(Diagnostic::UlwLength(len));
        }
        let Some(remaining) = rest.get(usize::from(len)..) else {
            return Err(Diagnostic::UlwTruncated(len, payload_len(rest)));
        };
        bytes = remaining;
    }
    Ok(())
}

impl Custom {
    fn validate(self, attr: Attribute<'_>) -> Result<(), DecodeError> {
        let bytes = attr.payload;
        let silent = DecodeError::invalid(None);
        let (valid, error) = match self {
            Self::Ie => (
                valid_ies(bytes),
                attr.error(Errno::Invalid, Diagnostic::InformationElements),
            ),
            Self::Beacon => (
                valid_beacon(bytes),
                attr.error(Errno::Invalid, Diagnostic::BeaconHead),
            ),
            Self::He => (valid_he(bytes), silent),
            Self::Selectors => (bytes.iter().all(|b| b & 0x80 == 0), silent),
            Self::NanCluster => {
                if bytes.len() != 6 {
                    return Err(attr.error(Errno::Invalid, Diagnostic::ClusterLength));
                }
                (
                    bytes.starts_with(&[0x50, 0x6f, 0x9a, 1]),
                    attr.error(Errno::Invalid, Diagnostic::ClusterPrefix),
                )
            }
            Self::NanAvailability => {
                return validate_nan_availability(bytes).map_err(|d| DecodeError::invalid(Some(d)));
            }
            Self::NanUlw => {
                return validate_nan_ulw(bytes).map_err(|d| DecodeError::invalid(Some(d)));
            }
            Self::UhrCapability => (bytes.len() >= 11, silent),
            Self::UhrOperation => (valid_uhr_operation(bytes), silent),
        };
        if valid { Ok(()) } else { Err(error) }
    }
}

/// Validate one original custom policy callback through the native decoder.
///
/// The generated kernel introspection descriptors retain the original
/// callback identity even when the native family handles raw attributes.
/// # Errors
/// Invalid callback number or malformed callback payload. Offset zero means
/// that the callback identifies its own attribute, not a root message offset.
pub fn validate_custom_payload(callback: u8, bytes: &[u8]) -> Result<(), DecodeError> {
    if bytes.len() > usize::from(u16::MAX) - HEADER {
        return Err(DecodeError::invalid(None));
    }
    let custom = match callback {
        0 => Custom::Ie,
        1 => Custom::Beacon,
        2 => Custom::He,
        3 => Custom::Selectors,
        4 => Custom::NanCluster,
        5 => Custom::NanAvailability,
        6 => Custom::NanUlw,
        7 => Custom::UhrCapability,
        8 => Custom::UhrOperation,
        _ => return Err(DecodeError::invalid(None)),
    };
    custom.validate(Attribute {
        raw_type: 0,
        offset: 0,
        payload: bytes,
    })
}
