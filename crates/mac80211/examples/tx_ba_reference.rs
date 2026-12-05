// SPDX-License-Identifier: GPL-2.0-only
//! Replay identical TX BA events in Rust and pinned original Linux C.
//!
//! The reference models synchronous fences and driver enable acknowledgment.
//! Malformed inputs, stale callbacks and delayed fences are tested separately.

use std::{
    fs::File,
    io::{self, Write},
    num::{NonZeroU16, NonZeroU64},
};
use wireless_ieee80211::{
    block_ack::{AddResponse, Encoding, Parameters, Policy},
    qos::Tid,
    sequence::Sequence,
};
use wireless_mac80211::{
    rx_ba::AggregationMode,
    tx_ba::{
        Capabilities, DialogTokens, Effect, Owner, Request, Session, SessionId, StartResult,
        StopMode, StopReason, TxDisposition,
    },
};

const NOW: u64 = 100;

fn check<T, E: core::fmt::Debug>(r: Result<T, E>) -> io::Result<T> {
    r.map_err(|e| io::Error::other(format!("{e:?}")))
}

#[derive(Debug)]
struct Case {
    mode: u8,
    strict: bool,
    maximum: u16,
    tid: u8,
    encoding: Encoding,
    ssn: u16,
    adjusted: u16,
    timeout: u16,
    result: u8,
    order: bool,
    width: u16,
    status: u16,
    amsdu: bool,
    inactivity: u16,
    termination: u8,
}

impl Case {
    fn new(index: u16) -> Self {
        let bits = index.to_le_bytes();
        let mode = bits[0] & 3;
        let limit = [64, 256, 1024, 1024][usize::from(mode)];
        let seed = index.wrapping_mul(4051).wrapping_add(16381) ^ index.rotate_right(6);
        let width = [0, 1, 17, 64, 256, 1024, limit - 1, limit][usize::from(seed & 7)].min(limit);
        Self {
            mode,
            strict: bits[0] & 4 != 0,
            maximum: [1, 17, 64, limit][usize::from((bits[0] >> 3) & 3)],
            tid: bits[0] >> 5,
            encoding: if mode == 0 && seed & 8 != 0 {
                Encoding::Ndp
            } else {
                Encoding::Normal
            },
            ssn: seed & 4095,
            adjusted: seed.wrapping_add(index & 3) & 4095,
            timeout: seed.rotate_left(5),
            result: bits[1] & 3,
            order: bits[1] & 4 != 0,
            width,
            status: if seed.is_multiple_of(7) { 37 } else { 0 },
            amsdu: seed & 16 != 0,
            inactivity: if seed & 32 != 0 {
                0
            } else {
                seed.rotate_left(3)
            },
            termination: (bits[1] >> 3) & 3,
        }
    }

    fn write(&self, out: &mut impl Write) -> io::Result<()> {
        writeln!(
            out,
            "{} {} {} {} {} {} {} {} {} {} {} {} {} {} {}",
            self.mode,
            u8::from(self.strict),
            self.maximum,
            self.tid,
            u8::from(self.encoding == Encoding::Ndp),
            self.ssn,
            self.adjusted,
            self.timeout,
            self.result,
            u8::from(self.order),
            self.width,
            self.status,
            u8::from(self.amsdu),
            self.inactivity,
            self.termination,
        )
    }

    fn session(&self) -> io::Result<Session> {
        let caps = Capabilities {
            owner: Owner::Host,
            mode: match self.mode {
                0 => AggregationMode::HtOrS1g,
                1 => AggregationMode::He,
                2 => AggregationMode::Eht,
                _ => AggregationMode::MultiLink,
            },
            max_subframes: NonZeroU16::new(self.maximum)
                .ok_or_else(|| io::Error::other("window"))?,
            strict: self.strict,
            amsdu: true,
            encoding: self.encoding,
        };
        Ok(Session::new(
            NonZeroU64::MIN,
            Tid::new(self.tid).ok_or_else(|| io::Error::other("TID"))?,
            caps,
        ))
    }

    fn response<'a>(
        &self,
        id: SessionId,
        request: Request,
        elements: &'a [u8],
    ) -> io::Result<AddResponse<'a>> {
        Ok(AddResponse {
            encoding: self.encoding,
            dialog_token: request.dialog_token(),
            status: self.status,
            parameters: Parameters::new(id.tid(), Policy::Immediate, self.amsdu, self.width & 1023)
                .ok_or_else(|| io::Error::other("parameters"))?,
            timeout_tu: self.inactivity,
            elements,
        })
    }

    fn run(&self, output: &mut impl Write) -> io::Result<()> {
        let mut session = self.session()?;
        let mut trace = Trace {
            output,
            request: None,
            stop: None,
        };
        let Effect::FenceStart(id) =
            check(session.begin(true, self.timeout, NOW, &mut DialogTokens::default()))?
        else {
            return Err(io::Error::other("start fence"));
        };
        let effect = check(session.start_fenced(id, Sequence::new(self.ssn), NOW))?;
        trace.effect(&mut session, effect, NOW)?;
        let result = match self.result {
            0 => StartResult::Pending,
            1 => StartResult::Ready,
            2 => StartResult::DelayRequest,
            _ => StartResult::Rejected,
        };
        let effect = check(session.driver_started(id, result, Sequence::new(self.adjusted), NOW))?;
        trace.effect(&mut session, effect, NOW)?;
        trace.state(&session)?;
        if result == StartResult::Rejected {
            return Ok(());
        }
        if result == StartResult::DelayRequest || (result == StartResult::Pending && !self.order) {
            let effect = check(session.driver_ready(id, NOW))?;
            trace.effect(&mut session, effect, NOW)?;
            trace.state(&session)?;
        }
        if self.termination == 2 {
            trace.expire(&mut session, id)?;
        } else {
            self.respond(&mut session, id, result, &mut trace)?;
        }
        let mode = trace
            .stop
            .ok_or_else(|| io::Error::other("stop not issued"))?;
        let effect = check(session.driver_stopped(id, mode))?;
        trace.effect(&mut session, effect, NOW)?;
        trace.state(&session)
    }

    fn respond(
        &self,
        session: &mut Session,
        id: SessionId,
        result: StartResult,
        trace: &mut Trace<'_, impl Write>,
    ) -> io::Result<()> {
        let extension = [159, 1, 1 | (self.width >> 10).to_le_bytes()[0] << 5];
        let elements = if self.mode == 0 {
            &[][..]
        } else {
            &extension[..]
        };
        let request = trace
            .request
            .ok_or_else(|| io::Error::other("missing request"))?;
        let effect = check(session.response(id, self.response(id, request, elements)?, NOW))?;
        trace.effect(session, effect, NOW)?;
        trace.state(session)?;
        if trace.stop.is_none() && result == StartResult::Pending && self.order {
            let effect = check(session.driver_ready(id, NOW))?;
            trace.effect(session, effect, NOW)?;
            trace.state(session)?;
        }
        if trace.stop.is_none() {
            if self.termination == 3 && self.inactivity != 0 {
                trace.expire(session, id)?;
            } else {
                let reason = if self.termination == 1 {
                    StopReason::Peer
                } else {
                    StopReason::Local
                };
                let effect = session.stop(reason);
                trace.effect(session, effect, NOW)?;
                trace.state(session)?;
            }
        }
        Ok(())
    }
}

struct Trace<'a, W> {
    output: &'a mut W,
    request: Option<Request>,
    stop: Option<StopMode>,
}

impl<W: Write> Trace<'_, W> {
    fn wire(&mut self, body: &[u8]) -> io::Result<()> {
        write!(self.output, "W ")?;
        for byte in body {
            write!(self.output, "{byte:02x}")?;
        }
        writeln!(self.output)
    }

    fn effect(&mut self, session: &mut Session, effect: Effect, now: u64) -> io::Result<()> {
        match effect {
            Effect::None | Effect::Resume(None) | Effect::Operational => Ok(()),
            Effect::StartDriver(_, sequence) => writeln!(self.output, "A {}", sequence.get()),
            Effect::SendRequest(_, request) => {
                self.request = Some(request);
                self.wire(check(request.write_body(&mut [0; 12]))?)
            }
            Effect::EnableDriver(id, agreement) => {
                writeln!(
                    self.output,
                    "O {} {}",
                    agreement.window,
                    u8::from(agreement.amsdu)
                )?;
                let effect = check(session.driver_enabled(id, true, now))?;
                if effect != Effect::Operational {
                    return Err(io::Error::other("enable acknowledgment"));
                }
                Ok(())
            }
            Effect::FenceStop(id) => {
                let effect = check(session.stop_fenced(id))?;
                self.effect(session, effect, now)
            }
            Effect::StopDriver(_, mode @ StopMode::Continue) => {
                self.stop = Some(mode);
                writeln!(self.output, "S 0")
            }
            Effect::Resume(Some(delba)) => self.wire(check(delba.write_body(&mut [0; 6]))?),
            other => Err(io::Error::other(format!("unexpected effect: {other:?}"))),
        }
    }

    fn state(&mut self, session: &Session) -> io::Result<()> {
        let state = match session.disposition(true) {
            TxDisposition::Legacy => 0,
            TxDisposition::Held => 1,
            TxDisposition::Aggregate(..) => 2,
            other => {
                return Err(io::Error::other(format!(
                    "unexpected disposition: {other:?}"
                )));
            }
        };
        writeln!(self.output, "Q {state}")
    }

    fn expire(&mut self, session: &mut Session, id: SessionId) -> io::Result<()> {
        let (_, deadline) = session
            .deadline()
            .ok_or_else(|| io::Error::other("deadline"))?;
        let effect = session.expire(id, deadline);
        self.effect(session, effect, deadline)?;
        self.state(session)
    }
}

fn main() -> io::Result<()> {
    let path = std::env::args_os()
        .nth(1)
        .ok_or_else(|| io::Error::other("case path"))?;
    let mut cases = io::BufWriter::new(File::create(path)?);
    let mut output = io::BufWriter::new(io::stdout().lock());
    for index in 0..16384 {
        let case = Case::new(index);
        case.write(&mut cases)?;
        writeln!(output, "C {index}")?;
        case.run(&mut output)?;
    }
    cases.flush()?;
    output.flush()
}
