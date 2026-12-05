// SPDX-License-Identifier: GPL-2.0-only
use std::{
    io::{self, Write},
    num::NonZeroU64,
};
use wireless_ieee80211::channel::{Band, Channel};
use wireless_mac80211::mlme::{
    policy::{self, Algorithm, Authentication, Exchange},
    topology::{Address, LINK_COUNT, Link, Target},
    wire::{self, Auth, DisconnectKind},
};

const ALGS: [u16; 10] = [0, 1, 2, 3, 4, 5, 6, 8, 9, 128];
fn invalid<T: core::fmt::Debug>(err: T) -> io::Error {
    io::Error::other(format!("{err:?}"))
}
fn target(mld: bool) -> io::Result<Target> {
    let local = Address::new([2, 0, 0, 0, 0, 10]).ok_or_else(|| invalid("local"))?;
    let peer = Address::new([2, 0, 0, 0, 0, 11]).ok_or_else(|| invalid("peer"))?;
    let link = Link {
        lifetime: NonZeroU64::MIN,
        local,
        peer,
        channel: Channel {
            band: Band::Ghz5,
            number: 36,
        },
    };
    if mld {
        let mut links = [None; LINK_COUNT];
        links[0] = Some(link);
        Target::multi(local, peer, 0, &links).map_err(invalid)
    } else {
        Target::single(link).map_err(invalid)
    }
}
fn wire_cases(out: &mut impl Write) -> io::Result<()> {
    for index in 0u16..4096 {
        let target = target(index & 1 != 0)?;
        let algorithm = Algorithm::from_wire(ALGS[usize::from((index >> 1) % 10)]);
        let mut transaction = 1 + (index >> 5) % 4;
        if algorithm == Algorithm::SHARED && transaction == 3 {
            transaction = 4;
        }
        let data: &[u8] = if algorithm == Algorithm::IEEE8021X {
            &[3, 0, 1, 2, 3]
        } else if index & 64 != 0 {
            &[255, 10, 107, 0, 0, 7, 2, 0, 0, 0, 0, 10]
        } else if index & 128 != 0 {
            &[221, 4, 1, 2, 3, 4]
        } else {
            &[]
        };
        let auth = Auth {
            algorithm,
            transaction,
            status: index.wrapping_mul(13),
            data,
        };
        let mut bytes = [0; 512];
        out.write_all(wire::auth_frame(&target, auth, &mut bytes).map_err(invalid)?)?;
        let kind = if index & 2 != 0 {
            DisconnectKind::Deauthentication
        } else {
            DisconnectKind::Disassociation
        };
        out.write_all(
            wire::disconnect_frame(&target, kind, index.wrapping_mul(19), &mut bytes)
                .map_err(invalid)?,
        )?;
    }
    Ok(())
}
fn classifications(out: &mut impl Write) -> io::Result<()> {
    for (index, alg) in ALGS.into_iter().enumerate() {
        for expected in 1..=4 {
            for transaction in 1..=4 {
                for status in [0, 1, 13, 14, 15, 16, 30, 76, 126, 127, 153, 255, 65535] {
                    for encap in 0..2 {
                        for received in [alg, ALGS[(index + 1) % ALGS.len()]] {
                            let outcome = policy::authentication(
                                Algorithm::from_wire(alg),
                                expected,
                                Algorithm::from_wire(received),
                                transaction,
                                status,
                                encap,
                            );
                            out.write_all(&[match outcome {
                                Authentication::Ignore => 0,
                                Authentication::Continue => 1,
                                Authentication::Rejected(_) => 2,
                                Authentication::Accepted => 3,
                            }])?;
                        }
                    }
                }
            }
        }
    }
    Ok(())
}
fn word(out: &mut impl Write, value: u64) -> io::Result<()> {
    out.write_all(&u16::try_from(value).map_err(invalid)?.to_le_bytes())
}
fn retries(out: &mut impl Write) -> io::Result<()> {
    for exchange in [
        Exchange::Authentication(Algorithm::OPEN),
        Exchange::Authentication(Algorithm::SAE),
        Exchange::Association,
    ] {
        for ack_cap in [false, true] {
            for ack in 0..3 {
                for tries in 1..=4 {
                    let allowed = tries <= policy::MAX_TRIES;
                    out.write_all(&[u8::from(allowed)])?;
                    if allowed {
                        word(out, exchange.initial_timeout(ack_cap))?;
                        if ack_cap && ack < 2 {
                            word(
                                out,
                                if ack == 0 {
                                    0
                                } else {
                                    exchange.acknowledged_timeout()
                                },
                            )?;
                        }
                    }
                }
            }
        }
    }
    Ok(())
}
fn transaction_fields(out: &mut impl Write) -> io::Result<()> {
    for algorithm in ALGS.map(Algorithm::from_wire) {
        for transaction in [0, 1, 2, 3, 4, 255, 65534, 65535] {
            for status in [0, 1, 76, 126, 127, 153, 255, 65535] {
                let fields = policy::authentication_fields(algorithm, transaction, status);
                out.write_all(&fields.transaction.to_le_bytes())?;
                out.write_all(&fields.status.to_le_bytes())?;
                out.write_all(&fields.expected.to_le_bytes())?;
            }
        }
    }
    Ok(())
}
fn main() -> io::Result<()> {
    let mut out = io::BufWriter::new(io::stdout().lock());
    wire_cases(&mut out)?;
    classifications(&mut out)?;
    retries(&mut out)?;
    transaction_fields(&mut out)?;
    out.flush()
}
