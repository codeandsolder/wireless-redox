// SPDX-License-Identifier: GPL-2.0-only
//! Route the original decoded operation to precisely one owner.

use crate::{
    dispatch::{Operation, Target},
    inventory::WiphyId,
};

/// An operation's original native owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Destination {
    Core,
    Global,
    Frontend(WiphyId),
}

pub(super) const fn destination(op: &Operation<'_>) -> Destination {
    use Destination::{Core, Frontend, Global};
    use Operation::{
        AbortScan, Associate, Authenticate, AuthenticateLocal, CancelFrame, ChannelSwitch, Connect,
        ControlPort, Deauthenticate, DeleteInterface, DeleteStation, Disassociate, Disconnect,
        DumpInterfaces, DumpReg, DumpStations, DumpWiphy, ExternalAuth, Frame, GetInterface,
        GetPowerSave, GetReg, GetScan, GetStation, GetWiphy, Key, MoveWiphy, NewInterface,
        NewStation, NotifyRadar, ProtocolFeatures, RadarDetect, RegisterBeacons, RegisterFrame,
        RegisterUnexpectedFrame, RequestReg, SetBeacon, SetBss, SetChannel, SetInterface,
        SetPowerSave, SetReg, SetStation, SetWiphy, StartAp, StopAp, TriggerScan,
    };
    const fn target(t: Target) -> Destination {
        Frontend(t.id().wiphy())
    }
    match op {
        GetWiphy(_)
        | GetInterface(_)
        | DumpWiphy { .. }
        | DumpInterfaces(_)
        | GetReg(_)
        | DumpReg
        | DumpStations { .. }
        | GetStation(..)
        | GetScan(_)
        | ProtocolFeatures => Core,
        NewInterface(id, _) | SetWiphy(id, _, _) | MoveWiphy(id, _) | RegisterBeacons(id) => {
            Frontend(*id)
        }
        RequestReg(_) | SetReg(_) => Global,
        SetInterface(t, _)
        | DeleteInterface(t)
        | AbortScan(t)
        | AuthenticateLocal(t)
        | SetBeacon(t, _, _)
        | SetBss(t, _, _)
        | StopAp(t, _)
        | SetChannel(t, _, _)
        | NewStation(t, _)
        | SetStation(t, _)
        | DeleteStation(t, _)
        | RegisterFrame(t, _)
        | RegisterUnexpectedFrame(t)
        | Frame(t, _)
        | CancelFrame(t, _)
        | ControlPort(t, _)
        | GetPowerSave(t)
        | SetPowerSave(t, _) => target(*t),
        TriggerScan(scan) => target(scan.target),
        Authenticate(c) | Associate(c) | Connect(c) => target(c.target),
        Disconnect(c) | Deauthenticate(c) | Disassociate(c) => target(c.target),
        ExternalAuth(c) => target(c.target),
        Key(k) => target(k.target),
        StartAp(ap) => target(ap.target),
        ChannelSwitch(ap) => target(ap.target),
        RadarDetect(request) => target(request.target),
        NotifyRadar(report) => target(report.target),
    }
}
