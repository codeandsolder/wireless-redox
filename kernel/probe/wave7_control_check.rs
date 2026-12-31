// SPDX-License-Identifier: GPL-2.0-only
// Concrete AP control code-generation fixture; included in startup_codegen.
// Retained pointers are never executed by the diagnostic module.
type WaveKeyRequest<'a> = wireless_cfg80211::dispatch::keys::Key<'a>;
type WaveKeyProgress = super::wave7_control::keys::Progress;
type WaveKeyResult = wireless_mac80211::rx_security::update::Completion;
type WaveKeySnapshot = super::wave7_control::keys::Snapshot;
#[used]
static WAVE_PAIR_KEY: fn(
    &mut WavePeer,
    &WaveAp,
    &Live<'_>,
    &mut ApAuthority<'_, '_, '_>,
    &WaveKeys,
    WaveKeyRequest<'_>,
) -> WaveResult<()> = WavePeer::pairwise_key_request;
#[used]
static WAVE_PAIR_ADV: unsafe fn(
    &mut WavePeer,
    &Live<'_>,
    &mut WaveKeys,
) -> WaveResult<WaveKeyProgress> = WavePeer::advance_pairwise_key;
#[used]
static WAVE_PAIR_ABORT: fn(&mut WavePeer) -> WaveResult<()> = WavePeer::abort_pairwise_key;
#[used]
static WAVE_PAIR_GET: fn(
    &WavePeer,
    &WaveAp,
    &Live<'_>,
    &WaveKeys,
    WaveKeyRequest<'_>,
) -> WaveResult<WaveKeySnapshot> = WavePeer::pairwise_snapshot;
#[used]
static WAVE_GROUP_REQ: fn(
    &mut WaveAp,
    &Live<'_>,
    &mut ApAuthority<'_, '_, '_>,
    WaveKeyRequest<'_>,
) -> WaveResult<()> = WaveAp::group_data_request;
#[used]
static WAVE_GROUP_ADV: unsafe fn(
    &mut WaveAp,
    &Live<'_>,
    &mut super::data_peer::Owner,
) -> WaveResult<WaveKeyProgress> = WaveAp::advance_group_key;
#[used]
static WAVE_GROUP_ABORT: fn(&mut WaveAp, &mut super::data_peer::Owner) -> WaveResult<()> =
    WaveAp::abort_group_key;
#[used]
static WAVE_GROUP_INT: fn(
    &mut WaveAp,
    &Live<'_>,
    &mut ApAuthority<'_, '_, '_>,
    WaveKeyRequest<'_>,
) -> WaveResult<WaveKeyResult> = WaveAp::group_integrity_request;
#[used]
static WAVE_GROUP_DEFAULT: fn(
    &mut WaveAp,
    &Live<'_>,
    &mut ApAuthority<'_, '_, '_>,
    WaveKeyRequest<'_>,
) -> WaveResult<()> = WaveAp::group_default;
#[used]
static WAVE_GROUP_GET: fn(&WaveAp, &Live<'_>, WaveKeyRequest<'_>) -> WaveResult<WaveKeySnapshot> =
    WaveAp::group_snapshot;

#[used]
static WAVE_NEW: fn(
    &wireless_cfg80211::inventory::Registry<'_, wireless_cfg80211::inventory::Profile<'static>>,
    wireless_cfg80211::dispatch::Socket,
    wireless_cfg80211::dispatch::Target,
    super::data_vdev::Binding,
    super::data_peer::ApSelf,
    usize,
) -> WaveResult<KBox<WaveAp>> = WaveAp::new;
#[used]
static WAVE_PAIR_FAIL: fn(
    &mut WavePeer,
    &wireless_ath12k::platform_lifecycle::DevicesDrained<'_>,
    &mut WaveKeys,
) -> WaveResult<WaveKeyResult> = WavePeer::fail_pairwise_key;
#[used]
static WAVE_GROUP_FAIL: fn(
    &mut WaveAp,
    &wireless_ath12k::platform_lifecycle::DevicesDrained<'_>,
    &mut super::data_peer::Owner,
) -> WaveResult<WaveKeyResult> = WaveAp::fail_group_key;
type WaveManagement<'a> = super::wave7_control::management::Qualified<'a>;
type WaveMgmtTx = super::wave7_control::management::Tx;
type WaveMgmtError = super::wave7_control::management::Error;
type WaveCrypto = wireless_mac80211::crypto::Engine<super::crypto::Workspace>;
#[used]
static WAVE_INTEGRITY_TX: fn(
    WaveManagement<'_>,
    &mut WaveAp,
    &mut WaveCrypto,
) -> core::result::Result<WaveMgmtTx, WaveMgmtError> =
    |request, ap, crypto| request.integrity(ap, crypto);
#[used]
static WAVE_MANAGEMENT_ADVANCE: fn(
    &mut WaveMgmtTx,
    &WaveAp,
    &Live<'_>,
    &mut ApAuthority<'_, '_, '_>,
    Option<&WavePeer>,
    super::wave7_control::management::KeyCheck<'_>,
) -> core::result::Result<
    super::wave7_control::management::Progress,
    WaveMgmtError,
> = WaveMgmtTx::advance;

type WaveAp = super::wave7_control::Ap;
type WavePeer = super::wave7_control::ApPeer;
type WavePool = super::wireless_core::ApPackets<()>;
type WaveKeys = wireless_mac80211::rx_security::Keys<super::crypto::Key>;
type WaveResult<T> = core::result::Result<T, ApFailure>;
#[used]
static WAVE_RESERVE: fn(
    &WaveAp,
    &Live<'_>,
    &mut ApAuthority<'_, '_, '_>,
    [u8; 6],
) -> WaveResult<WavePeer> = WavePeer::reserve;
#[used]
static WAVE_REQUEST: fn(
    &mut WavePeer,
    &mut WaveAp,
    &Live<'_>,
    &mut ApAuthority<'_, '_, '_>,
    &mut WavePool,
    wireless_cfg80211::dispatch::operations::Peer<'_>,
    wireless_mac80211::ap::power_save::StationPolicy,
) -> WaveResult<super::wave7_control::station::Progress> = WavePeer::station_request;
#[used]
static WAVE_ADVANCE: fn(
    &mut WavePeer,
    &WaveAp,
    &mut Live<'_>,
    &mut ApAuthority<'_, '_, '_>,
) -> WaveResult<super::data_peer::Progress> = WavePeer::advance;
#[used]
static WAVE_AP_DRAINED: unsafe fn(&mut WaveAp, &Live<'_>) -> WaveResult<()> = WaveAp::drained;
#[used]
static WAVE_AP_ADVANCE: fn(
    &mut WaveAp,
    &Live<'_>,
    &mut ApAuthority<'_, '_, '_>,
) -> WaveResult<super::ap_control::Progress> = WaveAp::advance;
#[used]
static WAVE_AP_COMPLETE: fn(
    &mut WaveAp,
    &Live<'_>,
    &mut ApAuthority<'_, '_, '_>,
) -> WaveResult<super::wave7_control::Retired> = WaveAp::complete;
#[used]
static WAVE_AUTHORIZE: fn(
    &mut WavePeer,
    &WaveAp,
    &Live<'_>,
    &mut ApAuthority<'_, '_, '_>,
    &WaveKeys,
    Option<wireless_mac80211::rx_security::KeyEpoch>,
) -> WaveResult<()> = WavePeer::finish_authorization;
#[used]
static WAVE_DISASSOC_DRAINED: unsafe fn(
    &mut WavePeer,
    &Live<'_>,
    &WavePool,
    &WaveKeys,
) -> WaveResult<()> = WavePeer::disassociation_drained;
#[used]
static WAVE_DISASSOC_FINISH: fn(&mut WavePeer, &mut WaveAp, &mut WavePool) -> WaveResult<()> =
    WavePeer::finish_disassociation;
#[used]
static WAVE_ACTIVE: unsafe fn(
    &WavePeer,
    &WaveAp,
    &Live<'_>,
    &mut ApAuthority<'_, '_, '_>,
    wireless_ath12k::peer::Resolved,
) -> WaveResult<()> = WavePeer::activate;
#[used]
static WAVE_CLOSE: fn(&mut WavePeer, &mut WavePool) -> WaveResult<()> = WavePeer::close;
#[used]
static WAVE_RELEASE: unsafe fn(
    &mut WavePeer,
    &mut WaveAp,
    &Live<'_>,
    &mut WavePool,
) -> WaveResult<()> = WavePeer::release;
type BaReceived = super::wave7_control::ba::Received;
type BaCompletion = super::wave7_control::ba::Completion;
type BaPending = super::wave7_control::ba::Pending;
type BaReply = super::wave7_control::ba::Reply;
type BaAction = super::wave7_control::ba::QualifiedAction;
#[used]
static WAVE_QUALIFY_BA: fn(
    &mut WavePeer,
    &WaveAp,
    &Live<'_>,
    &mut ApAuthority<'_, '_, '_>,
    wireless_ath12k::wmi_mgmt::BlockAck<'_>,
    &WaveKeys,
) -> WaveResult<BaAction> = WavePeer::qualify_block_ack;
#[used]
static WAVE_ADMITTED_BA: unsafe fn(
    &mut WavePeer,
    &WaveAp,
    &Live<'_>,
    &mut ApAuthority<'_, '_, '_>,
    BaAction,
    bool,
) -> WaveResult<BaReceived> = WavePeer::receive_block_ack;
#[used]
static WAVE_ADMIT_MANAGEMENT: for<'a> fn(
    &WavePeer,
    &WaveAp,
    &Live<'_>,
    &mut ApAuthority<'_, '_, '_>,
    wireless_ath12k::transport::Radio,
    wireless_ath12k::wmi_mgmt::Metadata,
    &'a [u8],
    &mut WaveKeys,
    &mut WaveCrypto,
    &'a mut [u8],
) -> core::result::Result<
    wireless_ath12k::wmi_mgmt::AssociatedAdmission<'a>,
    super::wave7_control::management::ReceiveError,
> = WavePeer::admit_management;
#[used]
static WAVE_FINISH_BA: fn(
    &mut WavePeer,
    &Live<'_>,
    &mut Option<BaPending>,
) -> WaveResult<BaCompletion> = WavePeer::finish_rx_ba;
#[used]
static WAVE_BA_REPLY: fn(
    BaReply,
    &WavePeer,
    &mut WaveAp,
    &Live<'_>,
    &mut ApAuthority<'_, '_, '_>,
    &mut WaveKeys,
) -> core::result::Result<WaveMgmtTx, WaveMgmtError> = BaReply::prepare;
#[used]
static WAVE_BA_SAMPLE: fn(
    &mut WavePeer,
    &WaveAp,
    &Live<'_>,
    &mut ApAuthority<'_, '_, '_>,
    wireless_ath12k::reo::Tid,
) -> WaveResult<wireless_ath12k::reo::Ticket> = WavePeer::sample_rx_ba;
#[used]
static WAVE_BA_SAMPLE_FINISH: fn(
    &mut WavePeer,
    &Live<'_>,
    wireless_ath12k::reo::Ticket,
) -> WaveResult<super::data_peer::ba::Sample> = WavePeer::finish_rx_ba_sample;
#[used]
static WAVE_REO_COMPLETE: fn(
    &mut super::data_peer::Owner,
    &wireless_ath12k::reo::Completion<wireless_ath12k::reo::Ticket>,
) -> kernel::error::Result = super::data_peer::Owner::reo_complete;

#[used]
static WAVE_AP_START: fn(
    &mut WaveAp,
    &Live<'_>,
    &mut ApAuthority<'_, '_, '_>,
    wireless_cfg80211::dispatch::Socket,
    &wireless_cfg80211::dispatch::ap::Start<'_>,
    &mut Option<ApGrant>,
) -> WaveResult<()> = WaveAp::start;
#[used]
static WAVE_AP_UPDATE: fn(
    &mut WaveAp,
    wireless_cfg80211::dispatch::ap::Beacon<'_>,
) -> WaveResult<()> = WaveAp::update;
#[used]
static WAVE_AP_STOP: fn(&mut WaveAp) -> WaveResult<()> = WaveAp::stop;
#[used]
static WAVE_AP_RECEIVE: fn(&mut WaveAp, wireless_ath12k::vdev::Receipt) -> WaveResult<bool> =
    WaveAp::receive;
#[used]
static WAVE_AP_ABORT: fn(
    &mut WaveAp,
    &Live<'_>,
    &mut wireless_cfg80211::inventory::Registry<'_, wireless_cfg80211::inventory::Profile<'static>>,
) -> WaveResult<super::wave7_control::Retired> = WaveAp::abort;
#[used]
static WAVE_AP_DATA: for<'a> fn(&'a WaveAp) -> WaveResult<super::wave7_control::ApData<'a>> =
    WaveAp::data;
#[used]
static WAVE_PEER_DATA: for<'a> fn(
    &'a WavePeer,
    &WaveAp,
) -> WaveResult<super::wave7_control::PeerData<'a>> = WavePeer::data;
#[used]
static WAVE_GROUP_VIEW: fn(
    &WaveAp,
) -> Option<(
    &WaveKeys,
    Option<wireless_mac80211::rx_security::KeyEpoch>,
)> = WaveAp::group_data;
