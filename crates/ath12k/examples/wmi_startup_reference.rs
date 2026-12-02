// SPDX-License-Identifier: GPL-2.0-only
//! Decode firmware startup messages constructed from the original C types.
use std::io::{self, Read};
use wireless_ath12k::{
    wmi::{Message, Services},
    wmi_startup::{Base, EhtPhy, Extension, Extension2, Mode, Phy, Regulatory, UnifiedReady},
};

type Result<T> = core::result::Result<T, Box<dyn std::error::Error>>;

fn check<T, E: core::fmt::Debug>(r: core::result::Result<T, E>) -> Result<T> {
    r.map_err(|error| format!("{error:?}").into())
}

fn event(input: &mut impl Read, buffer: &mut [u8]) -> Result<usize> {
    let mut length = [0; 4];
    input.read_exact(&mut length)?;
    let bytes = usize::try_from(u32::from_le_bytes(length))?;
    input.read_exact(buffer.get_mut(..bytes).ok_or("oversized event")?)?;
    Ok(bytes)
}

fn base(sample: u32, message: Message<'_>) -> Result<()> {
    let mut services = Services::default();
    let b = check(Base::parse(message, &mut services))?;
    let actual = [
        b.build,
        b.abi.version[0],
        b.abi.version[1],
        b.abi.namespace[0],
        b.abi.namespace[1],
        b.abi.namespace[2],
        b.abi.namespace[3],
        b.phy_capability,
        b.max_frag_entry,
        b.num_rf_chains,
        b.ht_cap_info,
        b.vht_cap_info,
        b.vht_supp_mcs,
        b.min_tx_power,
        b.max_tx_power,
        b.sys_cap_info,
        b.min_pkt_size_enable,
        b.max_bcn_ie_size,
        b.num_mem_reqs,
        b.max_scan_channels,
        b.board_id,
        b.board_info[0],
        b.board_info[1],
        b.board_info[2],
        b.board_info[3],
        b.board_info[4],
        b.max_supported_macs,
        b.fw_sub_feat_caps,
        b.num_dbs_hw_modes,
        b.txrx_chainmask,
        b.default_hw_mode,
        b.num_msdu_desc,
    ];
    if !actual.into_iter().eq(sample * 1000..sample * 1000 + 32)
        || !services.iter().eq([u16::try_from(sample % 128)?])
    {
        return Err("base layout".into());
    }
    Ok(())
}

fn extension(sample: u32, message: Message<'_>) -> Result<()> {
    let ext = check(Extension::parse(message))?;
    let start = sample * 1000;
    let mode = check(Mode::parse(ext.modes.iter().next().ok_or("missing mode")?))?;
    let phy = check(Phy::parse(ext.phys.iter().next().ok_or("missing PHY")?))?;
    let reg = check(Regulatory::parse(
        ext.regulatory.iter().next().ok_or("missing reg")?,
    ))?;
    let actual = [
        phy.mode,
        phy.id,
        phy.supported_flags,
        phy.supported_bands,
        phy.ampdu_density,
        phy.max_bw_2g,
        phy.tx_chain_2g,
        phy.rx_chain_2g,
        phy.max_bw_5g,
        phy.tx_chain_5g,
        phy.rx_chain_5g,
        reg.phy,
        reg.domain,
        reg.domain_ext,
        reg.regcap[0],
        reg.regcap[1],
        reg.wireless_modes,
        reg.range_2g[0],
        reg.range_2g[1],
        reg.range_5g[0],
        reg.range_5g[1],
    ];
    let expected = [
        0, 2, 3, 4, 5, 6, 12, 13, 14, 20, 21, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10,
    ]
    .map(|i| start + i);
    if !ext.fixed.into_iter().eq(start..start + 19)
        || ext.chainmask_tables != sample
        || mode.id != sample
        || mode.phy_map != 1
        || mode.config_type != sample + 1
        || phy.pdev != 42
        || u32::from(phy.hw_link) != sample
        || actual != expected
    {
        return Err("extended layout".into());
    }
    Ok(())
}

fn extension2(sample: u32, message: Message<'_>) -> Result<()> {
    let ext = check(Extension2::parse(message))?;
    let start = sample * 1000;
    let phy = check(EhtPhy::parse(
        ext.phys
            .ok_or("missing PHY array")?
            .iter()
            .next()
            .ok_or("missing PHY")?,
    ))?;
    let actual = [phy.mode, phy.phy, phy.wireless_modes]
        .into_iter()
        .chain(phy.mac_2g)
        .chain(phy.mac_5g)
        .chain(phy.phy_2g)
        .chain(phy.phy_5g)
        .chain(phy.ppe_2g)
        .chain(phy.ppe_5g)
        .chain([phy.internal])
        .chain(phy.mcs_2g)
        .chain(phy.mcs_5g)
        .chain([phy.eml, phy.mld]);
    let expected = [0, 2, 3]
        .into_iter()
        .chain(4..8)
        .chain(10..45)
        .map(|i| start + i);
    if !ext.fixed.into_iter().eq(start..start + 13)
        || phy.pdev != 42
        || u32::from(phy.hw_link) != sample
        || !actual.eq(expected)
        || ext.peer_metadata_version() != (start + 7) & 3
    {
        return Err("extended2 layout".into());
    }
    Ok(())
}

fn ready(sample: u32, message: Message<'_>) -> Result<()> {
    let ready = check(UnifiedReady::parse(message))?;
    let start = sample * 1000;
    let extended = sample % 2 != 0;
    if ready.abi.version != [start, start + 1]
        || ready.abi.namespace != [start + 2, start + 3, start + 4, start + 5]
        || ready.mac != [2, 3, 4, 5, 6, 7]
        || ready.status != sample % 7
        || ready.dscp_tables != start + 9
        || ready.total_peers != start + 11
        || ready.extra_peers != start + 12
        || ready.max_ast_index != extended.then_some(start + 13)
        || ready.pktlog_checksum != extended.then_some(start + 14)
        || !ready
            .extra_macs()
            .eq([[2, 3, 4, 5, 6, 7], [2, 3, 4, 5, 6, 8]]
                .into_iter()
                .take(usize::try_from(sample % 3)?))
    {
        return Err("ready layout".into());
    }
    Ok(())
}

fn main() -> Result<()> {
    let mut input = io::stdin().lock();
    let mut buffer = [0; 2048];
    for sample in 0..1024 {
        for decode in [base, extension, extension2, ready] {
            let bytes = event(&mut input, &mut buffer)?;
            decode(sample, check(Message::parse(&buffer[..bytes]))?)?;
        }
    }
    if input.read(&mut [0])? != 0 {
        return Err("trailing events".into());
    }
    drop(input);
    println!("Matched 4,096 original C WMI startup event layouts.");
    Ok(())
}
