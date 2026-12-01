// SPDX-License-Identifier: GPL-2.0-only
//! Compare the complete compact metadata projection to patched C.
use std::io::{self, Write};
use wireless_ath12k::rx_compact::{
    DESCRIPTOR_BYTES, DESCRIPTOR_BYTES_U16, MPDU_START_MASK, MSDU_END_BYTES, MSDU_END_MASK,
    Metadata,
};

const fn next_word(state: &mut u32) -> u32 {
    *state ^= *state << 13;
    *state ^= *state >> 17;
    *state ^= *state << 5;
    *state
}

fn descriptor(state: &mut u32) -> [u8; DESCRIPTOR_BYTES] {
    let mut bytes = [0; DESCRIPTOR_BYTES];
    for chunk in bytes.as_chunks_mut::<4>().0 {
        *chunk = next_word(state).to_le_bytes();
    }
    bytes
}

fn row(out: &mut impl Write, fields: &[u32]) -> io::Result<()> {
    for field in fields {
        out.write_all(&field.to_le_bytes())?;
    }
    Ok(())
}

fn main() -> io::Result<()> {
    let mut out = io::BufWriter::new(io::stdout().lock());
    row(
        &mut out,
        &[
            u32::from(DESCRIPTOR_BYTES_U16),
            u32::try_from(MSDU_END_BYTES).map_err(io::Error::other)?,
            0,
            u32::from(MPDU_START_MASK),
            MSDU_END_MASK,
        ],
    )?;
    let mut random = 0xc36a_984d;
    for _ in 0..65536 {
        let first = descriptor(&mut random);
        let mut last = descriptor(&mut random);
        last[47] |= 128;
        let Metadata { mpdu, msdu } = Metadata::decode(&first, &last)
            .map_err(|error| io::Error::other(format!("{error:?}")))?;
        let end = msdu.end(true);
        row(
            &mut out,
            &[
                u32::from(end.done),
                u32::from(end.length),
                u32::from(end.l3_padding),
                u32::from(msdu.first()),
                u32::from(msdu.last()),
                u32::from(mpdu.encryption()),
                u32::from(msdu.decap()),
                u32::from(msdu.mesh()),
                u32::from(mpdu.sequence_valid()),
                u32::from(mpdu.frame_control_valid()),
                u32::from(msdu.from_ds()),
                u32::from(msdu.to_ds()),
                u32::from(mpdu.sequence()),
                u32::from(msdu.guard_interval()),
                u32::from(msdu.mcs()),
                u32::from(msdu.bandwidth()),
                msdu.phy_metadata,
                u32::from(msdu.packet_type()),
                u32::from(msdu.spatial_streams()),
                u32::from(msdu.tid()),
                u32::from(mpdu.peer_id),
                u32::from(mpdu.address2_valid()),
                u32::from(msdu.multicast()),
                u32::from(msdu.l4_checksum_failed()),
                u32::from(msdu.ip_checksum_failed()),
                u32::from(msdu.decrypted()),
                msdu.error_bitmap(),
                u32::from(msdu.source_link),
                u32::from(mpdu.ppdu_id),
            ],
        )?;
        out.write_all(&mpdu.addresses[1])?;
    }
    out.flush()
}
