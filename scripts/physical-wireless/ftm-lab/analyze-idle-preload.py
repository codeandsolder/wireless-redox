#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify idle upload against lifted coefficients and compare same-latch estimates."""
import argparse
import hashlib
import json
from pathlib import Path
import runpy
import struct
import subprocess as sp
import tempfile

SELECTOR = 0x830A5E64
BUSY = 0x830A5E88
RECEIPT = struct.Struct('<IIi5I3Q26I')
TRACE = struct.Struct('<4I')
CAPTURE = struct.Struct('<6Q')


def coefficient_image(coefficients, image):
    # The first five 224-command blocks use a repeated row-start index;
    # do not collapse them to a map keyed by the raw selector index.
    expected = list(struct.iter_unpack('<2H', coefficients.read_bytes()))
    assert len(expected) == 1568 and image in (1, 2)
    return expected[:1344] if image == 1 else expected[:1120] + expected[1344:]


def expected_geometry(width_config, dlm):
    width, primary = (width_config >> 24) & 15, (width_config >> 20) & 15
    assert width <= 4
    # Original mapping at DLM 0x022272cc; e0061684 uses the mapped
    # subchannel to select the sign of its final filter. The Rust
    # implementation is not consulted by this verifier.
    table = dlm.read_bytes()[0x272cc:0x272cc+80]
    assert len(table) == 80
    mapped = table[16*width+primary]
    expected = 2 if width and mapped >= 1 << (width-1) else 1
    return dict(width=width, primary=primary, mapped=mapped, expected_image=expected,
                dlm_sha256=hashlib.sha256(dlm.read_bytes()).hexdigest())


def verify_reload(path, coefficients, image):
    expected = coefficient_image(coefficients, image)
    trace = list(TRACE.iter_unpack((path/'native-trace.bin').read_bytes()))
    # A full reload precedes all candidate selector commands. Each
    # select/set/clear has an observed preceding selector read and the
    # original busy-poll sequence. Check all original data and indices,
    # not merely the 1344 selection count.
    writes = [(i, v) for i,(a,v,op,_) in enumerate(trace) if a==SELECTOR and op==1]
    selects = [(i,v) for i,v in writes if v&0x1e==0x14]
    assert len(selects) == len(expected)
    assert len(writes) >= 3*len(expected)
    for ordinal,(value,index) in enumerate(expected):
        select,set_bit,clear_bit = writes[ordinal*3:ordinal*3+3]
        command = (value<<17)|(index<<5)|0x14
        assert select[1]&~1 == command
        assert set_bit[1] == (command&~16)|1
        assert clear_bit[1] == (command&~16)
        for (i,v), phase in zip((select,set_bit,clear_bit),('select','set','clear')):
            assert i>0 and trace[i-1][0]==SELECTOR and trace[i-1][2]==0
            prior=trace[i-1][1]
            if phase == 'select':
                assert v&1 == prior&1
            else:
                assert prior&~1 == v&~1
        for i,j in ((set_bit[0],clear_bit[0]),(clear_bit[0],writes[ordinal*3+3][0] if ordinal+1<len(expected) else len(trace))):
            # After the last clear, only the first contiguous busy-poll
            # sequence belongs to the upload; later stage polls are not.
            k=i+1
            while k<j and trace[k][0]==BUSY and trace[k][2]==0:
                k+=1
            assert k>i+1 and not trace[k-1][1]&511
    return len(expected)


def verify_upload(path, coefficients):
    fields = RECEIPT.unpack((path/'idle-preload.bin').read_bytes())
    version, mode, result, batches, count, polls, guards, writes, start, end, longest, *words = fields
    trace = list(TRACE.iter_unpack((path/'idle-preload-trace.bin').read_bytes()))
    assert version in (1, 2) and mode in (1, 2) and len(trace) == count
    summary = dict(version=version, mode=mode, result=result, batches=batches, count=count, polls_left=polls,
                   guards=guards, verified_writes=writes, duration_ns=end-start, max_batch_ns=longest,
                   before=words[:13], after=words[13:])
    if result != mode:
        return summary
    assert start < end and 0 < longest <= end-start
    assert writes == 4032 + 3*(version==2) and guards >= count and batches > 0
    assert all(1 <= row[3] <= batches for row in trace)
    assert all(a[3] <= b[3] for a, b in zip(trace, trace[1:]))
    for w in (words[:13], words[13:]):
        assert all(not x & 0x20000002 for x in w[:4])
        assert not (w[4] | w[5]) & 0x1c000 and not (w[6] | w[7]) & 0xc
        assert not w[8] & 1 and not w[9] & (1 << 17) and not w[10] & 3
        assert w[12] & (1 << 27) and not w[12] & 0x1ff
    assert words[:11] == words[13:24] and words[12] == words[25]
    image = coefficient_image(coefficients, mode)
    if version == 2:
        # One idempotent explicit-index rewrite of the first final-filter
        # entry; the marker changes the selector, not the intended image.
        image.append(image[1120])
    value,index=image[-1]
    assert words[24] == (value<<17)|(index<<5)|4
    pos = 0
    busy_polls = 0
    for value, index in image:
        for phase in ('select', 'set', 'clear'):
            address, previous, op, _ = trace[pos]
            assert (address, op) == (SELECTOR, 0)
            address, command, op, batch = trace[pos+1]
            assert (address, op) == (SELECTOR, 1)
            if phase == 'select':
                assert command == (((value << 17) | (index << 5) | 0x14 | (previous & 1)) & 0xffffffff)
            else:
                assert command == ((previous | 1) if phase == 'set' else (previous & ~1))
            assert trace[pos+2] == (SELECTOR, command & ~16, 0, batch)
            pos += 3
            if phase != 'select':
                while True:
                    address, status, op, _ = trace[pos]
                    assert (address, op) == (BUSY, 0)
                    pos += 1
                    busy_polls += 1
                    if not status & 0x1ff:
                        break
    assert pos == count and polls == 30_000-busy_polls
    summary['oracle_coefficients'] = 1344
    summary['marker'] = dict(value=image[-1][0], index=image[-1][1], selector=words[24]) if version==2 else None
    summary['oracle_commands'] = len(image)
    summary['busy_polls'] = busy_polls
    return summary


def compare(path, handoff, temp, upload, coefficients):
    # Reuse the independent raw-search replay, changing only the expected
    # first-repeat coefficient count for the already validated idle upload.
    source = handoff/'fine-correction/replay-native-trace.py'
    old = 'expected_coefficients=0 if repeat_mode in (2,3,5,7) and not first_repeat else 1344'
    script = source.read_text()
    assert script.count(old) == 1
    replay = temp/'replay.py'
    replay.write_text(script.replace(old, 'expected_coefficients=0 if first_repeat else 1344'))
    (temp/'raw-search.S').symlink_to(handoff/'fine-correction/raw-search.S')
    first, second = [json.loads(sp.check_output(['uv','run','--offline','--no-project','python',str(replay),str(path),*opts]))
                     for opts in (['--first-repeat'], [])]
    a, b = [(path/(prefix+'capture.bin')).read_bytes() for prefix in ('repeat-first-', 'native-')]
    device, serial, start, end, frame, report = CAPTURE.unpack_from(a)
    _, _, reload_start, reload_end, _, _ = CAPTURE.unpack_from(b)
    assert upload['duration_ns'] > 0 and end <= reload_start <= reload_end
    idle_end = RECEIPT.unpack((path/'idle-preload.bin').read_bytes())[9]
    assert idle_end <= device <= min(frame, report) <= max(frame, report) <= start
    events = list(struct.iter_unpack('<4Q', (path/'retire-events.bin').read_bytes()))
    assert len(events) == 1
    ed, es, write, verified = events[0]
    # Legacy lab native_execute records its end before the separate
    # stop-machine native_retire callback. Unlike the native route-owner
    # receipts, the verified retirement follows the measurement interval.
    assert (ed, es) == (device, serial) and reload_end <= write < verified
    # Check exact RXD identity with the original capture reader.
    reader = runpy.run_path(str(handoff/'fine-correction/qualify-native-burst.py'))['read_records']
    raw_report = a[136:184]
    dialog, followup, seq = struct.unpack_from('<BBH',a,184)
    assert "invalid=0 read_errors=0 output_errors=0" in (path/'host-rxd.log').read_text()
    records = reader(path/'host-rxd.bin')
    assert sum(stamp >= device and payload == raw_report and decoded is None for stamp,payload,decoded in records) == 1
    peer = raw_report[12:14] + raw_report[16:20]
    assert sum(stamp >= device and decoded is not None and payload[12] == raw_report[4]%255+1
               and decoded[10:16] == peer and decoded[26:28] == bytes((dialog,followup))
               and struct.unpack_from('<H',decoded,22)[0] == seq for stamp,payload,decoded in records) == 1
    # Verify both timestamp calculations against lifted original firmware.
    phy = struct.unpack_from('<8I', a, 48)
    geometry = expected_geometry(phy[7], handoff.parent/'02200000.bin')
    expected = geometry['expected_image']
    for prefix in ('repeat-first-', 'native-'):
        result_image = struct.unpack('<4i4I2Q',(path/(prefix+'result.bin')).read_bytes())[7]
        assert result_image == expected, (prefix, result_image, geometry)
    geometry['programmed_image'] = upload['mode']
    geometry['image_matches'] = upload['mode']==expected
    geometry['reload_oracle_coefficients'] = verify_reload(path,coefficients,expected)
    geometry['requested_format'] = int((path/'diagnostic-format.txt').read_text()) if (path/'diagnostic-format.txt').is_file() else 9
    rows = struct.iter_unpack('<2Q124I',(path/'snapshots.bin').read_bytes())
    row = next(w for _,_,*w in rows if w[112]>>28 == w[113]>>28 == 15
               and tuple(w[54:62]) == tuple(w[115:123]) == phy)
    gate = row[47]>>8 & 255
    assert gate == 0 and not phy[3] & (1<<22)
    bias = row[42]
    raw = bytearray(raw_report); raw[0] = gate
    exe = temp/'timestamp-oracle'
    sp.run(['clang','--target=riscv32-linux-gnu','-march=rv32imac','-nostdlib','-static','-fuse-ld=lld',
            '-Wl,--section-start=.fwdata=0x02200000',str(handoff/'timestamp-correction-oracle.S'),'-o',str(exe)],cwd=handoff,check=True)
    for result in (first,second):
        oracle_input = bytes(raw[:40])+struct.pack('<11I',0,phy[7]>>24&15,0,0,phy[2]>>8&32767,
                        result['estimate']&65535,phy[4],phy[5]&2047,0,0,bias)
        output = sp.check_output(['qemu-riscv32',str(exe)],input=oracle_input)
        signed_bias = struct.unpack('<i',struct.pack('<I',bias))[0]
        first_tick, second_tick, oracle_bias, _ = struct.unpack('<QQiI',output)
        assert (first_tick, second_tick, oracle_bias) == (result['first'],result['second'],signed_bias)
    keys = ('estimate','first','second','residual','pass_records')
    # First-stage samples are a separate observable from the final search:
    # historical full/full controls change the initial power and convergence
    # on the second pass, despite identical first-stage sample words.
    a_stage, b_stage = (r['pass_records'][0]['stages'][0] for r in (first,second))
    first_stage = dict(words_equal=a_stage['words']==b_stage['words'],
                       control_equal=a_stage['control']==b_stage['control'],
                       gain_equal=first['pass_records'][0]['gain']==second['pass_records'][0]['gain'],
                       initial_power=[r['pass_records'][0]['initial'] for r in (first,second)])
    return dict(geometry=geometry,preload=first,reload=second,identical={k:first[k]==second[k] for k in keys},
                first_stage=first_stage,
                retirement=dict(device=device,serial=serial,write_ns=write,verified_ns=verified))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('capture',type=Path)
    parser.add_argument('handoff',type=Path)
    parser.add_argument('coefficients',type=Path)
    args = parser.parse_args()
    path, handoff = args.capture.resolve(), args.handoff.resolve()
    report = dict(capture=str(path), upload=verify_upload(path,args.coefficients))
    if report['upload']['result'] == report['upload']['mode'] and (path/'repeat-first-capture.bin').exists():
        with tempfile.TemporaryDirectory(prefix='idle-preload-replay-',dir=handoff) as tmp:
            report['same_latch'] = compare(path,handoff,Path(tmp),report['upload'],args.coefficients)
    report['sha256'] = {p.name:hashlib.sha256(p.read_bytes()).hexdigest()
                        for p in sorted(path.glob('*.bin'))}
    print(json.dumps(report,indent=2))


if __name__ == '__main__':
    main()
