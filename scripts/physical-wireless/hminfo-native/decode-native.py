"""Decode exact raw MCU packets from the native test-only boot log."""
import ast
import hashlib
from pathlib import Path
import re
import struct
import sys

names=("control","global","station-0","station-1","station-2","airtime","interference","throughput")
root=Path(sys.argv[1])
lines=(root/"physical-bind.log").read_text().splitlines()
batches=[]
current=[]
for line in lines:
    if "HMINFO_PROBE_ERROR" in line:
        raise SystemExit(line)
    match=re.search(r"HMINFO_PROBE index=(\d+) seq=(\d+) origin=(.+) ticket=(.+) data_len=(\d+)$",line)
    if match:
        index,seq,origin,ticket,length=match.groups()
        index,seq,length=map(int,(index,seq,length))
        assert index==len(current) and 1<=seq<=15
        assert seq not in {p["seq"] for p in current}
        serial_match=re.search(r"serial: (\d+)",origin)
        ring_match=re.search(r"ring: (RxMcu|RxData)",origin)
        assert serial_match and ring_match,origin
        serial=int(serial_match[1])
        assert not current or serial>current[-1]["serial"],origin
        current.append(dict(index=index,seq=seq,length=length,origin=origin,ticket=ticket,serial=serial,ring=ring_match[1],chunks=[]))
    match=re.search(r"HMINFO_RAW index=(\d+) chunk=(\d+) (\[.*\])$",line)
    if match:
        index,chunk,raw=match.groups()
        assert current and int(index)==current[-1]["index"] and int(chunk)==len(current[-1]["chunks"])
        packet=bytes(ast.literal_eval(raw))
        assert 0<len(packet)<=32
        current[-1]["chunks"].append(packet)
    if "HMINFO_PROBE_COMPLETE" in line:
        assert len(current)==8
        batches.append(current)
        current=[]
assert not current and len(batches)==2, f"expected two complete independent binds: {len(batches)}"
for i,batch in enumerate(batches):
    out=root/f"bind-{i}"
    out.mkdir(exist_ok=True)
    for probe in batch:
        packet=b"".join(probe["chunks"])
        seq=probe["seq"]
        n=probe["length"]
        assert len(packet)==380 and struct.unpack_from("<H",packet)[0]==380
        assert struct.unpack_from("<H",packet,32)[0]==348
        assert packet[36]==7 and packet[37]==seq and packet[38]&6==2
        assert packet[48:56]==b"\x02\x00\x4c\x01\x00\x00\x01\x03"
        assert struct.unpack_from("<H",packet,56)[0]==n and n<=320
        name=names[probe["index"]]
        (out/f"{name}.bin").write_bytes(struct.pack("<I",len(packet))+packet)
        (out/f"{name}.seq").write_text(f"{seq}\n")
        print(f"bind={i} name={name} seq={seq} serial={probe['serial']} ring={probe['ring']} length={n} sha256={hashlib.sha256(packet).hexdigest()}")
        print(probe["origin"],probe["ticket"])
        print(repr(packet[60:60+n]))
