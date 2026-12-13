import struct
import unittest
from analyze import Record, parse, correlate, PROBES

def exchange(n, sel, seq):
    tx=bytearray(384);tx[34]=14;tx[39]=seq;tx[43]=6
    text=PROBES[sel]+b"\0"
    struct.pack_into("<H",tx,60,len(text));tx[64:64+len(text)]=text
    rx=bytearray(380);rx[36:39]=bytes((7,seq,2))
    return [Record(n,2,seq,bytes(tx)),Record(n+1,0,0,bytes(rx)),Record(n+2,1,seq,bytes(rx))]

def encode(records):
    return b"".join(struct.pack("<IQIIII",24+len(r.packet),r.ns,r.kind,r.seq,len(r.packet),0)+r.packet for r in records)

class Tests(unittest.TestCase):
    def test_roundtrip_wrap(self):
        r=exchange(100,0,15)+exchange(200,7,1)
        self.assertEqual(list(parse(encode(r))),r)
        self.assertEqual([x["seq"] for x in correlate(r,[0,7])],[15,1])
    def test_duplicate_ingress(self):
        r=exchange(100,0,15)
        with self.assertRaises(ValueError): correlate(r+[r[1]],[0])
    def test_preexisting_reply(self):
        r=exchange(100,0,15)
        r[1]=Record(99,0,0,r[1].packet)
        with self.assertRaises(ValueError): correlate(r,[0])
    def test_parser_mismatch(self):
        r=exchange(100,0,15)
        r[2]=Record(102,1,15,r[2].packet[:-1]+b"x")
        with self.assertRaises(ValueError): correlate(r,[0])
    def test_wrong_request(self):
        with self.assertRaises(ValueError): correlate(exchange(100,0,15),[1])
    def test_truncation(self):
        with self.assertRaises(ValueError): list(parse(encode(exchange(100,0,15))[:-1]))

if __name__=="__main__": unittest.main()
