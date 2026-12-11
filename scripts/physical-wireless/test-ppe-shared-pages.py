#!/usr/bin/env python3
"""Exercise the actual Linux shared-page DMA helper with injected map failures."""
import argparse
from pathlib import Path
import re
import subprocess

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('output', type=Path)
args = parser.parse_args()
args.output.mkdir(parents=True, exist_ok=False)
root = Path(__file__).resolve().parents[2]
source = (root / 'kernel/probe/probe_helper.c').read_text()
fixture = (root / 'scripts/reference/ppe-shared-pages-fixture.c').read_text()
functions = []
for name in ('wireless_redox_rx_page_map_shared', 'wireless_redox_rx_page_unmap_shared'):
    functions.append(re.search(r'^(?:int|void) ' + name + r'\([^;]*?\{.*?^\}', source, re.M | re.S)[0])
for name in ('REDOX_RX_BYTES', 'REDOX_RX_HEADROOM'):
    functions.insert(0, re.search(r'^#define ' + name + r' .*$', source, re.M)[0])
path = args.output / 'fixture.c'
path.write_text(fixture.replace('/* IMPLEMENTATION */', '\n\n'.join(functions)))
obj = args.output / 'fixture.o'
exe = args.output / 'fixture'
subprocess.run(['sccache', 'gcc', '-std=gnu11', '-O2', '-Wall', '-Wextra', '-Werror', '-c', str(path), '-o', str(obj)], check=True)
subprocess.run(['gcc', str(obj), '-o', str(exe)], check=True)
subprocess.run([str(exe)], check=True)
