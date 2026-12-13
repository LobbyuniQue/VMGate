"""Cold-load and query the actual bundled IP database in a fresh Windows runtime.
Run with the unpacked distribution's runtime/python.exe -B, once per process.
"""
import ctypes as c
from ctypes import wintypes as w
import ipaddress
import json
from pathlib import Path
import random
import sys
import time

class Counters(c.Structure):
    _fields_ = [('cb',w.DWORD),('faults',w.DWORD)] + [(n,c.c_size_t) for n in
                'peak working maxpaged paged maxnonpaged nonpaged usage maxusage private'.split()]

def memory():
    info=Counters()
    info.cb=c.sizeof(info)
    proc=c.WinDLL('kernel32').GetCurrentProcess
    proc.restype=w.HANDLE
    query=c.WinDLL('psapi').GetProcessMemoryInfo
    query.argtypes=(w.HANDLE,c.POINTER(Counters),w.DWORD)
    if not query(proc(),c.byref(info),info.cb):
        raise OSError('Unable to measure process')
    return {k:getattr(info,k) for k in ('working','peak','private')}

def main():
    root=Path(sys.executable).resolve().parents[1]
    if not (root/'app'/'core.py').is_file():
        raise SystemExit("Use the release's embedded runtime")
    import core
    assert Path(core.__file__).resolve()==root/'app'/'core.py'
    datafile=root/'app'/'data'/'country.vmg'
    if not datafile.is_file():
        datafile=datafile.with_suffix('.csv')
    baseline=memory()
    timer=time.perf_counter()
    cpu=time.process_time()
    ranges=core.Countries(datafile)
    duration=time.perf_counter()-timer
    cpu=time.process_time()-cpu
    loaded=memory()
    rng=random.Random(131)
    addresses=[(ipaddress.IPv4Address(rng.getrandbits(32)) if i%2 else
                ipaddress.IPv6Address((0x2<<124)|rng.getrandbits(124))) for i in range(30000)]
    query=time.perf_counter()
    countries=''.join(ranges.lookup(addr) for addr in addresses)
    query=time.perf_counter()-query
    import hashlib
    print(json.dumps(dict(version=sys.version.split()[0], file=datafile.name, bytes=datafile.stat().st_size,
        before=baseline, after=loaded, privateDelta=loaded['private']-baseline['private'],
        elapsed=round(duration,5), cpu=round(cpu,5), queries=len(addresses), querySec=round(query,5),
        digest=hashlib.sha256(countries.encode('ascii')).hexdigest())))
if __name__=='__main__':
    main()
