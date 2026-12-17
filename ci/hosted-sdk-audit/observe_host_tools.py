# SPDX-License-Identifier: Apache-2.0 WITH LLVM-exception
"""Passive stock GitHub runner tool identities. This never approves a pin."""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess as sp
import sys

TOOLS=('curl','docker','dpkg-query','findmnt','git','gpg','python3','readelf','rpm','rpmkeys','rpm2cpio')
PATTERN=re.compile(r'[a-z0-9+.-]+(?::amd64)?')
VERSION=re.compile(r'[a-zA-Z0-9+.:~\-]+')
ENV={'PATH':'/usr/bin:/bin','LC_ALL':'C'}

def dpkg(*args):
    r=sp.run(['/usr/bin/dpkg-query',*args],env=ENV,text=True,stdout=sp.PIPE,stderr=sp.DEVNULL,timeout=10)
    return r.stdout.strip() if r.returncode==0 else ''

def record_tool(name):
    p=Path('/usr/bin')/name
    if not p.is_file():
        return {'state':'missing'}
    p=p.resolve(strict=True)
    s=p.stat()
    if not p.is_relative_to('/usr/bin') or s.st_uid!=0 or stat.S_IMODE(s.st_mode)&0o6022 or not os.access(p,os.X_OK):
        return {'state':'not-stock-mode'}
    package=dpkg('-S',str(p)).partition(': ')[0]
    sha=hashlib.sha256()
    with p.open('rb') as f:
        while chunk:=f.read(1024*1024): sha.update(chunk)
    v=dpkg('-W','-f=${Version}',package) if PATTERN.fullmatch(package) else ''
    return {'state':'observed-only','sha256':sha.hexdigest(),
            'package':package if PATTERN.fullmatch(package) else '',
            'version':v if VERSION.fullmatch(v) else ''}

def report(image,revision):
    if not re.fullmatch(r'ubuntu24@[0-9.]+',image) or not re.fullmatch(r'[0-9a-f]{40}',revision) or os.geteuid()==0:
        raise ValueError('refused runner/revision outside observation scope')
    return {'status':'UNQUALIFIED-OBSERVATION-ONLY','runner_image':image,'revision':revision,
            'maintainer_approved':False,'guest_executed':False,
            'tools':{name:record_tool(name) for name in TOOLS}}

if __name__=='__main__':
    print(json.dumps(report(*sys.argv[1:]),sort_keys=True))
