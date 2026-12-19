#!/usr/bin/env python3
"""Official release digest verification and safe extraction for the remote bouncer."""
import json
import pathlib
import re
import sys
import tarfile


def digest(args):
    path, asset = args
    items=[x for x in json.load(open(path))['assets'] if x['name']==asset]
    if len(items)!=1 or not re.fullmatch('sha256:[0-9a-f]{64}',items[0].get('digest') or ''): sys.exit(1)
    print(items[0]['digest'].split(':')[1])


def unpack(args):
    archive, destination = args
    wanted=['crowdsec-firewall-bouncer','config/crowdsec-firewall-bouncer.yaml']
    with tarfile.open(archive) as tar:
     for suffix in wanted:
      member=tar.getmember('crowdsec-firewall-bouncer-v0.0.36/'+suffix)
      if not member.isfile() or member.size>100*1024*1024: sys.exit(1)
      path=pathlib.Path(destination)/pathlib.Path(suffix).name
      path.write_bytes(tar.extractfile(member).read())


def main(argv):
    action, *args = argv
    if action == 'digest':
        digest(args)
    elif action == 'unpack':
        unpack(args)
    else:
        raise SystemExit(2)


if __name__ == '__main__':
    main(sys.argv[1:])
