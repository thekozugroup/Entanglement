from pathlib import Path
import argparse, subprocess, json, hashlib
from cryptography.hazmat.primitives.serialization import load_pem_public_key, Encoding, PublicFormat
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
ap=argparse.ArgumentParser()
ap.add_argument('historical',type=Path)
ap.add_argument('current',type=Path)
ap.add_argument('output',type=Path)
a=ap.parse_args()
R=Path('/workspace/Entanglement')
h=lambda data:hashlib.sha256(data).hexdigest()
b3='/tmp/entanglement-release-check.zM5PAQ/usr/bin/b3sum'
rows=[]
for candidate,alias in [('58e8db17',a.historical),('e618d002',a.current)]:
 d=R/f'docs/testing/production-review/evidence/candidate-{candidate}/independent-transition'
 receipt=json.loads((d/'receipt.json').read_bytes()); assert receipt['source_commit'].startswith(candidate)
 challenge=(d/'challenge').read_bytes(); assert h(challenge)==receipt['evidence_sha256']['challenge']
 for key,sig,path in [('public','challenge.sig',d/'public'),('new-public.pem','new-signature',alias)]:
  buf=path.read_bytes(); s=(d/sig).read_bytes()
  assert h(buf)==receipt['evidence_sha256'][key] and h(s)==receipt['evidence_sha256'][sig]
  assert buf.startswith(b'-----BEGIN PUBLIC KEY-----') and buf.count(b'-----BEGIN ')==1
  pub=load_pem_public_key(buf); assert isinstance(pub,Ed25519PublicKey)
  raw=pub.public_bytes(Encoding.Raw,PublicFormat.Raw)
  fp=subprocess.check_output([b3],input=raw).decode().split()[0][:32]
  assert fp in (d/'transition.log').read_text()
  pub.verify(s,challenge)
  rejected=[]
  for other in [bytes([challenge[0]^1])+challenge[1:], challenge+b'\0']:
   try: pub.verify(s,other)
   except InvalidSignature: rejected.append(True)
  assert len(rejected)==2
  rows.append(dict(source_commit=receipt['source_commit'],source_id=receipt['source_id'],receipt_sha256=h((d/'receipt.json').read_bytes()),key=key,spki_sha256=h(buf),blake3_16_fingerprint=fp,challenge_sha256=h(challenge),signature_sha256=h(s),verified=True,two_altered_challenges_rejected=True))
assert rows[0]['blake3_16_fingerprint']==rows[2]['blake3_16_fingerprint']
assert len({rows[i]['blake3_16_fingerprint'] for i in (0,1,3)})==3
a.output.write_text(json.dumps({'reviewer':'independent QA (/root/independent_qa)','checks':rows},indent=2)+'\n')
