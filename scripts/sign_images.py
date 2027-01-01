#!/usr/bin/env python3
"""Signs the images a CI run pushed (the sign job of .github/workflows/ci.yaml).

For each image it makes the provenance statement of this run (provenance.py), signs it with the ML-DSA-87 key of the
image-signing environment and stores the envelope in the registry under the tag sha256-<digest>.att, where cosign keeps
attestations too. The statement names the image's digest, so its signature is the signature of the image.

    IMAGES                JSON [{"refs": ["ghcr.io/owner/name:tag"], "digest": "sha256:..."}]
    IMAGE_SIGNING_KEY     ML-DSA-87 private key, PEM; it reaches openssl on standard input only
    IMAGE_SIGNING_KEY_ID  the key's id where the signatures are checked
    GITHUB_TOKEN, GITHUB_ACTOR and the GITHUB_* variables of the job

Needs OpenSSL 3.5.
"""
import base64
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import urllib.parse
import urllib.request

import provenance

REF = re.compile(r'(ghcr\.io)/([a-z0-9._/-]+):([A-Za-z0-9_][A-Za-z0-9._-]{0,127})')
MLDSA87_SPKI_PREFIX = bytes.fromhex('30820a32300b0609608648016503040313' '03820a2100')
OCI_MANIFEST = 'application/vnd.oci.image.manifest.v1+json'
ACCEPT = ', '.join(('application/vnd.oci.image.index.v1+json', OCI_MANIFEST, 'application/vnd.docker.distribution.manifest.list.v2+json',
                    'application/vnd.docker.distribution.manifest.v2+json'))


def sha256(data):
    return 'sha256:' + hashlib.sha256(data).hexdigest()


def mldsa87_valid(public, message, signature):
    """True when signature is the ML-DSA-87 signature of message under the raw public key. Needs OpenSSL 3.5."""
    if len(public) != 2592 or len(signature) != 4627:
        return False
    with tempfile.TemporaryDirectory() as work:
        key, msg, sig = (Path(work) / name for name in ('key', 'msg', 'sig'))
        key.write_bytes(MLDSA87_SPKI_PREFIX + public)
        msg.write_bytes(message)
        sig.write_bytes(signature)
        return subprocess.run(['openssl', 'pkeyutl', '-verify', '-rawin', '-pubin', '-keyform', 'DER', '-inkey', str(key), '-in', str(msg),
                               '-sigfile', str(sig)], capture_output=True, timeout=30).returncode == 0


def sign(message, pem, kid):
    """The tagged list with one ML-DSA-87 signature, checked against the key's public half."""
    if 'PRIVATE KEY' not in pem or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}', kid):
        raise ValueError('IMAGE_SIGNING_KEY (PEM) and IMAGE_SIGNING_KEY_ID are required')
    key = pem.strip().encode() + b'\n'
    with tempfile.NamedTemporaryFile() as msg:
        msg.write(message)
        msg.flush()
        sig = subprocess.run(['openssl', 'pkeyutl', '-sign', '-rawin', '-inkey', '/dev/stdin', '-in', msg.name], input=key, check=True,
                             stdout=subprocess.PIPE).stdout
    der = subprocess.run(['openssl', 'pkey', '-pubout', '-outform', 'DER'], input=key, check=True, stdout=subprocess.PIPE).stdout
    if not der.startswith(MLDSA87_SPKI_PREFIX) or not mldsa87_valid(der[len(MLDSA87_SPKI_PREFIX):], message, sig):
        raise ValueError('the image signing key is not an ML-DSA-87 key')
    return [{'alg': 'ML-DSA-87', 'kid': kid, 'sig': base64.b64encode(sig).decode()}]


class Registry:
    def __init__(self, repo, user, token, base='https://ghcr.io'):
        self.base, self.repo = base, repo
        basic = base64.b64encode((user + ':' + token).encode()).decode()
        url = '%s/token?service=ghcr.io&scope=repository:%s:pull,push' % (base, repo)
        self.auth = 'Bearer ' + json.loads(self.request('GET', url, auth='Basic ' + basic)[1])['token']

    def request(self, method, url, data=None, auth=None, **headers):
        req = urllib.request.Request(urllib.parse.urljoin(self.base, url), data=data, method=method,
                                     headers={k.replace('_', '-'): v for k, v in headers.items()})
        # Not sent on to the host a registry redirects to.
        req.add_unredirected_header('Authorization', auth or self.auth)
        with urllib.request.urlopen(req, timeout=60) as response:
            return response.headers, response.read()

    def manifest(self, digest):
        data = self.request('GET', '/v2/%s/manifests/%s' % (self.repo, digest), Accept=ACCEPT)[1]
        if sha256(data) != digest:
            raise ValueError('the registry does not hold ' + digest)
        return data

    def push_blob(self, data):
        headers, _ = self.request('POST', '/v2/%s/blobs/uploads/' % self.repo, b'')
        where = headers['Location']
        self.request('PUT', where + ('&' if '?' in where else '?') + 'digest=' + sha256(data), data, Content_Type='application/octet-stream')
        return {'digest': sha256(data), 'size': len(data)}

    def attach(self, digest, envelope):
        """Stores the envelope as the attestation of the image with this digest."""
        layer = dict(self.push_blob(envelope), mediaType='application/vnd.dsse.envelope.v1+json',
                     annotations={'dev.cosignproject.cosign/signature': '', 'predicateType': provenance.PREDICATE_TYPE})
        config = json.dumps({'architecture': '', 'os': '', 'config': {}, 'rootfs': {'type': 'layers', 'diff_ids': [layer['digest']]}}).encode()
        manifest = json.dumps({'schemaVersion': 2, 'mediaType': OCI_MANIFEST, 'layers': [layer],
                               'config': dict(self.push_blob(config), mediaType='application/vnd.oci.image.config.v1+json')}).encode()
        self.request('PUT', '/v2/%s/manifests/%s.att' % (self.repo, digest.replace(':', '-')), manifest, Content_Type=OCI_MANIFEST)


def source_of(env):
    workflow, _, ref = env['GITHUB_WORKFLOW_REF'].partition('@')
    if not workflow.startswith(env['GITHUB_REPOSITORY'] + '/.github/workflows/') or ref != env['GITHUB_REF']:
        raise ValueError('the workflow is not one of this repository and ref')
    return {'repo': env['GITHUB_REPOSITORY'], 'ref': ref, 'commit': env['GITHUB_SHA'], 'run_id': env['GITHUB_RUN_ID'],
            'run_attempt': env['GITHUB_RUN_ATTEMPT'], 'workflow': workflow.rsplit('/', 1)[-1]}


def main(env=os.environ, registry=Registry):
    images = json.loads(env['IMAGES'])
    if not images:
        raise ValueError('no images to sign')
    source = source_of(env)
    now = datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')
    for image in images:
        refs = [REF.fullmatch(ref) for ref in image['refs']]
        if not refs or not all(refs) or len({m[2] for m in refs}) != 1 or not re.fullmatch('sha256:[0-9a-f]{64}', image['digest']):
            raise ValueError('not an image of one repository: %s' % image)
        target = registry(refs[0][2], env['GITHUB_ACTOR'], env['GITHUB_TOKEN'])
        target.manifest(image['digest'])
        payload = provenance.statement([(ref, image['digest'][7:]) for ref in image['refs']], source, env, now)
        target.attach(image['digest'], provenance.envelope(payload, sign(provenance.pae(payload), env['IMAGE_SIGNING_KEY'], env['IMAGE_SIGNING_KEY_ID'])))
        print('signed %s@%s' % (image['refs'][0], image['digest']))


if __name__ == '__main__':
    main()
