"""Image signing (sign_images.py, provenance.py) against a registry double, with a key made here. Needs OpenSSL 3.5."""
import base64
import hashlib
import http.server
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import unittest

import provenance
import sign_images

IMAGE = b'{"schemaVersion":2}'
DIGEST = 'sha256:' + hashlib.sha256(IMAGE).hexdigest()
REF = 'ghcr.io/admrlos/admiral:staging-health'
BUILDER = ('AdmrlOS/admiral', 'ci.yaml', 'refs/heads/staging')


def make_key(algorithm='ML-DSA-87'):
    pem = subprocess.run(['openssl', 'genpkey', '-algorithm', algorithm], check=True, capture_output=True).stdout
    return pem.decode(), subprocess.run(['openssl', 'pkey', '-pubout', '-outform', 'DER'], input=pem, check=True, capture_output=True).stdout[-2592:]


class RegistryDouble(http.server.BaseHTTPRequestHandler):
    def answer(self, code, body=b'', **headers):
        self.send_response(code)
        for k, v in dict(headers, Content_Length=len(body)).items():
            self.send_header(k.replace('_', '-'), str(v))
        self.end_headers()
        self.wfile.write(body)

    def handle_any(self):
        data = self.rfile.read(int(self.headers.get('Content-Length') or 0))
        path, _, query = self.path.partition('?')
        store = self.server.store
        if path == '/token':
            return self.answer(200, b'{"token":"t"}')
        if self.headers['Authorization'] != 'Bearer t':
            return self.answer(401)
        if self.command == 'POST':
            return self.answer(202, Location='/v2/upload/1?state=x')
        if self.command == 'PUT':
            key = query.rpartition('digest=')[2] if path == '/v2/upload/1' else path.rpartition('/')[2]
            store[key] = data
            return self.answer(201)
        key = path.rpartition('/')[2]
        return self.answer(200, store[key]) if key in store else self.answer(404)

    do_GET = do_POST = do_PUT = handle_any

    def log_message(self, *_):
        pass


class SignTests(unittest.TestCase):
    def setUp(self):
        self.pem, self.public = make_key()
        self.server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), RegistryDouble)
        self.server.store = self.store = {DIGEST: IMAGE}
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.env = dict(IMAGES=json.dumps([{'refs': [REF], 'digest': DIGEST}]), IMAGE_SIGNING_KEY=self.pem, IMAGE_SIGNING_KEY_ID='test-1',
                        GITHUB_TOKEN='x', GITHUB_ACTOR='ci', GITHUB_REPOSITORY='AdmrlOS/admiral', GITHUB_REF='refs/heads/staging',
                        GITHUB_SHA='a' * 40, GITHUB_RUN_ID='12', GITHUB_RUN_ATTEMPT='1', GITHUB_EVENT_NAME='push', RUNNER_ENVIRONMENT='self-hosted',
                        GITHUB_WORKFLOW_REF='AdmrlOS/admiral/.github/workflows/ci.yaml@refs/heads/staging')

    def run_main(self, **env):
        base = 'http://127.0.0.1:%d' % self.server.server_port
        sign_images.main(dict(self.env, **env), lambda repo, user, token: sign_images.Registry(repo, user, token, base))

    def stored(self):
        manifest = json.loads(self.store[DIGEST.replace(':', '-') + '.att'])
        for part in [manifest['config'], *manifest['layers']]:
            self.assertEqual(part['size'], len(self.store[part['digest']]))
            self.assertEqual(part['digest'], sign_images.sha256(self.store[part['digest']]))
        return self.store[manifest['layers'][0]['digest']]

    def verify(self, data, name=REF, digest=DIGEST[7:], key=None, builder=BUILDER):
        return provenance.verify(data, lambda kid, msg, sig: kid == 'test-1' and sign_images.mldsa87_valid(key or self.public, msg, sig), (name, digest), *builder)

    def test_a_signed_image_verifies_and_names_its_source(self):
        self.run_main()
        data = self.stored()
        self.assertEqual(self.verify(data), 'a' * 40)
        predicate = json.loads(base64.b64decode(json.loads(data)['payload']))['predicate']
        self.assertEqual(predicate['runDetails']['builder']['id'], 'https://github.com/AdmrlOS/admiral/.github/workflows/ci.yaml@refs/heads/staging')
        self.assertEqual(predicate['buildDefinition']['internalParameters']['github']['runner_environment'], 'self-hosted')
        self.assertNotIn(b'PRIVATE', b''.join(self.store.values()))

    def test_verification_refuses_everything_else(self):
        self.run_main()
        data = self.stored()
        doc = json.loads(data)
        payload = base64.b64decode(doc['payload'])
        changed = json.dumps(dict(doc, payload=base64.b64encode(payload.replace(b'a' * 40, b'b' * 40)).decode())).encode()
        plain = json.dumps(dict(doc, signatures=sign_images.sign(payload, self.pem, 'test-1'))).encode()  # signed without the DSSE encoding
        cases = {
            'another key': (data, dict(key=make_key()[1])), 'another digest': (data, dict(digest='b' * 64)),
            'another image of the repository': (data, dict(name='ghcr.io/admrlos/admiral:staging')),
            'another branch': (data, dict(builder=BUILDER[:2] + ('refs/heads/main',))),
            'another workflow': (data, dict(builder=('AdmrlOS/admiral', 'other.yaml', 'refs/heads/staging'))),
            'a changed statement': (changed, {}), 'no signature': (json.dumps(dict(doc, signatures=[])).encode(), {}), 'not over the DSSE encoding': (plain, {}),
            'garbage': (b'{}', {}), 'a list': (b'[]', {}), 'too large': (b' ' * (provenance.MAX_ENVELOPE + 1), {})}
        for name, (envelope, want) in cases.items():
            with self.subTest(name), self.assertRaises(ValueError):
                self.verify(envelope, **want)

    def test_nothing_is_signed_that_this_run_did_not_push(self):
        bad = {'image not in the registry': dict(IMAGES=json.dumps([{'refs': [REF], 'digest': 'sha256:' + 'b' * 64}])),
               'no digest': dict(IMAGES=json.dumps([{'refs': [REF], 'digest': 'staging'}])), 'no images': dict(IMAGES='[]'),
               'another registry': dict(IMAGES=json.dumps([{'refs': ['evil.io/a/b:c'], 'digest': DIGEST}])),
               'no key': dict(IMAGE_SIGNING_KEY=''), 'an Ed25519 key': dict(IMAGE_SIGNING_KEY=make_key('ED25519')[0]), 'no key id': dict(IMAGE_SIGNING_KEY_ID=''),
               'workflow of another ref': dict(GITHUB_REF='refs/heads/main')}
        for name, env in bad.items():
            with self.subTest(name), self.assertRaises((ValueError, OSError)):
                self.run_main(**env)
        self.assertEqual(set(self.store), {DIGEST})

    def test_dsse_vector(self):
        # The example of the DSSE specification, with our payload type.
        self.assertEqual(provenance.pae(b'hello world'), b'DSSEv1 28 application/vnd.in-toto+json 11 hello world')



if __name__ == '__main__':
    unittest.main()
