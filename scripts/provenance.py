"""Signed build provenance: an in-toto statement with a SLSA v1 predicate in a DSSE envelope.

The signed bytes are the DSSE pre-authentication encoding (pae), which starts with "DSSEv1 " and so can never be taken
for a release manifest or a board or boot statement signed with the same key. Signatures are the tagged list the release
scripts make, [{alg, kid, sig}]; this file neither signs nor calls openssl.

The same file is in every repository that signs: change them together.
"""
import base64
import json
from pathlib import Path
import re

PAYLOAD_TYPE = 'application/vnd.in-toto+json'
STATEMENT_TYPE = 'https://in-toto.io/Statement/v1'
PREDICATE_TYPE = 'https://slsa.dev/provenance/v1'
BUILD_TYPE = 'https://actions.github.io/buildtypes/workflow/v1'
MAX_ENVELOPE = 1 << 20


def workflow_id(repo, workflow, ref):
    return 'https://github.com/%s/.github/workflows/%s@%s' % (repo, workflow, ref)


def statement(subjects, source, env, finished, **internal):
    """The statement bytes. subjects: [(name, sha256 hex)]. source: repo, ref, commit, run_id, run_attempt and workflow (the
    file of the running job) as a release manifest has them. env: the job's variables. finished: RFC 3339 UTC."""
    if not subjects or any(not name or not re.fullmatch('[0-9a-f]{64}', sha) for name, sha in subjects):
        raise ValueError('provenance needs a name and a SHA-256 for every subject')
    if not re.fullmatch('[0-9a-f]{40}', source['commit']):
        raise ValueError('provenance needs the full source commit')
    repository = 'https://github.com/' + source['repo']
    # The workflow the event started; the running job may be in a reusable workflow it calls.
    entry = env.get('GITHUB_WORKFLOW_REF', '').split('@')[0].rsplit('/', 1)[-1] or source['workflow']
    external = {'workflow': {'ref': source['ref'], 'repository': repository, 'path': '.github/workflows/' + entry}}
    if env.get('GITHUB_EVENT_NAME') == 'workflow_dispatch' and env.get('GITHUB_EVENT_PATH'):
        external['inputs'] = json.loads(Path(env['GITHUB_EVENT_PATH']).read_text()).get('inputs') or {}
    github = {'event_name': env.get('GITHUB_EVENT_NAME', ''), 'runner_environment': env.get('RUNNER_ENVIRONMENT', '')}
    return json.dumps({
        '_type': STATEMENT_TYPE,
        'subject': [{'name': name, 'digest': {'sha256': sha}} for name, sha in subjects],
        'predicateType': PREDICATE_TYPE,
        'predicate': {
            'buildDefinition': {
                'buildType': BUILD_TYPE,
                'externalParameters': external,
                'internalParameters': {'github': github, **internal},
                'resolvedDependencies': [{'uri': 'git+%s@%s' % (repository, source['ref']), 'digest': {'gitCommit': source['commit']}}],
            },
            'runDetails': {
                'builder': {'id': workflow_id(source['repo'], source['workflow'], source['ref'])},
                'metadata': {'invocationId': '%s/actions/runs/%s/attempts/%s' % (repository, source['run_id'], source['run_attempt']),
                             'finishedOn': finished},
            },
        },
    }, sort_keys=True, separators=(',', ':')).encode()


def pae(payload):
    """The bytes a DSSE signature covers."""
    return b'DSSEv1 %d %s %d ' % (len(PAYLOAD_TYPE), PAYLOAD_TYPE.encode(), len(payload)) + payload


def envelope(payload, signatures):
    """The DSSE envelope. signatures: [{alg, kid, sig}] over pae(payload)."""
    return json.dumps({'payloadType': PAYLOAD_TYPE, 'payload': base64.b64encode(payload).decode(),
                       'signatures': [{'keyid': s['kid'], 'alg': s['alg'], 'sig': s['sig']} for s in signatures]},
                      separators=(',', ':')).encode() + b'\n'


def verify(data, valid, subject, repo, workflow, ref):
    """The source commit, or ValueError. valid(kid, message, signature) is True for a signature of a trusted key. subject: the (name, sha256 hex) the
    statement must name; repo, workflow and ref: the only builder accepted for it."""
    if len(data) > MAX_ENVELOPE:
        raise ValueError('the envelope is too large')
    try:
        doc = json.loads(data)
        payload = base64.b64decode(doc['payload'], validate=True)
        signatures = [(s['keyid'], base64.b64decode(s['sig'], validate=True)) for s in doc['signatures'][:16]]
        payload_type = doc['payloadType']
    except (ValueError, KeyError, TypeError):
        raise ValueError('not a DSSE envelope') from None
    message = pae(payload)
    if payload_type != PAYLOAD_TYPE or not any(valid(kid, message, sig) for kid, sig in signatures):
        raise ValueError('no valid signature of a trusted key')
    try:
        st = json.loads(payload)
        types = (st['_type'], st['predicateType'], st['predicate']['buildDefinition']['buildType'])
        subjects = [(s['name'], s['digest']['sha256']) for s in st['subject']]
        builder = st['predicate']['runDetails']['builder']['id']
        source = st['predicate']['buildDefinition']['resolvedDependencies'][0]
        origin, commit = source['uri'], source['digest']['gitCommit']
    except (ValueError, KeyError, TypeError, IndexError):
        raise ValueError('not a SLSA v1 provenance statement') from None
    if types != (STATEMENT_TYPE, PREDICATE_TYPE, BUILD_TYPE):
        raise ValueError('not a SLSA v1 provenance statement')
    if subject not in subjects:
        raise ValueError('the statement is about something else: ' + ', '.join('%s %s' % s for s in subjects))
    if builder != workflow_id(repo, workflow, ref) or origin != 'git+https://github.com/%s@%s' % (repo, ref):
        raise ValueError('built by %s from %s' % (builder, origin))
    return commit
