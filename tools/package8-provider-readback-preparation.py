"""Prepare, never execute, a limited metadata-only readback.

No command-line entry point. A future transfer/execution requires separate
review and approval. Historical readers and evidence remain unchanged.
"""
import ast
import hashlib
from pathlib import Path
import types

READER_SHA = '39c25856c7988cc54242ccaef2f582a3327e6e9877578d27ee4864f468e5adfd'
NATIVE_SHA = '9a2759db499159bce7941106c0c4ec91514867e65dc551ee34716ffa727d9bcc'
PROVIDER_SHA = '2fbab074c7854e897da6cea6cf1981221e6dc4d99560fa4a21cbe3ed0291c88d'
PREFIX = 'readonly-provider-effective-313a3db-'
STATUS = 'DISABLED_TARGET_PROVIDER_METADATA_ONLY'


def require(ok):
    if not ok: raise ValueError('PROVIDER_PREPARATION_PIN')


def definitions(path, sha):
    raw = path.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == sha)
    module = types.ModuleType(path.name); module.__file__ = str(path)
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    return module, raw


def prepare(reader):
    """Return (execute, arguments) without invoking claim, CLI or HTTP.

The caller supplies the pinned reader's existing file loader. Only private
definition namespaces change; original reader globals and files do not.
"""
    raw = Path(reader.__file__).read_bytes()
    require(hashlib.sha256(raw).hexdigest() == READER_SHA)
    here = Path(__file__).resolve().parent
    native, native_raw = definitions(here/'package8-native-provenance-readback.py', NATIVE_SHA)
    provider, _ = definitions(here/'package8-provider-metadata-verifier.py', PROVIDER_SHA)
    private = types.ModuleType('private_provider_reader')
    private.__dict__.update(reader.__dict__)
    args = native.configure(private)
    base, flow, _, _, _ = args
    flow.SAFE_REASONS |= provider.SAFE_REASONS
    original_collect = base.CloudIO.collect
    def classified_collect(io):
        try:
            return original_collect(io)
        except ValueError as error:
            # The hash-pinned native collector's only revision parser call is
            # the full latestReadyRevision used to fetch that exact resource.
            if error.args == ('REVISION_RESOURCE',):
                raise ValueError('PROVIDER_REVISION_READY') from None
            raise
    base.CloudIO.collect = classified_collect
    flow.plan.verify_complete = native.classified_verifier(
        provider.prepare(flow.plan, native_raw), flow.SAFE_REASONS)
    private.PREFIX = PREFIX
    private._provider_error_type = provider.ProviderValidationError
    private._provider_stages = provider.TRACE_STAGES
    tree = ast.parse(raw)
    nodes = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'execute']
    require(len(nodes) == 1)
    source = ast.get_source_segment(raw.decode('utf-8'), nodes[0])
    require(source.count('READONLY_CHAIN_VERIFIED') == 2)
    source = source.replace('READONLY_CHAIN_VERIFIED', STATUS)
    old = 'protectedInventoryRechecked=False,operation=OP)'
    require(source.count(old) == 1)
    source = source.replace(old, 'protectedInventoryRechecked=False,operation=OP,\n'
        '                      independentImageAttestationVerified=False,\n'
        '                      buildExportedOutputImageVerified=False,\n'
        '                      signedAttestationVerified=False,releaseReady=False,\n'
        '                      package8Complete=False,deploymentChainVerified=False)')
    old = "record['reason']=reason if reason in allowed else 'UNCLASSIFIED'"
    require(source.count(old) == 1)
    source = source.replace(old, old+"\n        if type(error) is _provider_error_type and error.provider_stage in _provider_stages:\n"
        "            record['validatorStage']=error.provider_stage")
    exec(compile(source, 'private_provider_metadata_execute', 'exec'), private.__dict__)
    return private.execute, args
