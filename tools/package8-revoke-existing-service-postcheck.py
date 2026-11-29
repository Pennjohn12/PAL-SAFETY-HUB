"""Pure existing-service correction; exact prior creation identity, no IO authority."""
import ast
import hashlib
from pathlib import Path

SDK_SHA='312a014e7ac7ff33334ce7f2343be58bf6af36df7cfe934c72341b78e5a23d2c'
OLD="start <= legacy.stamp(run.get('createTime')) <= legacy.stamp(run.get('updateTime')) <= end"


def require(ok,reason):
    if not ok: raise ValueError(reason)


def prepare(contract,integration,prior_run):
    require(type(prior_run) is dict and hashlib.sha256(integration.flow.plan.canonical(prior_run)+b'\n').hexdigest()
            ==contract.RUN_PIN,'EXISTING_SERVICE_PRIOR_PIN')
    service='projects/pal-safety-hub-staging/locations/us-central1/services/revokeemployeelinkv1'
    require(integration.flow.plan.resource(prior_run.get('name'),'services')==service,'EXISTING_SERVICE_IDENTITY')
    created=prior_run.get('createTime')
    require(type(created) is str and created,'EXISTING_SERVICE_CREATION')
    checker=contract.postcheck(integration)
    path=Path(contract.__file__).with_name('package8-sdk14-update-postcheck.py')
    raw=path.read_bytes()
    require(hashlib.sha256(raw).hexdigest()==SDK_SHA,'EXISTING_SERVICE_SOURCE_PIN')
    text=raw.decode('utf-8')
    require(text.count(OLD)==1 and text.count("before.get('state') == 'FAILED'")==1,'EXISTING_SERVICE_SOURCE_SHAPE')
    replacement="run.get('createTime') == "+repr(created)+" and legacy.stamp(run.get('createTime')) < start <= legacy.stamp(run.get('updateTime')) <= end"
    transformed=text.replace("before.get('state') == 'FAILED'","before.get('state') == 'ACTIVE'").replace(OLD,replacement)
    # Reuse the reviewed outer ACTIVE/native-results corrections. Only replace
    # its exact source transformation, never observed API values or other checks.
    source=Path(contract.__file__).with_name('package8-next-disabled-postcheck.py').read_bytes()
    require(hashlib.sha256(source).hexdigest()=='357eb6210e428e8bc85bc7ea2da03d2a60d2200f2810fe91f3cb2bba3023561f','EXISTING_OUTER_PIN')
    # checker.verify already contains the reviewed AST changes; reproduce its
    # function from that original source with those identical two changes.
    tree=ast.parse(source); node=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='verify')
    states=[n for n in ast.walk(node) if isinstance(n,ast.Compare) and ast.unparse(n)=="prior.get('state') in ('FAILED', 'UNKNOWN')"]
    schemas=[n for n in ast.walk(node) if isinstance(n,ast.Expr) and isinstance(n.value,ast.Call)
             and isinstance(n.value.func,ast.Name) and n.value.func.id=='require' and len(n.value.args)==2
             and isinstance(n.value.args[1],ast.Constant) and n.value.args[1].value=='NEXT_NATIVE_RESULTS_SCHEMA']
    swaps=[n for n in ast.walk(node) if isinstance(n,ast.Call) and ast.unparse(n)=="text.replace(old, \"before.get('state') == \" + repr(prior['state']))"]
    require(len(states)==len(schemas)==len(swaps)==1,'EXISTING_OUTER_SHAPE')
    states[0].ops=[ast.Eq()]; states[0].comparators=[ast.Constant('ACTIVE')]
    schemas[0].value=ast.Call(func=ast.Name(id='native_results',ctx=ast.Load()),args=[ast.Name(id='results',ctx=ast.Load())],keywords=[])
    class Replace(ast.NodeTransformer):
        def visit_Call(self,n):
            if n is swaps[0]: return ast.Constant(transformed)
            return self.generic_visit(n)
    node=Replace().visit(node)
    exec(compile(ast.fix_missing_locations(ast.Module(body=[node],type_ignores=[])),str(path),'exec'),checker.__dict__)
    return checker
