"""Command line; no certificate bodies or arbitrary signed strings in reports."""
import argparse
import json
import sys
import time
from . import __version__
from .engine import analyze, RULES
from .model import InputError, load, parse_inventory, parse_policy

def render(findings, fmt):
    if fmt == 'json':
        return json.dumps({'schema_version': 1, 'passed': not findings, 'findings': findings}, indent=2)
    if fmt == 'sarif':
        return json.dumps({'version':'2.1.0', '$schema':'https://json.schemastore.org/sarif-2.1.0.json', 'runs':[{'tool':{'driver':{'name':'SSH CertFence','version':__version__,'rules':[{'id':k,'shortDescription':{'text':v}} for k,v in RULES.items()]}},'results':[{'ruleId':f['rule'],'level':'error','message':{'text':f['message']},'properties':{'identity':f['identity'],'context':f['context']}} for f in findings]}]}, indent=2)
    return '\n'.join([f'SSH CertFence: {"BLOCK" if findings else "PASS"} ({len(findings)} findings)', *(f"{f['rule']} [{f['context']}/{f['identity']}] {f['message']}" for f in findings)])

def main(argv=None):
    parser = argparse.ArgumentParser(prog='ssh-cert-fence')
    parser.add_argument('--version', action='version', version=f'SSH CertFence {__version__}')
    sub = parser.add_subparsers(dest='mode', required=True)
    for mode in ('audit','compare'):
        p = sub.add_parser(mode)
        p.add_argument('--policy', required=True)
        p.add_argument('--candidate', required=True)
        if mode == 'compare':
            p.add_argument('--baseline', required=True)
        p.add_argument('--at', type=int, help='UTC Unix seconds; defaults to current system clock')
        p.add_argument('--format', choices=('text','json','sarif'), default='text')
    args = parser.parse_args(argv)
    try:
        policy = parse_policy(load(args.policy))
        current = parse_inventory(load(args.candidate))
        baseline = parse_inventory(load(args.baseline)) if args.mode == 'compare' else None
        result = analyze(policy, current, int(time.time()) if args.at is None else args.at, baseline)
    except InputError:
        print('SSH CertFence: invalid or unsupported input', file=sys.stderr)
        return 2
    print(render(result, args.format))
    return int(bool(result))
