import argparse
import json
import sys
from . import Checker, validate_envelope, validate_meta


def main() -> int:
    parser = argparse.ArgumentParser(description='Check unsigned exchange requests offline', allow_abbrev=False)
    parser.add_argument('--json', action='store_true')
    parser.add_argument('--meta', required=True)
    parser.add_argument('files', nargs='+')
    args = parser.parse_args()
    try:
        def read(path):
            with open(path, encoding='utf-8') as stream:
                return json.load(stream, parse_constant=lambda value: (_ for _ in ()).throw(ValueError('invalid JSON constant: ' + value)))
        meta = read(args.meta)
        validate_meta(meta)
        inputs = []
        for path in args.files:
            data = read(path)
            validate_envelope(data)
            inputs.append((path, data))
    except (OSError, ValueError, UnicodeError, RecursionError) as exc:
        print(f'input error: {exc}', file=sys.stderr)
        return 2
    files = []
    summary = {'files': len(inputs), 'requests': 0, 'ok': 0, 'fail': 0, 'errors': 0, 'infos': 0}
    for path, data in inputs:
        checker = Checker(meta, data)
        results = [checker.check(req) for req in data['requests']]
        files.append({'file': path, 'requests': results})
        for result in results:
            summary['requests'] += 1
            summary[result['verdict']] += 1
            for finding in result['findings']:
                summary['errors' if finding['severity'] == 'error' else 'infos'] += 1
    if args.json:
        print(json.dumps({'files': files, 'summary': summary}, indent=2))
    else:
        for file in files:
            for result in file['requests']:
                prefix = f"{file['file']}:{result['id']}"
                for f in result['findings']:
                    print(f"{prefix} {f['check']} {f['severity']}: {f['message']}")
                print(f"{prefix} verdict: {result['verdict']}")
    return 1 if summary['errors'] else 0


if __name__ == '__main__':
    sys.exit(main())
