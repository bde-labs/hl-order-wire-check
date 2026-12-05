"""Offline validation of unsigned exchange requests."""
import re
from decimal import Decimal, localcontext
from typing import Any, Callable


def is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def validate_meta(meta: Any) -> None:
    if not isinstance(meta, dict) or set(meta) != {'perps', 'spot'}:
        raise ValueError('meta must contain exactly perps and spot')
    for kind, max_decimals in (('perps', 6), ('spot', 8)):
        assets = meta[kind]
        if not isinstance(assets, list):
            raise ValueError('meta asset lists must be lists')
        for asset in assets:
            if (not isinstance(asset, dict) or set(asset) != {'name', 'szDecimals'}
                or not isinstance(asset['name'], str) or not asset['name'].strip()
                or not is_int(asset['szDecimals']) or not 0 <= asset['szDecimals'] <= max_decimals):
                raise ValueError('invalid meta asset')


def validate_envelope(data: Any) -> None:
    if not isinstance(data, dict) or set(data) != {'now_ms', 'signers', 'requests'}:
        raise ValueError('invalid request envelope keys')
    if not is_int(data['now_ms']) or not isinstance(data['signers'], dict) or not isinstance(data['requests'], list):
        raise ValueError('invalid request envelope')
    for label, nonces in data['signers'].items():
        if not isinstance(label, str) or not label.strip() or not isinstance(nonces, list) or not all(is_int(n) for n in nonces):
            raise ValueError('invalid signer')
    for req in data['requests']:
        if (not isinstance(req, dict) or not {'id', 'signer', 'action', 'nonce'} <= req.keys()
            or not isinstance(req['id'], str) or not req['id'].strip()
            or not isinstance(req['signer'], str) or req['signer'] not in data['signers']
            or not isinstance(req['action'], dict) or not is_int(req['nonce'])):
            raise ValueError('invalid request entry')


class Checker:
    def __init__(self, meta: dict[str, Any], envelope: dict[str, Any]) -> None:
        self.meta, self.data = meta, envelope
        self.seen: set[tuple[str, int]] = set()
        self.top_nonces: dict[str, list[int]] = {
            signer: sorted(set(nonces))[-100:] for signer, nonces in envelope['signers'].items()
        }
        self.findings: list[dict[str, str]] = []

    def add(self, check: str, field: str, expected: str, severity: str = 'error') -> None:
        self.findings.append({'check': check, 'severity': severity, 'field': field,
                              'message': f'{field}: {expected}'})

    def keys(self, obj: Any, required: set[str], optional: set[str], path: str) -> bool:
        if not isinstance(obj, dict):
            self.add('shape', path, 'expected object')
            return False
        for key in sorted(required - obj.keys()):
            self.add('shape', path + '.' + key, 'required field')
        for key in sorted(obj.keys() - required - optional):
            self.add('shape', path + '.' + key, 'unexpected field')
        return True

    def field(self, obj: dict[str, Any], key: str, path: str, predicate: Callable[[Any], bool], expected: str) -> None:
        if key in obj and not predicate(obj[key]):
            self.add('shape', path + '.' + key, expected)

    @staticmethod
    def hexstr(value: Any, length: int) -> bool:
        return isinstance(value, str) and re.fullmatch(r'0x[0-9a-fA-F]{%d}' % length, value) is not None

    def order_shape(self, order: Any, path: str) -> None:
        if not self.keys(order, {'a','b','p','s','r','t'}, {'c'}, path): return
        for key, pred, expected in [('a', is_int, 'expected integer'), ('b', lambda v: isinstance(v, bool), 'expected boolean'), ('p', lambda v: isinstance(v, str), 'expected string'), ('s', lambda v: isinstance(v, str), 'expected string'), ('r', lambda v: isinstance(v, bool), 'expected boolean'), ('c', lambda v: self.hexstr(v, 32), 'expected 0x and 32 hex digits')]:
            self.field(order, key, path, pred, expected)
        if 't' not in order: return
        t = order['t']; tp = path + '.t'
        if not isinstance(t, dict) or set(t) not in ({'limit'}, {'trigger'}):
            self.add('shape', tp, 'expected exactly limit or trigger'); return
        if 'limit' in t:
            obj = t['limit']; p = tp + '.limit'
            if self.keys(obj, {'tif'}, set(), p):
                self.field(obj, 'tif', p, lambda v: isinstance(v, str) and v in {'Alo','Ioc','Gtc'}, 'expected Alo, Ioc, or Gtc')
        else:
            obj = t['trigger']; p = tp + '.trigger'
            if self.keys(obj, {'isMarket','triggerPx','tpsl'}, set(), p):
                self.field(obj, 'isMarket', p, lambda v: isinstance(v, bool), 'expected boolean')
                self.field(obj, 'triggerPx', p, lambda v: isinstance(v, str), 'expected string')
                self.field(obj, 'tpsl', p, lambda v: isinstance(v, str) and v in {'tp','sl'}, 'expected tp or sl')

    def shape(self, req: dict[str, Any]) -> None:
        self.keys(req, {'id','signer','action','nonce'}, {'expiresAfter','vaultAddress'}, 'request')
        self.field(req, 'vaultAddress', 'request', lambda v: self.hexstr(v, 40), 'expected 0x and 40 hex digits')
        self.field(req, 'expiresAfter', 'request', is_int, 'expected integer')
        a = req['action']; typ = a.get('type')
        if not isinstance(typ, str) or typ not in {'order','cancel','cancelByCloid','modify','batchModify','scheduleCancel'}:
            self.add('shape', 'action.type', 'expected supported action type'); return
        specs = {'order': ({'type','orders','grouping'}, {'builder'}), 'cancel': ({'type','cancels'}, {'f'}), 'cancelByCloid': ({'type','cancels'}, {'f'}), 'modify': ({'type','oid','order'}, {'a'}), 'batchModify': ({'type','modifies'}, {'a'}), 'scheduleCancel': ({'type'}, {'time'})}
        self.keys(a, *specs[typ], 'action')
        if typ == 'order':
            self.field(a, 'grouping', 'action', lambda v: isinstance(v, str) and v in {'na','normalTpsl','positionTpsl'}, 'expected valid grouping')
            self.list_shape(a, 'orders', lambda x,p: self.order_shape(x,p))
            if 'builder' in a:
                b = a['builder']; p = 'action.builder'
                if self.keys(b, {'b','f'}, {'s'}, p):
                    self.field(b, 'b', p, lambda v: self.hexstr(v,40), 'expected 0x and 40 hex digits')
                    self.field(b, 'f', p, lambda v: is_int(v) and v >= 0, 'expected non-negative integer')
                    if 's' in b:
                        shares = b['s']
                        if not isinstance(shares, list): self.add('shape', p+'.s', 'expected list')
                        else:
                            if len(shares)>5: self.add('shape', p+'.s', 'expected at most five entries')
                            total = 0
                            for i, item in enumerate(shares):
                                ip = f'{p}.s[{i}]'
                                if self.keys(item, {'b','s'}, set(), ip):
                                    self.field(item, 'b', ip, lambda v: self.hexstr(v,40), 'expected 0x and 40 hex digits')
                                    self.field(item, 's', ip, lambda v: is_int(v) and v > 0, 'expected positive integer')
                                    if is_int(item.get('s')) and item['s'] > 0: total += item['s']
                            if total > 100000: self.add('shape', p+'.s', 'expected total share at most 100000')
        elif typ in ('cancel','cancelByCloid'):
            self.field(a, 'f', 'action', lambda v: isinstance(v,bool), 'expected boolean')
            def cancel(item: Any, p: str) -> None:
                asset, other = ('a','o') if typ == 'cancel' else ('asset','cloid')
                if self.keys(item, {asset,other}, set(), p):
                    self.field(item, asset, p, is_int, 'expected integer')
                    self.field(item, other, p, (lambda v: is_int(v) and v >= 0) if other == 'o' else (lambda v: self.hexstr(v,32)), 'expected non-negative order ID' if other == 'o' else 'expected 0x and 32 hex digits')
            self.list_shape(a, 'cancels', cancel)
        elif typ in ('modify','batchModify'):
            self.field(a, 'a', 'action', lambda v: isinstance(v,bool), 'expected boolean')
            if typ == 'modify': self.modify_shape(a, 'action')
            else: self.list_shape(a, 'modifies', lambda x,p: self.modify_shape(x,p, True))
        else: self.field(a, 'time', 'action', is_int, 'expected integer')

    def modify_shape(self, obj: Any, path: str, nested: bool = False) -> None:
        if nested and not self.keys(obj, {'oid','order'}, set(), path): return
        self.field(obj, 'oid', path, lambda v: (is_int(v) and v >= 0) or self.hexstr(v,32), 'expected non-negative integer or cloid')
        if 'order' in obj: self.order_shape(obj['order'], path+'.order')

    def list_shape(self, obj: dict[str, Any], key: str, callback: Callable[[Any, str], None]) -> None:
        if key not in obj: return
        items = obj[key]; p = 'action.'+key
        if not isinstance(items, list) or not items:
            self.add('shape', p, 'expected non-empty list'); return
        for i, item in enumerate(items): callback(item, f'{p}[{i}]')

    def asset(self, value: Any, path: str) -> tuple[int, int] | None:
        if not is_int(value): return None
        if value >= 100000:
            self.add('grid', path, 'builder-deployed perp or outcome asset; not checked', 'info'); return None
        if 0 <= value < len(self.meta['perps']): return (6, self.meta['perps'][value]['szDecimals'])
        if 10000 <= value < 100000 and value-10000 < len(self.meta['spot']): return (8, self.meta['spot'][value-10000]['szDecimals'])
        self.add('grid', path, 'expected known asset number'); return None

    def number(self, value: Any, path: str, grid: tuple[int, int] | None, price: bool) -> None:
        if not isinstance(value, str): return
        valid = re.fullmatch(r'(?:0|[1-9][0-9]*)(?:\.[0-9]+)?', value) is not None
        if valid:
            with localcontext() as ctx:
                ctx.prec = max(28, len(value)+2)
                number = Decimal(value)
                valid = number > 0 and not ('.' in value and value.endswith('0')) and value == format(number.normalize(), 'f')
        if not valid:
            self.add('grid', path, 'expected positive canonical decimal string'); return
        if grid is None: return
        decimals = len(value.split('.',1)[1]) if '.' in value else 0
        if price and decimals:
            if len(value.replace('.','').lstrip('0')) > 5: self.add('grid', path, 'expected at most five significant figures')
            if decimals > grid[0]-grid[1]: self.add('grid', path, 'too many price decimal places')
        elif not price and decimals > grid[1]: self.add('grid', path, 'too many size decimal places')

    def grid_order(self, order: Any, path: str) -> None:
        if not isinstance(order, dict): return
        grid = self.asset(order.get('a'), path+'.a')
        for k in ('p','s'): self.number(order.get(k), path+'.'+k, grid, k == 'p')
        t = order.get('t')
        if isinstance(t, dict) and isinstance(t.get('trigger'), dict): self.number(t['trigger'].get('triggerPx'), path+'.t.trigger.triggerPx', grid, True)

    def replacements(self, action: dict[str, Any]) -> list[tuple[Any, str]]:
        if action.get('type') == 'modify': return [(action.get('order'), 'action.order')]
        items = action.get('modifies')
        return [(item.get('order'), f'action.modifies[{i}].order') for i,item in enumerate(items) if isinstance(item,dict)] if isinstance(items,list) else []

    def grid(self, a: dict[str, Any]) -> None:
        typ = a.get('type')
        if typ == 'order' and isinstance(a.get('orders'), list):
            for i, o in enumerate(a['orders']): self.grid_order(o, f'action.orders[{i}]')
        elif typ in ('modify','batchModify'):
            for o,p in self.replacements(a): self.grid_order(o,p)
        elif typ in ('cancel','cancelByCloid') and isinstance(a.get('cancels'),list):
            k = 'a' if typ == 'cancel' else 'asset'
            for i,item in enumerate(a['cancels']):
                if isinstance(item,dict): self.asset(item.get(k), f'action.cancels[{i}].{k}')

    def flags(self, a: dict[str, Any]) -> None:
        typ = a.get('type')
        if typ in ('cancel','cancelByCloid') and a.get('f') is False: self.add('flags','action.f','expected true or omitted')
        if typ not in ('modify','batchModify'): return
        if a.get('a') is False: self.add('flags','action.a','expected true or omitted'); return
        if 'a' in a: return
        for order, path in self.replacements(a):
            if not isinstance(order,dict): continue
            t = order.get('t')
            if not isinstance(t,dict) or len(t) != 1: continue
            if isinstance(t.get('trigger'),dict): self.add('flags',path+'.t.trigger','trigger requires action.a true')
            limit = t.get('limit')
            if isinstance(limit,dict):
                if limit.get('tif') == 'Ioc': self.add('flags',path+'.t.limit.tif','Ioc requires action.a true')
                elif limit.get('tif') == 'Gtc': self.add('flags',path+'.t.limit.tif','executability depends on live book state', 'info')

    def nonce(self, req: dict[str, Any]) -> None:
        now = self.data['now_ms']; n = req['nonce']; signer = req['signer']
        if n <= now-172800000 or n >= now+86400000: self.add('nonce','nonce','expected nonce inside open time window')
        top = self.top_nonces[signer]
        pair = (signer, n)
        if pair in self.seen: self.add('nonce','nonce','duplicate signer and nonce in file')
        elif n in top: self.add('nonce','nonce','nonce already used')
        elif len(top) >= 100 and n <= top[0]: self.add('nonce','nonce','expected nonce greater than smallest stored nonce')
        self.seen.add(pair)
        expiry = req.get('expiresAfter')
        if is_int(expiry):
            if expiry < now: self.add('nonce','expiresAfter','expiry is before now')
            elif expiry == now: self.add('nonce','expiresAfter','expiry equals now', 'info')
        a = req['action']; t = a.get('time')
        if a.get('type') == 'scheduleCancel' and is_int(t) and t < now+5000: self.add('nonce','action.time','expected at least five seconds after now')

    def check(self, req: dict[str, Any]) -> dict[str, Any]:
        self.findings = []
        self.shape(req); self.grid(req['action']); self.flags(req['action']); self.nonce(req)
        ok = not any(f['severity']=='error' for f in self.findings)
        if ok:
            signer = req['signer']
            self.top_nonces[signer] = sorted(set(self.top_nonces[signer]) | {req['nonce']})[-100:]
        return {'id': req['id'], 'verdict': 'ok' if ok else 'fail', 'findings': self.findings}
