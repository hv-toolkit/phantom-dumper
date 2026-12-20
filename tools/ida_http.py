# language: Python 3.12, file: tools/ida_http.py
# Minimal Streamable-HTTP MCP client for the local ida-mcp server.
# *ida-mcp's HTTP transport is a bare JSON-RPC endpoint at /mcp; the session id
#  comes back in the Mcp-Session-Id response header of the initialize call and
#  must be echoed on every later request or zeromcp answers 404 "Session not found".*
import json, os, sys, io, time, urllib.request, urllib.error

sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')

URL = os.environ.get('IDA_MCP_URL', 'http://127.0.0.1:8737/mcp')
SESSION_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'ida_http.session.json')
PROTO = '2025-03-26'
_id = 0


def _post(payload, session=None, timeout=1800.0):
    data = json.dumps(payload).encode('utf-8')
    req = urllib.request.Request(URL, data=data, method='POST')
    req.add_header('Content-Type', 'application/json')
    req.add_header('Accept', 'application/json, text/event-stream')
    req.add_header('MCP-Protocol-Version', PROTO)
    if session:
        req.add_header('Mcp-Session-Id', session)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        sid = r.headers.get('Mcp-Session-Id')
        raw = r.read()
    body = raw.decode('utf-8', errors='replace')
    return (json.loads(body) if body.strip() else None), sid


def _load_session():
    try:
        with open(SESSION_FILE, 'r', encoding='utf-8') as f:
            return json.load(f).get('session')
    except Exception:
        return None


def _save_session(sid):
    with open(SESSION_FILE, 'w', encoding='utf-8') as f:
        json.dump({'session': sid, 'saved': time.time()}, f)


def init(force=False):
    global _id
    sid = None if force else _load_session()
    if sid:
        # probe the saved session cheaply
        try:
            _id += 1
            res, _ = _post({'jsonrpc': '2.0', 'id': _id, 'method': 'tools/list', 'params': {}}, sid, timeout=30)
            if res and 'result' in res:
                return sid, res
        except Exception:
            pass
    _id += 1
    res, sid = _post({
        'jsonrpc': '2.0', 'id': _id, 'method': 'initialize',
        'params': {'protocolVersion': PROTO, 'capabilities': {}, 'clientInfo': {'name': 'phantom-dumper', 'version': '1.0'}},
    })
    if not sid:
        raise RuntimeError('no Mcp-Session-Id returned: %r' % (res,))
    _save_session(sid)
    _post({'jsonrpc': '2.0', 'method': 'notifications/initialized'}, sid)
    return sid, res


def call(name, args, timeout=1800.0):
    global _id
    sid, _ = init()
    _id += 1
    payload = {'jsonrpc': '2.0', 'id': _id, 'method': 'tools/call', 'params': {'name': name, 'arguments': args}}
    try:
        res, _ = _post(payload, sid, timeout=timeout)
    except urllib.error.HTTPError as e:
        if e.code == 404:
            # stale session after server restart: re-init once
            sid, _ = init(force=True)
            _id += 1
            payload['id'] = _id
            res, _ = _post(payload, sid, timeout=timeout)
        else:
            raise
    return res


def text_of(res):
    """Flatten a tools/call result into printable text."""
    if res is None:
        return ''
    if 'error' in res:
        return 'ERROR: ' + json.dumps(res['error'])
    result = res.get('result', {})
    parts = []
    for item in result.get('content', []) or []:
        if item.get('type') == 'text':
            parts.append(item.get('text', ''))
        else:
            parts.append(json.dumps(item))
    if not parts and 'structuredContent' in result:
        parts.append(json.dumps(result['structuredContent']))
    out = '\n'.join(parts)
    if result.get('isError'):
        out = 'TOOL_ERROR: ' + out
    return out


def main():
    cmd = sys.argv[1] if len(sys.argv) > 1 else 'tools'
    if cmd == 'init':
        sid, res = init(force='force' in sys.argv)
        print('session', sid)
        print(json.dumps(res)[:2000])
    elif cmd == 'tools':
        sid, res = init()
        for t in res.get('result', {}).get('tools', []):
            props = list((t.get('inputSchema') or {}).get('properties', {}).keys())
            print(t['name'], '|', (t.get('description') or '')[:120].replace('\n', ' '), '|', props)
    elif cmd == 'call':
        name = sys.argv[2]
        args = json.loads(sys.argv[3]) if len(sys.argv) > 3 else {}
        print(text_of(call(name, args)))
    elif cmd == 'py':
        # read code from a file and run via execute_python
        path = sys.argv[2]
        with open(path, 'r', encoding='utf-8') as f:
            code = f.read()
        args = {'code': code}
        if len(sys.argv) > 3:
            args['timeout'] = float(sys.argv[3])
        print(text_of(call('execute_python', args)))
    else:
        raise SystemExit('usage: ida_http.py init|tools|call <tool> <json>|py <file> [timeout]')


if __name__ == '__main__':
    main()
