"""Loopback-only educational server, no real credentials or access logs."""
import asyncio
import hmac
import json
import logging
from pathlib import Path
import secrets
import time
import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response
from starlette.concurrency import run_in_threadpool
from .core import EXPERIMENTS, ORIGIN, token_digest, can_read
from .passkeys import PasskeyLab, CeremonyError, AVAILABLE

HOST='localhost:8766'
TOKEN=secrets.token_urlsafe(32)
ROOT=Path(__file__).parent/'static'
COOKIE='jun_auth_lab_session'
CSP="default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; object-src 'none'"
app=FastAPI(docs_url=None,redoc_url=None,openapi_url=None,debug=False)
sessions={}
passkeys=PasskeyLab()
mutex=asyncio.Lock()
STATIC={'app.js':'application/javascript','style.css':'text/css'}

def error(status,message): return JSONResponse({'error':message},status_code=status)
def guard(request):
    origin=request.headers.get('origin')
    if request.headers.get('host')!=HOST or (origin is not None and origin!=ORIGIN):
        return False
    if request.url.path.startswith('/api/'):
        return (request.method=='POST' and origin==ORIGIN and
                hmac.compare_digest(request.headers.get('x-lab-token','').encode(),TOKEN.encode()))
    return True

@app.middleware('http')
async def protect(request: Request,call_next):
    if not guard(request):
        response=error(403,'Host / Origin / ローカルトークンの検証に失敗。')
    else:
        try: response=await call_next(request)
        except Exception: response=error(500,'実験に失敗しました。詳細情報は記録しません。')
    for k,v in {'Cache-Control':'no-store','Content-Security-Policy':CSP,
            'X-Content-Type-Options':'nosniff','X-Frame-Options':'DENY',
            'Referrer-Policy':'no-referrer','Permissions-Policy':'camera=(), microphone=(), geolocation=()'}.items():
        response.headers[k]=v
    return response

@app.get('/')
async def home():
    return HTMLResponse((ROOT/'index.html').read_text().replace('__TOKEN__',TOKEN))

@app.get('/static/{name}')
async def assets(name:str):
    if name not in STATIC: return error(404,'見つかりません。')
    return Response((ROOT/name).read_bytes(),media_type=STATIC[name])

@app.post('/api/experiment/{name}')
async def experiment(name:str):
    fn=EXPERIMENTS.get(name)
    if not fn: return error(404,'実験がありません。')
    if mutex.locked(): return error(409,'別の実験が進行中です。')
    async with mutex:
        return await run_in_threadpool(fn)

def current(request):
    value=request.cookies.get(COOKIE)
    if not value or len(value)>128: return None
    record=sessions.get(token_digest(value))
    if record and record['deadline']>time.monotonic(): return record['subject']
    return None

@app.post('/api/session/login')
async def login(request:Request):
    # Explicit fictional login, no real username/password input.
    old=request.cookies.get(COOKIE)
    if old: sessions.pop(token_digest(old),None)
    now=time.monotonic()
    for key in [k for k,r in sessions.items() if r['deadline']<=now]: sessions.pop(key,None)
    if len(sessions)>=128: return error(429,'研究用セッションの上限です。')
    value=secrets.token_urlsafe(32)
    sessions[token_digest(value)]={'subject':'alice-demo','deadline':now+120}
    response=JSONResponse({'subject':'alice-demo','expires_seconds':120,'cookie':'HttpOnly; SameSite=Strict','note':'HTTPループバック研究用のためSecureは未設定。'})
    response.set_cookie(COOKIE,value,max_age=120,httponly=True,samesite='strict',path='/')
    return response

@app.post('/api/session/whoami')
async def whoami(request:Request):
    subject=current(request)
    if not subject:return error(401,'セッションがありません、または期限切れ。')
    return {'subject':subject,'verified':True}

@app.post('/api/session/object/{owner}')
async def object_access(owner:str, request:Request):
    subject=current(request)
    if not subject:return error(401,'セッションがありません。')
    if owner not in ('alice-demo','bob-demo') or not can_read(subject,owner):
        return error(403,'アクセス権限がありません。')
    return {'owner':owner,'record':'架空の研究メモ','authorized':True}

@app.post('/api/session/logout')
async def logout(request:Request):
    value=request.cookies.get(COOKIE)
    if value:sessions.pop(token_digest(value),None)
    response=JSONResponse({'logged_out':True})
    response.delete_cookie(COOKIE,path='/',httponly=True,samesite='strict')
    return response

@app.post('/api/csrf/check')
async def csrf_check():
    return {'accepted':True,'checks':['Host','Origin','X-Lab-Token'],'note':'同一オリジンとトークンが一致。CookieのSameSiteとは別の防御。'}

async def read_json(request,limit=65536):
    body=bytearray()
    async for chunk in request.stream():
        if len(body)+len(chunk)>limit: raise CeremonyError('入力が大きすぎます。')
        body.extend(chunk)
    try:
        data=json.loads(body)
        if not isinstance(data,dict):raise ValueError()
        return data
    except (ValueError,UnicodeError):raise CeremonyError('JSON入力が不正です。') from None

@app.post('/api/passkey/{action}')
async def passkey(action:str,request:Request):
    try:
        if action=='status':return {'available':AVAILABLE,'registered':passkeys.credential is not None}
        if action=='reset':
            passkeys.reset();return {'message':'サーバーの研究用登録を消去。端末側の登録は手動で消去してください。'}
        if action=='register-options':return passkeys.registration()
        if action=='auth-options':return passkeys.authentication()
        if action=='register-verify':return passkeys.register(await read_json(request))
        if action=='auth-verify':return passkeys.authenticate(await read_json(request))
        return error(404,'実験がありません。')
    except CeremonyError as exc:return error(400,str(exc))

def main():
    logging.disable(logging.CRITICAL)
    uvicorn.run(app,host='127.0.0.1',port=8766,access_log=False,log_level='critical',
                proxy_headers=False,server_header=False,limit_concurrency=16,timeout_keep_alive=5)

if __name__=='__main__':main()
