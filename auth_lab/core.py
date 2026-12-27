"""Isolated experiments. All identities and passwords are fictional fixtures."""
import base64
import hashlib
import hmac
import json
import secrets
import time
from dataclasses import dataclass
from cryptography.exceptions import InvalidKey, InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
import jwt

DEMO_PASSWORD = b'Fictional-Lab-Only-2026!'
ORIGIN = 'http://localhost:8766'
ISSUER = 'jun-auth-lab'
AUDIENCE = 'jun-auth-lab-demo'

def password_hash(password=DEMO_PASSWORD):
    kdf = Argon2id(salt=secrets.token_bytes(16), length=32, iterations=2,
                   lanes=1, memory_cost=19456)
    return kdf.derive_phc_encoded(password)

def verify_password(password, encoded):
    try:
        Argon2id.verify_phc_encoded(password, encoded)
        return True
    except (InvalidKey, ValueError):
        return False

def token_digest(token):
    return hashlib.sha256(token.encode()).hexdigest()

def step(title, detail, ok=None):
    return {'title':title,'detail':detail,'ok':ok}

def result(title, steps, evidence=None):
    return {'title':title,'steps':steps,'evidence':evidence or {}}

def password_demo():
    started=time.perf_counter()
    a,b=password_hash(),password_hash()
    elapsed=round((time.perf_counter()-started)*1000,1)
    match=verify_password(DEMO_PASSWORD,a)
    mismatch=not verify_password(b'incorrect-fictional-password',a)
    return result('Argon2id・ソルト',[
        step('同じ架空パスワードを2回ハッシュ化', 'ランダムな16バイトソルトを毎回生成。'),
        step('異なる保存値', '同じ入力でも、ソルトが違うため保存値が異なる。',a!=b),
        step('正しい入力を照合','同じソルト・パラメータで検証。',match),
        step('誤った入力を拒否','元のパスワードを復号する必要はない。',mismatch)
    ],{'fixture':'架空データのみ','PHC A':a,'PHC B':b,'2回の生成時間(ms)':elapsed,
       'memory_KiB':19456,'iterations':2,'lanes':1})

def hmac_demo():
    key=secrets.token_bytes(32)
    original=b'amount=1000'
    tag=hmac.digest(key,original,'sha256')
    same=hmac.compare_digest(tag,hmac.digest(key,original,'sha256'))
    changed=hmac.compare_digest(tag,hmac.digest(key,b'amount=9000','sha256'))
    return result('HMAC・完全性',[
        step('秘密鍵を生成','32バイトのランダム鍵。鍵は返却しない。'),
        step('元データを照合','正しいHMACと一致。',same),
        step('改変された架空データを照合','HMACが一致しないため拒否。',not changed)
    ],{'algorithm':'HMAC-SHA256','original':'amount=1000','changed':'amount=9000','tag':tag.hex()})

def issue_jwt(key, now=None, lifetime=60):
    now=int(time.time()) if now is None else now
    return jwt.encode({'iss':ISSUER,'aud':AUDIENCE,'sub':'alice-demo','role':'user',
                       'iat':now,'exp':now+lifetime,'jti':secrets.token_urlsafe(16)},
                      key,algorithm='HS256')

def verify_jwt(token,key):
    return jwt.decode(token,key,algorithms=['HS256'],issuer=ISSUER,audience=AUDIENCE,
                      options={'require':['exp','iat','iss','aud','sub','jti','role']})

def jwt_demo():
    key=secrets.token_bytes(32)
    token=issue_jwt(key)
    claims=verify_jwt(token,key)
    expired=issue_jwt(key,now=int(time.time())-120,lifetime=1)
    # Actual verification of a token with a deliberately incorrect demo key.
    header,payload,signature=token.split('.')
    altered={**claims,'role':'admin'}
    changed=base64.urlsafe_b64encode(json.dumps(altered,separators=(',',':')).encode()).rstrip(b'=').decode()
    tampered='.'.join((header,changed,signature))
    checks=[]
    for sample, verification_key in [(tampered,key),(token,secrets.token_bytes(32)),(expired,key)]:
        try:
            verify_jwt(sample,verification_key)
        except jwt.InvalidTokenError:
            checks.append(True)
        else:
            checks.append(False)
    return result('JWT・署名と期限',[
        step('HS256で発行','発行者・対象・有効期限・署名を含む。'),
        step('署名とクレームを検証','正しいトークンを受理。',claims['sub']=='alice-demo'),
        step('Payloadの権限改変を拒否','旧署名のまま架空のroleを変更して検証。',checks[0]),
        step('異なる署名鍵を拒否','署名不一致を実際に検証。',checks[1]),
        step('期限切れを拒否','正しい署名でも、期限切れは無効。',checks[2])
    ],{'header':jwt.get_unverified_header(token),'payload':claims,'note':'署名値・生トークン・署名鍵は非表示。Payloadは暗号化されない。'})

@dataclass
class RefreshRecord:
    family: str
    exp: float
    used: bool=False

class RefreshLab:
    """One-time refresh tokens. In-memory only; each run has a private family."""
    def __init__(self,clock=time.monotonic):
        self.clock=clock
        self.records={}
        self.revoked=set()
    def issue(self,family=None):
        value=secrets.token_urlsafe(32)
        family=family or secrets.token_urlsafe(16)
        self.records[token_digest(value)]=RefreshRecord(family,self.clock()+300)
        return value
    def rotate(self,value):
        rec=self.records.get(token_digest(value))
        if not rec or rec.family in self.revoked or rec.exp<=self.clock():
            return 'invalid',None
        if rec.used:
            self.revoked.add(rec.family)
            return 'reuse_detected',None
        rec.used=True
        return 'rotated',self.issue(rec.family)

def refresh_demo():
    lab=RefreshLab()
    first=lab.issue()
    one,second=lab.rotate(first)
    two,_=lab.rotate(first)
    three,_=lab.rotate(second)
    return result('Refresh Token Rotation',[
        step('Token ① 発行','ランダムな値を発行。サーバーにはダイジェストのみ保持。'),
        step('Token ② に更新','①は使用済み。',one=='rotated'),
        step('Token ① の再利用','使用済みトークンを検知し、同じファミリーを失効。',two=='reuse_detected'),
        step('Token ② も拒否','同一ファミリーのRefresh Tokenは無効。',three=='invalid')
    ],{'states':[one,two,three],'note':'既に発行済みのAccess Tokenの即時失効は別設計。'})

class ChallengeLab:
    """Real P-256 signatures, but not WebAuthn. Local educational identity only."""
    def __init__(self, public_key, clock=time.monotonic):
        self.key=public_key
        self.clock=clock
        self.pending={}
    def challenge(self):
        challenge=secrets.token_bytes(32)
        self.pending[challenge]=self.clock()+60
        return challenge
    def verify(self,challenge,signature):
        deadline=self.pending.pop(challenge,None)
        if deadline is None or self.clock()>=deadline:
            return False
        try:
            self.key.verify(signature,challenge,ec.ECDSA(hashes.SHA256()))
            return True
        except InvalidSignature:
            return False

def signature_demo():
    private=ec.generate_private_key(ec.SECP256R1())
    public=private.public_key()
    server=ChallengeLab(public)
    challenge=server.challenge()
    signature=private.sign(challenge,ec.ECDSA(hashes.SHA256()))
    first=server.verify(challenge,signature)
    replay=server.verify(challenge,signature)
    new=server.challenge()
    wrong=server.verify(new,signature)
    return result('公開鍵署名・チャレンジ（WebAuthnの原理模型）',[
        step('P-256鍵ペアを作成','秘密鍵はこの実験の内部でのみ保持。'),
        step('一度限りの32バイトチャレンジ','サーバーが公開鍵で署名を検証。',first),
        step('同じ応答を再利用','使用済みチャレンジを拒否。',not replay),
        step('新しいチャレンジに旧署名','署名が不一致。',not wrong)
    ],{'algorithm':'ECDSA P-256 / SHA-256','challenge':challenge.hex(),
       'different_challenge':new.hex(),'note':'実際のTouch ID・RP ID・WebAuthn通信は別の実験。'})

def can_read(subject, owner):
    return subject==owner or subject=='admin-demo'

def authz_demo():
    return result('認証と認可・BOLA',[
        step('認証済みAlice','架空の本人の情報を要求。',can_read('alice-demo','alice-demo')),
        step('別の架空ユーザーBob','オブジェクト所有者をサーバーで確認して拒否。',
             not can_read('alice-demo','bob-demo'))
    ],{'actor':'alice-demo','own':'許可','other':'拒否','note':'IDがUUIDでも、所有者の確認は必要。'})

def origin_tuple(url):
    from urllib.parse import urlsplit
    p=urlsplit(url)
    if p.scheme not in ('http','https') or not p.hostname:
        raise ValueError('unsupported origin')
    return p.scheme,p.hostname,p.port or (443 if p.scheme=='https' else 80)

def origin_demo():
    base=ORIGIN
    same_path=origin_tuple(base+'/one')==origin_tuple(base+'/two')
    port=origin_tuple(base)!=origin_tuple('http://localhost:8767')
    scheme=origin_tuple(base)!=origin_tuple('https://localhost:8766')
    return result('Same-Origin Policy / CORS（比較モデル）',[
        step('パスが異なる','同じスキーム・ホスト・ポート。',same_path),
        step('ポートが異なる','別オリジン。',port),
        step('スキームが異なる','別オリジン。',scheme),
        step('APIは別の防御も必要','CORSは主にブラウザのレスポンス読み取り制御。')
    ],{'origin':base,'note':'このアプリは他オリジンを許可せず、Host・Origin・起動時トークンを検証する。'})

def xss_demo():
    return result('XSS・文字列とHTML',[
        step('架空のマークアップ','下のプレビューには textContent で文字列を表示。'),
        step('HTMLとして解釈しない','DOMノードを生成せず、文字だけ表示する実装。'),
        step('CSP・Cookie属性','HttpOnlyはCookie読み取りを防ぐ補助策であり、XSS全体は防がない。')
    ],{'sample':'<strong>LAB ONLY</strong>','note':'危険なJavaScriptを実行する機能は提供しない。'})

EXPERIMENTS={'password':password_demo,'hmac':hmac_demo,'jwt':jwt_demo,'refresh':refresh_demo,
             'signature':signature_demo,'authz':authz_demo,'origin':origin_demo,'xss':xss_demo}
