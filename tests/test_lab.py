import base64
import json
import secrets
import time
import unittest
from unittest.mock import patch
from fastapi.testclient import TestClient
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
import jwt
from auth_lab import core
from auth_lab import app as server
from auth_lab import passkeys

class CoreTests(unittest.TestCase):
    def test_argon2_random_salt(self):
        p,q=core.password_hash(),core.password_hash()
        self.assertNotEqual(p,q)
        self.assertIn('$argon2id$v=19$m=19456,t=2,p=1$',p)
        self.assertTrue(core.verify_password(core.DEMO_PASSWORD,p))
    def test_argon2_wrong_password(self):
        self.assertFalse(core.verify_password(b'wrong',core.password_hash()))
    def test_argon2_malformed(self):
        self.assertFalse(core.verify_password(b'test','bad'))
    def test_hmac(self):
        self.assertTrue(all(x['ok'] is not False for x in core.hmac_demo()['steps']))
    def test_jwt_valid(self):
        key=secrets.token_bytes(32)
        claims=core.verify_jwt(core.issue_jwt(key),key)
        self.assertEqual(claims['sub'],'alice-demo')
    def test_jwt_wrong_key(self):
        with self.assertRaises(jwt.InvalidSignatureError):
            core.verify_jwt(core.issue_jwt(secrets.token_bytes(32)),secrets.token_bytes(32))
    def test_jwt_expired(self):
        key=secrets.token_bytes(32)
        with self.assertRaises(jwt.ExpiredSignatureError):
            core.verify_jwt(core.issue_jwt(key,now=int(time.time())-100,lifetime=1),key)
    def test_jwt_tampering(self):
        key=secrets.token_bytes(32)
        h,p,s=core.issue_jwt(key).split('.')
        claims=json.loads(base64.urlsafe_b64decode(p+'='*(-len(p)%4)))
        claims['role']='admin'
        modified=base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b'=').decode()
        with self.assertRaises(jwt.InvalidSignatureError):
            core.verify_jwt('.'.join((h,modified,s)),key)
    def test_jwt_wrong_audience(self):
        key=secrets.token_bytes(32)
        claims=core.verify_jwt(core.issue_jwt(key),key)
        claims['aud']='other'
        with self.assertRaises(jwt.InvalidAudienceError):
            core.verify_jwt(jwt.encode(claims,key,algorithm='HS256'),key)
    def test_jwt_wrong_algorithm(self):
        key=secrets.token_bytes(64)
        claims=core.verify_jwt(core.issue_jwt(key),key)
        with self.assertRaises(jwt.InvalidAlgorithmError):
            core.verify_jwt(jwt.encode(claims,key,algorithm='HS512'),key)
    def test_jwt_no_exp(self):
        key=secrets.token_bytes(32)
        claims=core.verify_jwt(core.issue_jwt(key),key)
        claims.pop('exp')
        with self.assertRaises(jwt.MissingRequiredClaimError):
            core.verify_jwt(jwt.encode(claims,key,algorithm='HS256'),key)
    def test_refresh_family_reuse(self):
        lab=core.RefreshLab()
        token=lab.issue()
        other=lab.issue()
        status,next_token=lab.rotate(token)
        self.assertEqual(status,'rotated')
        self.assertNotEqual(token,next_token)
        self.assertNotIn(token,lab.records)
        self.assertEqual(lab.rotate(token)[0],'reuse_detected')
        self.assertEqual(lab.rotate(next_token)[0],'invalid')
        self.assertEqual(lab.rotate(other)[0],'rotated')
    def test_refresh_expiry(self):
        now=[0]
        lab=core.RefreshLab(clock=lambda:now[0])
        t=lab.issue();now[0]=301
        self.assertEqual(lab.rotate(t)[0],'invalid')
    def test_refresh_unknown(self):
        self.assertEqual(core.RefreshLab().rotate('fictional')[0],'invalid')
    def test_challenge_and_replay(self):
        key=ec.generate_private_key(ec.SECP256R1())
        lab=core.ChallengeLab(key.public_key())
        c=lab.challenge();s=key.sign(c,ec.ECDSA(hashes.SHA256()))
        self.assertTrue(lab.verify(c,s))
        self.assertFalse(lab.verify(c,s))
        self.assertFalse(lab.verify(lab.challenge(),s))
    def test_challenge_expiry(self):
        key=ec.generate_private_key(ec.SECP256R1())
        now=[0];lab=core.ChallengeLab(key.public_key(),clock=lambda:now[0])
        c=lab.challenge();s=key.sign(c,ec.ECDSA(hashes.SHA256()));now[0]=60
        self.assertFalse(lab.verify(c,s))
    def test_origin_paths_and_ports(self):
        f=core.origin_tuple
        self.assertEqual(f('https://a.test/foo'),f('https://a.test:443/bar'))
        self.assertNotEqual(f('https://a.test:443'),f('https://a.test:444'))
        self.assertNotEqual(f('http://a.test'),f('https://a.test'))
        self.assertNotEqual(f('https://a.test'),f('https://b.test'))
    def test_owner_check(self):
        self.assertTrue(core.can_read('alice-demo','alice-demo'))
        self.assertFalse(core.can_read('alice-demo','bob-demo'))
    def test_all_experiments(self):
        for name,fn in core.EXPERIMENTS.items():
            with self.subTest(name=name):
                result=fn()
                self.assertTrue(all(s['ok'] is not False for s in result['steps']))
                self.assertNotIn(core.DEMO_PASSWORD.decode(),json.dumps(result))

class APITests(unittest.TestCase):
    def setUp(self):
        server.sessions.clear()
        server.passkeys.reset()
        self.c=TestClient(server.app,base_url=core.ORIGIN,raise_server_exceptions=False)
        self.h={'Origin':core.ORIGIN,'X-Lab-Token':server.TOKEN}
    def post(self,path,**kw):
        return self.c.post('/api/'+path,headers=kw.pop('headers',self.h),**kw)
    def test_security_headers(self):
        r=self.c.get('/')
        self.assertEqual(r.status_code,200)
        self.assertEqual(r.headers['cache-control'],'no-store')
        self.assertIn("frame-ancestors 'none'",r.headers['content-security-policy'])
        self.assertIn("default-src 'none'",r.headers['content-security-policy'])
    def test_wrong_host(self):
        self.assertEqual(self.c.get('/',headers={'Host':'other.test'}).status_code,403)
    def test_wrong_origin(self):
        self.assertEqual(self.post('csrf/check',headers={**self.h,'Origin':'https://test.invalid'}).status_code,403)
    def test_missing_token(self):
        self.assertEqual(self.post('csrf/check',headers={'Origin':core.ORIGIN}).status_code,403)
    def test_missing_origin(self):
        self.assertEqual(self.post('csrf/check',headers={'X-Lab-Token':server.TOKEN}).status_code,403)
    def test_api_get_denied(self):
        self.assertEqual(self.c.get('/api/experiment/password').status_code,403)
    def test_csrf_correct(self):
        self.assertEqual(self.post('csrf/check').status_code,200)
    def test_session_cookie_security(self):
        r=self.post('session/login')
        self.assertEqual(r.status_code,200)
        cookies=r.headers['set-cookie'].lower()
        self.assertIn('httponly',cookies)
        self.assertIn('samesite=strict',cookies)
        self.assertIn('max-age=120',cookies)
        self.assertNotIn('secure;',cookies)
        self.assertNotIn(self.c.cookies[server.COOKIE],r.text)
    def test_session_lifecycle(self):
        self.assertEqual(self.post('session/whoami').status_code,401)
        self.post('session/login')
        self.assertEqual(self.post('session/whoami').json()['subject'],'alice-demo')
        self.assertEqual(self.post('session/object/alice-demo').status_code,200)
        self.assertEqual(self.post('session/object/bob-demo').status_code,403)
        old=self.c.cookies[server.COOKIE]
        self.post('session/logout')
        self.assertEqual(self.post('session/whoami').status_code,401)
        self.c.cookies.set(server.COOKIE,old)
        self.assertEqual(self.post('session/whoami').status_code,401)
    def test_session_expiry(self):
        self.post('session/login')
        for record in server.sessions.values():record['deadline']=time.monotonic()-1
        self.assertEqual(self.post('session/whoami').status_code,401)
    def test_session_rotation(self):
        self.post('session/login')
        old=self.c.cookies[server.COOKIE]
        self.post('session/login')
        self.assertNotEqual(old,self.c.cookies[server.COOKIE])
        self.assertNotIn(core.token_digest(old),server.sessions)
    def test_cors_no_allow_header(self):
        r=self.c.options('/api/csrf/check',headers={'Origin':'https://test.invalid','Access-Control-Request-Method':'POST'})
        self.assertEqual(r.status_code,403)
        self.assertNotIn('access-control-allow-origin',r.headers)
    def test_experiment_endpoint(self):
        for name in core.EXPERIMENTS:
            with self.subTest(name=name):
                r=self.post('experiment/'+name)
                self.assertEqual(r.status_code,200)
                self.assertNotIn(core.DEMO_PASSWORD.decode(),r.text)
    def test_unknown_experiment(self):
        self.assertEqual(self.post('experiment/unknown').status_code,404)
    def test_static_allowlist(self):
        self.assertEqual(self.c.get('/static/app.js').status_code,200)
        self.assertEqual(self.c.get('/static/app.py').status_code,404)
    def test_no_docs(self):
        self.assertEqual(self.c.get('/docs').status_code,404)
    def test_error_redacted(self):
        with patch.dict(core.EXPERIMENTS,{'failure':lambda:(_ for _ in ()).throw(RuntimeError('private marker'))}):
            r=self.post('experiment/failure')
            self.assertEqual(r.status_code,500)
            self.assertNotIn('private marker',r.text)
    def test_passkey_unavailable(self):
        with patch.object(passkeys,'AVAILABLE',False):
            r=self.post('passkey/register-options')
            self.assertEqual(r.status_code,400)
    def test_passkey_invalid_json(self):
        self.assertEqual(self.post('passkey/register-verify',content='[]').status_code,400)
    def test_passkey_size_limit(self):
        self.assertEqual(self.post('passkey/register-verify',content=b'x'*65537).status_code,400)

class CeremonyStateTests(unittest.TestCase):
    def test_challenge_single_use(self):
        lab=passkeys.PasskeyLab()
        lab.pending['reg']=(b'synthetic',time.monotonic()+60)
        self.assertEqual(lab.consume('reg'),b'synthetic')
        with self.assertRaises(passkeys.CeremonyError):lab.consume('reg')
    def test_challenge_expired(self):
        lab=passkeys.PasskeyLab()
        lab.pending['auth']=(b'synthetic',time.monotonic()-1)
        with self.assertRaises(passkeys.CeremonyError):lab.consume('auth')
    def test_reset(self):
        lab=passkeys.PasskeyLab();lab.credential=passkeys.Credential(b'id',b'pub',0)
        lab.pending['reg']=(b'x',time.monotonic()+60)
        lab.reset()
        self.assertIsNone(lab.credential)
        self.assertFalse(lab.pending)

if __name__=='__main__':unittest.main()
