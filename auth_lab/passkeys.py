"""Optional real WebAuthn ceremony for a fictional account. No persistence."""
import json
import time
from dataclasses import dataclass
from .core import ORIGIN

try:
    from webauthn import (generate_registration_options, verify_registration_response,
        generate_authentication_options, verify_authentication_response, options_to_json,
        base64url_to_bytes)
    from webauthn.helpers.structs import (AuthenticatorSelectionCriteria,
        ResidentKeyRequirement, UserVerificationRequirement, PublicKeyCredentialDescriptor)
    AVAILABLE=True
except ImportError:
    AVAILABLE=False

class CeremonyError(ValueError): pass

@dataclass
class Credential:
    credential_id: bytes
    public_key: bytes
    sign_count: int

class PasskeyLab:
    def __init__(self):
        self.credential=None
        self.pending={}
    def ensure(self):
        if not AVAILABLE:
            raise CeremonyError('WebAuthn依存パッケージが未インストールです。READMEを確認してください。')
    def remember(self,kind,options):
        self.pending[kind]=(options.challenge,time.monotonic()+90)
        return json.loads(options_to_json(options))
    def consume(self,kind):
        entry=self.pending.pop(kind,None)
        if not entry or entry[1]<=time.monotonic():
            raise CeremonyError('チャレンジが無効または期限切れです。やり直してください。')
        return entry[0]
    def registration(self):
        self.ensure()
        if self.credential:
            raise CeremonyError('登録済みです。先に研究用登録をリセットしてください。')
        return self.remember('reg',generate_registration_options(
            rp_id='localhost',rp_name='jun-auth-lab (fictional)',
            user_id=b'jun-auth-lab-fictional',user_name='demo@jun-auth-lab.invalid',
            user_display_name='Fictional lab account',timeout=60000,
            authenticator_selection=AuthenticatorSelectionCriteria(
                resident_key=ResidentKeyRequirement.REQUIRED,
                user_verification=UserVerificationRequirement.REQUIRED)))
    def register(self,credential):
        self.ensure()
        challenge=self.consume('reg')
        if self.credential:
            raise CeremonyError('登録済みです。')
        try:
            verified=verify_registration_response(credential=credential,
                expected_challenge=challenge,expected_rp_id='localhost',
                expected_origin=ORIGIN,require_user_verification=True)
        except Exception:
            raise CeremonyError('パスキー登録の検証に失敗しました。') from None
        self.credential=Credential(verified.credential_id,verified.credential_public_key,verified.sign_count)
        return {'verified':True,'message':'登録成功。公開鍵とCredential ID、署名カウンターをRAMに保持。'}
    def authentication(self):
        self.ensure()
        if not self.credential:
            raise CeremonyError('先に研究用パスキーを登録してください。')
        return self.remember('auth',generate_authentication_options(rp_id='localhost',timeout=60000,
            allow_credentials=[PublicKeyCredentialDescriptor(id=self.credential.credential_id)],
            user_verification=UserVerificationRequirement.REQUIRED))
    def authenticate(self,credential):
        self.ensure()
        challenge=self.consume('auth')
        item=self.credential
        if not item:
            raise CeremonyError('登録が見つかりません。')
        try:
            if base64url_to_bytes(credential['id'])!=item.credential_id:
                raise ValueError()
            verified=verify_authentication_response(credential=credential,
                expected_challenge=challenge,expected_rp_id='localhost',expected_origin=ORIGIN,
                credential_public_key=item.public_key,credential_current_sign_count=item.sign_count,
                require_user_verification=True)
            if verified.credential_id != item.credential_id:
                raise ValueError()
        except Exception:
            raise CeremonyError('パスキー認証の検証に失敗しました。') from None
        item.sign_count=verified.new_sign_count
        return {'verified':True,'message':'認証成功。チャレンジ・RP ID・Origin・署名等の検証を通過。'}
    def reset(self):
        self.pending.clear()
        self.credential=None
