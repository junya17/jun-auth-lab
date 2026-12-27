'use strict';
const $ = id => document.getElementById(id);
const token = document.querySelector('meta[name="lab-token"]').content;
const labs = {
 password:['パスワード認証','同じパスワードでもソルトが異なると保存値が変わる。','実際の暗号計算','Argon2idの計算コストと毎回異なるソルトが推測攻撃への耐性を高める。','ソルトは秘密にする必要がある？',['必要','不要'],1,'ソルトは保存値と一緒に保持してよい。'],
 hmac:['HMAC・改ざん検知','鍵を使ったメッセージ認証。','実際の暗号計算','HMACはメッセージの認証・完全性を確認する。暗号化ではない。','HMACはデータを暗号化する？',['する','しない'],1,'元データを隠すには暗号化が必要。'],
 session:['Cookie・セッション','架空のAliceをログイン済みにして、Cookieと権限を検証。','実際のHTTP通信','Cookieはブラウザに保存される。HttpOnlyはJavaScriptによる読み取りを制限する。','他人の情報へアクセスする権限はどこで検証？',['ブラウザ','サーバー'],1,'認可はAPIサーバーの責任。'],
 jwt:['JWT署名・期限','署名鍵とクレームを検証し、期限切れを拒否。','実際の署名検証','署名付きJWTのPayloadは通常読み取り可能。発行者・対象・期限も検証する。','正しい署名でも期限切れなら？',['許可','拒否'],1,'署名と有効期限の両方を確認する。'],
 refresh:['Refresh Token Rotation','一度使ったRefresh Tokenを無効化し、再利用を検知。','実際の状態モデル','更新済みトークンの再利用は漏洩の可能性。正常な再試行との区別も必要。','古いRefresh Tokenを再利用されたら？',['漏洩の可能性','必ず正常'],0,'同一ファミリーの失効などで被害範囲を減らす。'],
 xss:['XSS防御','入力データをコードとして実行させない。','安全な表示実験','textContentは文字列をテキストとして表示。CSP・出力コンテキストの適切な処理も重要。','HttpOnlyだけでXSS全体を防げる？',['防げる','防げない'],1,'Cookieを読めなくても、悪意あるJavaScriptによる操作は起こり得る。'],
 csrf:['CSRF防御','同一オリジン・起動トークンによるAPIリクエスト検証。','実際のHTTP通信','SameSiteはクロスサイトのCookie送信を制限。Origin検証とCSRFトークンは別の防御層。','SecureだけでCSRFを防げる？',['防げる','防げない'],1,'HTTPSを利用した別サイトからのリクエストもあり得る。'],
 origin:['Origin・CORS','スキーム、ホスト、ポートでオリジンを比較。','比較モデル','CORSはブラウザ上の読み取り制限。サーバー自身の認証・認可は別。','同じホストでもポートが違う場合は？',['同一オリジン','別オリジン'],1,'パスはオリジンの構成要素ではない。'],
 authz:['認証と認可','ログイン済みの主体とオブジェクト所有者を比較。','実際の権限判定','IDが推測困難でも、オブジェクトへのアクセス権限を毎回検証する。','UUIDを使えば認可不要？',['不要','必要'],1,'IDの秘匿性と権限の有無は別。'],
 signature:['公開鍵・チャレンジ','P-256署名を作成し、公開鍵で検証。','実際の暗号計算','一度だけ使えるチャレンジで古い署名の再利用を防ぐ。これはWebAuthnではなく署名の原理模型。','公開鍵だけで新しい署名を作れる？',['作れる','作れない'],1,'新しい署名の生成には秘密鍵が必要。'],
 passkey:['WebAuthn・パスキー','架空アカウントのパスキー登録と認証。','任意の実機実験','RP IDとOriginを検証し、チャレンジへの署名で認証。端末側の認証器が必要。','サーバーに保管する鍵は？',['秘密鍵','公開鍵'],1,'秘密鍵は認証器またはパスキープロバイダー側で管理。']
};
let selected='password',busy=false,log=[];
async function post(path, body, includeToken=true){
 const headers={'Content-Type':'application/json'};
 if(includeToken)headers['X-Lab-Token']=token;
 const response=await fetch('/api/'+path,{method:'POST',headers,body:body===undefined?undefined:JSON.stringify(body),cache:'no-store',credentials:'same-origin'});
 const data=await response.json();return {status:response.status,data};
}
function check(r){if(r.status>=400)throw new Error(r.data.error||'失敗'); return r.data;}
function setState(label,kind=''){$('state').textContent=label;$('state').className='tag '+kind;}
function button(label,fn,primary=false){
 const b=document.createElement('button');b.textContent=label;b.className=primary?'primary':'';
 b.addEventListener('click',()=>execute(fn));$('actions').append(b);return b;
}
function updateButtons(){for(const b of document.querySelectorAll('#actions button,#navigation button'))b.disabled=busy;}
async function execute(fn){
 if(busy)return;busy=true;updateButtons();setState('実行中');
 try{await fn();if($('state').textContent==='実行中')setState('完了','good');}
 catch(e){$('message').textContent=e.message||'処理に失敗しました。';setState('未完了','bad');}
 finally{busy=false;updateButtons();}
}
function display(steps,evidence){
 $('steps').replaceChildren();
 for(const step of steps){
  const li=document.createElement('li');li.className=step.ok===true?'ok':step.ok===false?'fail':'';
  const title=document.createElement('strong');title.textContent=step.title;
  const detail=document.createElement('span');detail.textContent=step.detail;
  li.append(title,detail);$('steps').append(li);
 }
 $('stepcount').textContent=steps.length+' ステップ';
 $('evidence').textContent=JSON.stringify(evidence,null,2);
}
async function standard(){
 const r=check(await post('experiment/'+selected));
 display(r.steps,r.evidence);$('message').textContent='実験完了。処理フローと観測データを確認してください。';
 if(selected==='xss'){
   $('sample-panel').hidden=false;$('sample').textContent=r.evidence.sample;
 }
}
function event(label,r,expected){
 log.push({title:label,detail:'HTTP '+r.status+' · '+(r.data.error||r.data.note||'サーバーの応答を受信'),ok:r.status===expected});
 display(log.map(({title,detail,ok})=>({title,detail,ok})),{last_http_status:r.status,response:r.data});
 $('message').textContent=r.status===expected?'期待した応答を確認。':'想定と異なる応答。';if(r.status!==expected)setState('想定外','bad');
}
function actions(){
 $('actions').replaceChildren();
 if(selected==='session'){
  const session=(label,path,status)=>button(label,async()=>event(label,await post('session/'+path),status),path==='login');
  session('架空Aliceでログイン','login',200);
  session('セッション確認','whoami',200);
  session('自分の情報','object/alice-demo',200);
  session('Bobの情報を要求','object/bob-demo',403);
  session('ログアウト','logout',200);
  button('ログアウト後の確認',async()=>event('ログアウト後の確認',await post('session/whoami'),401));
  $('instruction').textContent='架空のAliceのみ。ログイン→自分の情報→Bobの情報→ログアウトの順に試してください。CookieはHttpOnly・SameSite=Strict。';
 }else if(selected==='csrf'){
  button('正しいリクエスト',async()=>event('Host / Origin / トークン一致',await post('csrf/check'),200),true);
  button('トークンなしで検証',async()=>event('トークンなしを拒否',await post('csrf/check',undefined,false),403));
  $('instruction').textContent='同一オリジンの安全な研究APIでトークン有無を比較します。実際の他サイトへのリクエストは行いません。';
 }else if(selected==='passkey'){
  button('対応状況を確認',async()=>{const d=check(await post('passkey/status'));display([{title:'WebAuthn依存と端末の状態',detail:d.available?'サーバー側ライブラリあり':'サーバー側ライブラリなし',ok:d.available}],{...d,browser:!!window.PublicKeyCredential,secureContext:window.isSecureContext});$('message').textContent=d.available?'対応状況を確認。':'READMEの任意依存をインストールしてください。';},true);
  button('架空パスキーを登録',()=>ceremony('register'));
  button('パスキーで認証',()=>ceremony('auth'));
  button('研究用登録をリセット',async()=>{const d=check(await post('passkey/reset'));$('message').textContent=d.message;display([{title:'サーバー側登録を消去',detail:d.message,ok:true}],d);});
  $('instruction').textContent='任意機能。実際の端末のパスキープロバイダーに架空登録が残る場合があります。READMEを確認してください。';
 }else{
  button('実験を実行',standard,true);
  $('instruction').textContent='架空データのみ。実際のパスワード、鍵、外部アカウントは使用しません。';
 }
}
function toBytes(s){const raw=atob(s.replace(/-/g,'+').replace(/_/g,'/').padEnd(Math.ceil(s.length/4)*4,'='));return Uint8Array.from(raw,c=>c.charCodeAt(0));}
function b64url(buffer){const arr=new Uint8Array(buffer);let raw='';for(const byte of arr)raw+=String.fromCharCode(byte);return btoa(raw).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');}
function prepare(options,kind){
 options.challenge=toBytes(options.challenge);
 if(kind==='register')options.user.id=toBytes(options.user.id);
 for(const k of ['allowCredentials','excludeCredentials']) if(options[k])options[k]=options[k].map(v=>({...v,id:toBytes(v.id)}));
 return options;
}
function encodeCredential(cred,kind){
 const r=cred.response;
 const response={clientDataJSON:b64url(r.clientDataJSON)};
 if(kind==='register'){
   response.attestationObject=b64url(r.attestationObject);
   if(r.getTransports)response.transports=r.getTransports();
 }else{
   response.authenticatorData=b64url(r.authenticatorData);
   response.signature=b64url(r.signature);
   response.userHandle=r.userHandle?b64url(r.userHandle):null;
 }
 return {id:cred.id,rawId:b64url(cred.rawId),type:cred.type,response,
   clientExtensionResults:cred.getClientExtensionResults()};
}
async function ceremony(kind){
 if(!window.PublicKeyCredential||!window.isSecureContext)throw new Error('このブラウザではWebAuthnを利用できません。');
 if(kind==='register'&&!confirm('架空の研究用パスキーが端末に登録され、設定によりパスキープロバイダーに同期される場合があります。続行しますか？'))return;
 const options=check(await post('passkey/'+kind+'-options'));
 const publicKey=prepare(options,kind);
 const cred=await navigator.credentials[kind==='register'?'create':'get']({publicKey});
 if(!cred)throw new Error('認証器から応答がありません。');
 const r=check(await post('passkey/'+kind+'-verify',encodeCredential(cred,kind)));
 display([{title:'チャレンジ取得',detail:'90秒で期限切れになるランダムなチャレンジ。'},
          {title:'端末の認証器',detail:'公開鍵認証の応答を作成。'},
          {title:'サーバーで検証',detail:r.message,ok:r.verified}],r);
 $('message').textContent=r.message;
}
function select(lab){
 selected=lab;log=[];const d=labs[lab];
 for(const nav of document.querySelectorAll('.nav')){nav.classList.toggle('active',nav.dataset.lab===lab);nav.setAttribute('aria-current',nav.dataset.lab===lab?'page':'false');}
 $('title').textContent=d[0];$('description').textContent=d[1];$('kind').textContent=d[2];$('point').textContent=d[3];$('question').textContent=d[4];$('answer').textContent='';
 $('sample-panel').hidden=true;$('sample').textContent='';
 $('choices').replaceChildren();
 d[5].forEach((v,i)=>{const b=document.createElement('button');b.textContent=String.fromCharCode(65+i)+'. '+v;b.addEventListener('click',()=>$('answer').textContent=(i===d[6]?'正解！ ':'惜しい！ ')+d[7]);$('choices').append(b);});
 $('steps').replaceChildren();const li=document.createElement('li');li.className='placeholder';li.textContent='実験を実行してください。';$('steps').append(li);$('stepcount').textContent='未実行';$('evidence').textContent='未実行';$('message').textContent='実験を開始してください。';setState('待機中');actions();
}
for(const nav of document.querySelectorAll('.nav'))nav.addEventListener('click',()=>select(nav.dataset.lab));
select('password');
