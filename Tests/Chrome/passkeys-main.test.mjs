import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import vm from 'node:vm';
import {webcrypto} from 'node:crypto';
const source = await fs.readFile(new URL('../../ChromeExtension/passkeys-main.js',import.meta.url),'utf8');
function fixture() {
  const sent=[],fallback=[];let listener;
  const window={postMessage(message){sent.push(message);}};window.top=window;
  const scope={window,location:{protocol:'https:',origin:'https://example.com'},isSecureContext:true,
    navigator:{credentials:{create:async o=>{fallback.push(o);return 'browser';},get:async o=>{fallback.push(o);return 'browser';}}},
    crypto:webcrypto,ArrayBuffer,Uint8Array,DOMException,AbortController,btoa,atob,setTimeout,clearTimeout,
    PublicKeyCredential:class{},AuthenticatorAttestationResponse:class{},AuthenticatorAssertionResponse:class{},
    addEventListener(_,fn){listener=fn;}};
  vm.createContext(scope);vm.runInContext(source,scope);
  return {scope,sent,fallback,reply(data,origin='https://example.com'){listener({source:window,origin,data:{channel:'vault-passkey-response',id:sent[0].id,...data}});}};
}
const options=()=>({publicKey:{rp:{id:'example.com',name:'Example'},user:{id:new Uint8Array([1,2]),name:'public'},challenge:new Uint8Array(32).fill(7),pubKeyCredParams:[{type:'public-key',alg:-7}]}});
const result={id:'AQI',rawId:'AQI',type:'public-key',clientExtensionResults:{credProps:{rk:true}},response:{clientDataJSON:'e30',attestationObject:'AQI',authenticatorData:'AQI',publicKey:'AQI',publicKeyAlgorithm:-7,transports:['internal']}};
test('web passkey create encodes buffers and returns browser-compatible credential methods',async()=>{
 const f=fixture(),pending=f.scope.navigator.credentials.create(options());
 assert.equal(JSON.parse(f.sent[0].options).publicKey.user.id,'AQI');
 f.reply({status:'ok',passkey:JSON.stringify(result)},'https://other.invalid');
 f.reply({status:'ok',passkey:JSON.stringify(result)});
 const cred=await pending;assert.ok(cred instanceof f.scope.PublicKeyCredential);
 assert.ok(cred.response instanceof f.scope.AuthenticatorAttestationResponse);
 assert.deepEqual([...new Uint8Array(cred.rawId)],[1,2]);assert.equal(cred.response.getPublicKeyAlgorithm(),-7);
 assert.equal(cred.getClientExtensionResults().credProps.rk,true);assert.equal(cred.toJSON().id,'AQI');
});
test('abort cancels native request; explicit fallback invokes the original browser',async()=>{
 const f=fixture(),controller=new AbortController();const pending=f.scope.navigator.credentials.create({...options(),signal:controller.signal});
 controller.abort();await assert.rejects(pending,{name:'AbortError'});assert.equal(f.sent.at(-1).channel,'vault-passkey-cancel');
 const other=fixture(),next=other.scope.navigator.credentials.create(options());other.reply({status:'fallback'});
 assert.equal(await next,'browser');assert.equal(other.fallback.length,1);
});
test('conditional requests offer Vault while retaining browser completion; unsupported extensions use the browser',async()=>{
 const f=fixture();assert.equal(await f.scope.navigator.credentials.get({...options(),mediation:'conditional'}),'browser');
 const o=options();o.publicKey.extensions={prf:{}};assert.equal(await f.scope.navigator.credentials.create(o),'browser');assert.deepEqual(f.sent.map(m=>m.channel),['vault-passkey-offer','vault-passkey-withdraw']);assert.equal(f.fallback.length,2);
});
test('web passkey assertion exposes signature buffers and never attestation methods',async()=>{
 const f=fixture(),pending=f.scope.navigator.credentials.get(options());
 f.reply({status:'ok',passkey:JSON.stringify({...result,response:{clientDataJSON:'e30',authenticatorData:'AQI',signature:'AQI',userHandle:'AQI'}})});
 const cred=await pending;assert.ok(cred.response instanceof f.scope.AuthenticatorAssertionResponse);assert.equal(cred.response.getPublicKey,undefined);
 assert.equal(new Uint8Array(cred.response.signature).length,2);
});

test('GitHub webauthn-json can replace toJSON before serializing the assertion',async()=>{
 const f=fixture(),pending=f.scope.navigator.credentials.get(options());
 f.reply({status:'ok',passkey:JSON.stringify({...result,response:{clientDataJSON:'e30',authenticatorData:'AQI',signature:'AQI',userHandle:'AQI'}})});
 const cred=await pending;
 // GitHub's public browser ponyfill assigns its converter after credentials.get.
 cred.toJSON=()=>({id:cred.id,response:{signature:btoa(String.fromCharCode(...new Uint8Array(cred.response.signature)))}});
 assert.equal(JSON.parse(JSON.stringify(cred)).response.signature,'AQI=');
});

test('assertion transports RP and every allowed credential ID without changing the user handle',async()=>{
 const f=fixture();
 const request={publicKey:{rpId:'github.com',challenge:new Uint8Array(32).fill(9),allowCredentials:[
  {type:'public-key',id:new Uint8Array([1,2])},{type:'public-key',id:new Uint8Array([3,4])}]}};
 const pending=f.scope.navigator.credentials.get(request);
 const sent=JSON.parse(f.sent[0].options).publicKey;
 assert.equal(sent.rpId,'github.com');
 assert.deepEqual(sent.allowCredentials.map(c=>c.id),['AQI','AwQ']);
 f.reply({status:'ok',passkey:JSON.stringify({...result,id:'AwQ',rawId:'AwQ',response:{clientDataJSON:'e30',authenticatorData:'AQI',signature:'AQI',userHandle:'BQY'}})});
 const credential=await pending;
 assert.deepEqual([...new Uint8Array(credential.rawId)],[3,4]);
 assert.deepEqual([...new Uint8Array(credential.response.userHandle)],[5,6]);
 assert.equal(credential.toJSON().response.userHandle,'BQY');
 assert.equal(f.fallback.length,0);
});
