// Offline only. Synthetic handshake state transitions modeled after NinebotCrypto.cpp.
// No Bluetooth APIs or writes. AES-CBC first block is AES-ECB of one 16-byte block.
const FW=hex('97CFB802844143DE56002B3B34780A5D');
function hex(s){return Uint8Array.from(s.match(/../g).map(v=>parseInt(v,16)))}
function fmt(a){return Array.from(a,b=>b.toString(16).padStart(2,'0')).join('').toUpperCase()}
function concat(...arrays){const a=new Uint8Array(arrays.reduce((n,x)=>n+x.length,0));let p=0;for(const x of arrays){a.set(x,p);p+=x.length}return a}
async function shaKey(a,b){return new Uint8Array(await crypto.subtle.digest('SHA-1',concat(a,b))).slice(0,16)}
async function aes(block,key){const k=await crypto.subtle.importKey('raw',key,'AES-CBC',false,['encrypt']);const encrypted=new Uint8Array(await crypto.subtle.encrypt({name:'AES-CBC',iv:new Uint8Array(16)},k,block));return encrypted.slice(0,16)}
async function first(payload,key){const stream=await aes(FW,key);return payload.map((b,i)=>b^stream[i%16])}
function firstFrame(plain,encrypted){const p=plain.slice(3);let crc=(~p.reduce((n,b)=>n+b,0))&65535;return concat(plain.slice(0,3),encrypted,Uint8Array.of(0,0,crc&255,crc>>8,0,0))}
function assert(cond,label){if(!cond)throw Error(label)}
export async function runHandshakeOffline(){
 const lines=[];const pass=(label,ok)=>{assert(ok,label);lines.push('PASS | '+label)};
 const name=new TextEncoder().encode('TESTDEVICE000001');assert(name.length===16,'Name 16 Byte');
 let key=await shaKey(name,FW);pass('Initialer SHA-1-Schlüssel',fmt(key)==='569241E02137A7FAE7424B3195E954F6');
 const firstPlain=hex('5AA5003E215B0045FF');let firstEncrypted=firstFrame(firstPlain,await first(firstPlain.slice(3),key));
 pass('0x5B CryptoFirst C++-Referenzvektor',fmt(firstEncrypted)==='5AA500485573D14652000001FE0000');
 const bleNonce=hex('00112233445566778899AABBCCDDEEFF');const responsePayload=concat(hex('213E5B00'),bleNonce,new Uint8Array(10));assert(responsePayload.length===30,'Antwortlänge');
 const responsePlain=concat(hex('5AA51E'),responsePayload);const responseFrame=firstFrame(responsePlain,await first(responsePayload,key));
 const decoded=concat(responseFrame.slice(0,3),await first(responseFrame.slice(3,-6),key));
 pass('Synthetische 0x5B-Antwort entschlüsselt',fmt(decoded)===fmt(responsePlain));
 pass('BLE-Nonce aus Antwort an Offset 7',fmt(decoded.slice(7,23))===fmt(bleNonce));
 key=await shaKey(name,decoded.slice(7,23));pass('Schlüsselwechsel Name + BLE-Nonce',fmt(key)!=='569241E02137A7FAE7424B3195E954F6');
 const appNonce=hex('FFEEDDCCBBAA99887766554433221100');const before=fmt(key);key=await shaKey(appNonce,bleNonce);
 pass('Schlüsselwechsel App-Nonce + BLE-Nonce',fmt(key)!==before);
 pass('Falsche 0x5B-Antwort wird abgewiesen',!(decoded[5]===0x5C));
 lines.push('Ergebnis: 7/7 bestanden.');lines.push('WICHTIG: Synthetische Antwort, keine echte BLE307-RX-Nachricht. CRCNext, vollständige 0x5C/0x5D-Paketfolge und Firmware V5.6.6 hier nicht verifiziert.');
 return lines.join('\n');
}
