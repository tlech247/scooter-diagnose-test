// Offline-only C++-reference-style packet assembly. Never import into a live 101112131415161718191A1B1C1D1E1F sender.
import {aes128EcbBlock} from './aes-offline41.js';
const from=s=>Uint8Array.from(s.match(/../g).map(x=>parseInt(x,16)));
export const KEY=from('569241E02137A7FAE7424B3195E954F6'), FW=from('97CFB802844143DE56002B3B34780A5D'), BLE=from('101112131415161718191A1B1C1D1E1F');
const xor=(a,b)=>Uint8Array.from(a,(x,i)=>x^b[i]);
function seed(count,prefix,finalByte=0){const s=new Uint8Array(16);s[0]=prefix;s[1]=(count>>>24)&255;s[2]=(count>>>16)&255;s[3]=(count>>>8)&255;s[4]=count&255;s.set(BLE.slice(0,8),5);s[15]=finalByte;return s}
function aes(b){return aes128EcbBlock(KEY,b)}
export function cryptoNext(payload,count){const out=new Uint8Array(payload.length);for(let pos=0;pos<payload.length;pos+=16){const stream=aes(seed(count,1,pos/16+1));for(let i=0;i<Math.min(16,payload.length-pos);i++)out[pos+i]=payload[pos+i]^stream[i]}return out}
export function crcNext(data,count){const payload=data.slice(3);let state=aes(seed(count,89,payload.length&255));const header=new Uint8Array(16);header.set(data.slice(0,3));state=aes(xor(header,state));for(let pos=0;pos<payload.length;pos+=16){const block=new Uint8Array(16);block.set(payload.slice(pos,pos+16));state=aes(xor(block,state))}const stream=aes(seed(count,1,0));return xor(stream,state).slice(0,4)}
export function buildEncryptedPacket(data,count){if(data.length<3)throw Error('Paket muss mindestens 3 Headerbytes enthalten');const payload=data.slice(3);let crypt,trailer;if(count===0){const stream=aes(FW);crypt=payload.map((x,i)=>x^stream[i%16]);const crc=(~payload.reduce((a,b)=>a+b,0))&65535;trailer=Uint8Array.from([0,0,crc&255,crc>>>8,0,0])}else{crypt=cryptoNext(payload,count);const crc=crcNext(data,count);trailer=Uint8Array.from([...crc,(count>>>8)&255,count&255])}const out=new Uint8Array(data.length+6);out.set(data.slice(0,3));out.set(crypt,3);out.set(trailer,data.length);return out}
