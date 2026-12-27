// Offline-only receiver validation for synthetic NinebotCrypto-style packets.
// This is not a BLE receiver and must not be used to accept live packets.
import {KEY,FW,cryptoNext,crcNext} from './crypto-packet-offline43.js';
import {aes128EcbBlock} from './aes-offline41.js';
const same=(a,b)=>a.length===b.length && a.every((x,i)=>x===b[i]);
export function decodeSyntheticPacket(frame,expectedCounter){
  if(!(frame instanceof Uint8Array)||frame.length<9)throw Error('Unvollständiges Paket: mindestens 9 Byte erforderlich');
  if(frame[0]!==0x5a||frame[1]!==0xa5)throw Error('Ungültiger Paketkopf');
  const count=((frame[frame.length-2]<<8)|frame[frame.length-1]);
  if(!Number.isInteger(expectedCounter)||expectedCounter<0||expectedCounter>65535)throw Error('Ungültiger erwarteter Zähler');
  if(count!==expectedCounter)throw Error(`Nachrichtenzähler unerwartet: ${count} statt ${expectedCounter}`);
  const payload=frame.slice(3,-6),header=frame.slice(0,3),plain=new Uint8Array(frame.length-6);plain.set(header);
  if(count===0){const stream=aes128EcbBlock(KEY,FW);plain.set(payload.map((x,i)=>x^stream[i%16]),3);
    const checksum=(~plain.slice(3).reduce((a,b)=>a+b,0))&65535;
    const expected=Uint8Array.from([0,0,checksum&255,checksum>>>8,0,0]);
    if(!same(frame.slice(-6),expected))throw Error('CRCFirst/Trailer ungültig');
  }else{
    plain.set(cryptoNext(payload,count),3);
    const crc=crcNext(plain,count);
    if(!same(crc,frame.slice(-6,-2)))throw Error('CRCNext ungültig');
  }
  return plain;
}
