/* Ninebot Diagnose 3.1: passive RX frame analysis + single pairing attempt.
   Load after ble-debug.js and before type=module app.js. No BLE writes. */
(() => {
  'use strict';
  if (window.__ninebotDiag31) return;
  window.__ninebotDiag31 = true;
  const SERVICE_RX = '6e400003-b5a3-f393-e0a9-e50e24dcca9e';
  let pairAttempted = false;
  const hex = b => [...b].map(x => x.toString(16).padStart(2,'0')).join(' ').toUpperCase();
  function log(s) {
    const line = `[Diagnose 3.1 ${new Date().toLocaleTimeString('de-DE')}] ${s}`;
    console.info(line);
    let out = document.getElementById('diag31-log');
    if (!out) return;
    out.textContent += line + '\n';
    out.scrollTop = out.scrollHeight;
  }
  function analyze(view) {
    if (!view) return;
    const bytes = new Uint8Array(view.buffer, view.byteOffset, view.byteLength);
    log(`RX-Rohdaten: ${bytes.length} Byte; HEX=${hex(bytes)}`);
    let pos = 0;
    while (pos < bytes.length) {
      if (pos + 3 > bytes.length || bytes[pos] !== 0x5A || bytes[pos+1] !== 0xA5) {
        log(`Offset ${pos}: kein 5A A5-Paketbeginn; verbleibend=${bytes.length-pos} Byte`);
        break;
      }
      const n = bytes[pos+2];
      const len = 9+n;
      if (pos+len > bytes.length) {
        log(`Offset ${pos}: Laengenfeld=${n}, erwartet ${len} Byte, vorhanden ${bytes.length-pos}; unvollstaendig oder anderes Format`);
        break;
      }
      const frame = bytes.slice(pos,pos+len);
      let sum=0;
      for(let i=3;i<7+n;i++) sum+=frame[i];
      const check=(0xFFFF ^ (sum & 0xFFFF)) & 0xFFFF;
      const received=frame[7+n] | (frame[8+n]<<8);
      log(`Frame Offset=${pos}, Laenge=${len}, CMD=0x${frame[5].toString(16).padStart(2,'0').toUpperCase()}, Checksum=${check===received?'OK':'FEHLER'}, Rest=${bytes.length-(pos+len)} Byte`);
      pos+=len;
    }
  }
  const C = window.BluetoothRemoteGATTCharacteristic?.prototype;
  if (C && typeof C.addEventListener === 'function') {
    const original = C.addEventListener;
    C.addEventListener = function(type, listener, options) {
      if(type !== 'characteristicvaluechanged' || this.uuid !== SERVICE_RX || !listener) return original.call(this,type,listener,options);
      const wrapped = function(event) {
        try { analyze(event.target?.value); } catch(e) { log('Analysefehler: '+e.message); }
        if(typeof listener === 'function') return listener.call(this,event);
        return listener.handleEvent(event);
      };
      return original.call(this,type,wrapped,options);
    };
  }
  function init() {
    const panel = document.createElement('section');
    panel.style.cssText='background:#18283d;color:#fff;padding:12px;margin:10px;border:1px solid #6dbbfa;border-radius:8px;position:relative;z-index:5;font:14px system-ui';
    const heading=document.createElement('strong');heading.textContent='Diagnose 3.1 | RX-Analyse & Pairing-Sperre';panel.append(heading);
    const p=document.createElement('p');p.textContent='Nur ein Pairing-Versuch pro Seitenaufruf. Keine zusaetzlichen Bluetooth-Befehle. Tuning-Buttons nicht betaetigen.';panel.append(p);
    const out=document.createElement('pre');out.id='diag31-log';out.style.cssText='max-height:230px;overflow:auto;white-space:pre-wrap;overflow-wrap:anywhere';panel.append(out);
    const save=document.createElement('button');save.type='button';save.textContent='Diagnose 3.1 speichern';save.addEventListener('click',()=>{const blob=new Blob([out.textContent],{type:'text/plain'});const url=URL.createObjectURL(blob);const a=document.createElement('a');a.href=url;a.download='diagnose31-log.txt';a.click();setTimeout(()=>URL.revokeObjectURL(url),1000)});panel.append(save);
    document.body.prepend(panel);
    document.addEventListener('click', e => {
      const button=e.target.closest?.('#btn-pair');
      if(!button) return;
      if(pairAttempted) { e.preventDefault();e.stopImmediatePropagation();log('Zweiter Pairing-Versuch blockiert. Seite fuer neuen Versuch neu laden.');return; }
      pairAttempted=true;
      button.disabled=true;
      log('Pairing-Versuch gestartet; weitere Klicks gesperrt.');
    }, true);
    log('Diagnose 3.1 aktiv. Empfangsanalyse bereit.');
  }
  if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',init,{once:true});else init();
})();
