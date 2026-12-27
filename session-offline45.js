(function(g){'use strict';
class OfflineSession45 {
 constructor(){this.reset();}
 reset(){this.phase='NEW';this.tx=0;this.rx=0;this.pending=null;this.generation=(this.generation||0)+1;}
 start(){if(this.phase!=='NEW')throw Error('Sitzung bereits aktiv');this.phase='FIRST';}
 sendFirst(){if(this.phase!=='FIRST')throw Error('CryptoFirst nicht erlaubt');this.phase='WAIT_FIRST';return {kind:'first',generation:this.generation};}
 receiveFirst(ok){if(this.phase!=='WAIT_FIRST')throw Error('Unerwartete Erstantwort');if(!ok)throw Error('Integritaet fehlgeschlagen');this.phase='NEXT';}
 sendNext(){if(this.phase!=='NEXT'||this.pending!==null)throw Error('TX gesperrt');if(this.tx>=65536)throw Error('Zaehler erschoepft');const n=this.tx;this.pending=n;return {counter:n,generation:this.generation};}
 confirmTx(ok){if(this.pending===null)throw Error('Kein TX ausstehend');if(!ok){this.pending=null;throw Error('TX fehlgeschlagen; erneute Sitzung erforderlich');}this.tx=this.pending+1;this.pending=null;}
 receiveNext(counter,valid){if(this.phase!=='NEXT')throw Error('CryptoNext nicht erlaubt');if(!valid)throw Error('CRC/Authentifizierung fehlgeschlagen');if(counter!==this.rx)throw Error('RX Zaehler falsch');this.rx++;}
}
g.OfflineSession45=OfflineSession45;
})(globalThis);
