// Giai ma noi dung ngay trong trinh duyet: moi file trong app/ lay tu d/<ma>.bin (AES-256-CBC + gzip)
var TYPES={html:'text/html; charset=utf-8',js:'text/javascript; charset=utf-8',pdf:'application/pdf',webp:'image/webp',png:'image/png'};
var manifest=null,manifestKey=null;
self.addEventListener('install',function(){self.skipWaiting();});
self.addEventListener('activate',function(e){e.waitUntil(self.clients.claim());});
function db(){return new Promise(function(ok,no){var r=indexedDB.open('k',1);r.onupgradeneeded=function(){r.result.createObjectStore('k');};r.onsuccess=function(){ok(r.result);};r.onerror=no;});}
function getKey(){return db().then(function(d){return new Promise(function(ok,no){var q=d.transaction('k').objectStore('k').get('key');q.onsuccess=function(){ok(q.result);};q.onerror=function(){no(q.error);};});}).then(function(v){
 if(!v||!v.raw||v.exp<=Date.now())return null;
 return crypto.subtle.importKey('raw',v.raw,{name:'AES-CBC'},false,['decrypt']);});}
function why(e){return (e&&((e.name||'')+' '+(e.message||'')))||String(e);}
function loadManifest(key){return (manifest&&manifestKey)?Promise.resolve(manifest):open('m',key).then(function(b){manifest=JSON.parse(new TextDecoder().decode(b));manifestKey=1;prune(manifest);return manifest;});}
// Tai file ma hoa: ten file = ma bam noi dung (khong doi) -> luu trong bo nho trinh duyet, lan sau khong tai lai. 'm' (muc luc) luon tai moi.
function fetchBin(id){
 var u=new URL('d/'+id+'.bin',self.registration.scope);
 if(id==='m'||typeof caches==='undefined')return fetch(u,{cache:'no-cache'}).then(function(r){if(!r.ok)throw new Error('404');return r.arrayBuffer();});
 return caches.open('bin1').then(function(c){return c.match(u).then(function(hit){
  if(hit)return hit.arrayBuffer();
  return fetch(u).then(function(r){if(!r.ok)throw new Error('404');var cp=r.clone();return r.arrayBuffer().then(function(b){c.put(u,cp).catch(function(){});return b;});});
 });}).catch(function(){return fetch(u).then(function(r){if(!r.ok)throw new Error('404');return r.arrayBuffer();});});
}
// don cac file cu khong con trong muc luc
function prune(m){if(typeof caches==='undefined')return;var keep={};Object.keys(m).forEach(function(k){keep[new URL('d/'+m[k]+'.bin',self.registration.scope).href]=1;});
 caches.open('bin1').then(function(c){return c.keys().then(function(ks){ks.forEach(function(k){if(!keep[k.url])c.delete(k);});});}).catch(function(){});}
function open(id,key){
 return fetchBin(id).then(function(buf){
  var u=new Uint8Array(buf);return crypto.subtle.decrypt({name:'AES-CBC',iv:u.slice(0,16)},key,u.slice(16));
 }).then(function(plain){
  if(typeof DecompressionStream==='undefined')return gunzip(new Uint8Array(plain)).buffer;
  return new Response(new Blob([plain]).stream().pipeThrough(new DecompressionStream('gzip'))).arrayBuffer();});
}
// giai nen gzip bang JS cho may khong co DecompressionStream (iOS truoc 16.4)
function gunzip(u){
 var p=10,flg=u[3];
 if(flg&4){p+=2+(u[p]|u[p+1]<<8);}if(flg&8){while(u[p++]);}if(flg&16){while(u[p++]);}if(flg&2)p+=2;
 var n=u.length,out=new Uint8Array((u[n-4]|u[n-3]<<8|u[n-2]<<16|u[n-1]<<24)>>>0),o=0,bit=0,cnt=0;
 function bits(k){var v=bit;while(cnt<k){v|=u[p++]<<cnt;cnt+=8;}bit=v>>>k;cnt-=k;return v&((1<<k)-1);}
 function build(lens){var c=new Uint16Array(16),s=new Uint16Array(lens.length),of=new Uint16Array(16),i;for(i=0;i<lens.length;i++)c[lens[i]]++;c[0]=0;for(i=1;i<16;i++)of[i]=of[i-1]+c[i-1];for(i=0;i<lens.length;i++)if(lens[i])s[of[lens[i]]++]=i;return{c:c,s:s};}
 function dec(h){var code=0,first=0,index=0;for(var len=1;len<16;len++){code|=bits(1);var c=h.c[len];if(code-first<c)return h.s[index+code-first];index+=c;first=(first+c)<<1;code<<=1;}throw new Error('gzip');}
 var LB=[3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258],LE=[0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0],
  DB=[1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577],DE=[0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13],
  ORD=[16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15],last,type,lh,dh,i;
 do{last=bits(1);type=bits(2);
  if(type===0){bit=0;cnt=0;var len=u[p]|u[p+1]<<8;p+=4;out.set(u.subarray(p,p+len),o);p+=len;o+=len;continue;}
  if(type===1){var f=[],d=[];for(i=0;i<288;i++)f.push(i<144?8:i<256?9:i<280?7:8);for(i=0;i<30;i++)d.push(5);lh=build(f);dh=build(d);}
  else if(type===2){var hl=bits(5)+257,hd=bits(5)+1,hc=bits(4)+4,cl=[],lens=[],s,r,prev;for(i=0;i<19;i++)cl.push(0);for(i=0;i<hc;i++)cl[ORD[i]]=bits(3);var ch=build(cl);
   while(lens.length<hl+hd){s=dec(ch);if(s<16){lens.push(s);continue;}if(s===16){prev=lens[lens.length-1];r=bits(2)+3;}else{prev=0;r=s===17?bits(3)+3:bits(7)+11;}while(r--)lens.push(prev);}
   lh=build(lens.slice(0,hl));dh=build(lens.slice(hl));}
  else throw new Error('gzip');
  for(;;){var x=dec(lh);if(x<256){out[o++]=x;continue;}if(x===256)break;x-=257;var l=LB[x]+bits(LE[x]),y=dec(dh),from=o-(DB[y]+bits(DE[y]));while(l--)out[o++]=out[from++];}
 }while(!last);
 return out;
}
function page(msg,status){return new Response('<!DOCTYPE html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><body style="font:16px Segoe UI,Arial;padding:24px">'+msg+'</body>',{status:status,headers:{'Content-Type':TYPES.html}});}
self.addEventListener('fetch',function(e){
 var url=new URL(e.request.url),scope=new URL(self.registration.scope);
 if(url.origin!==scope.origin||url.pathname.indexOf(scope.pathname+'app/')!==0)return;
 var path=decodeURIComponent(url.pathname.slice((scope.pathname+'app/').length));
 // trang dang nhap hoi truoc: co khoa va giai ma duoc khong
 if(path==='__ping'){e.respondWith(getKey().then(function(key){
   if(!key)throw new Error('phần chạy nền không đọc được khoá đã lưu');
   return loadManifest(key).then(function(){return {ok:true};});
  }).catch(function(x){manifest=null;return {ok:false,err:why(x)};}).then(function(j){return new Response(JSON.stringify(j),{headers:{'Content-Type':'application/json','Cache-Control':'no-store'}});}));return;}
 e.respondWith(getKey().then(function(key){
  if(!key)return Response.redirect(scope.href+'index.html#khoa',302);
  return loadManifest(key).then(function(m){
   var id=m[path];if(!id)return page('File PDF này không được đưa lên web. Mở trên máy tính nội bộ.',404);
   return open(id,key).then(function(body){return new Response(body,{headers:{'Content-Type':TYPES[path.split('.').pop().toLowerCase()]||'application/octet-stream','Cache-Control':'no-store'}});});
  });
 }).catch(function(x){manifest=null;return page('Không mở được: '+why(x)+'<br><br><a href="'+scope.href+'index.html#khoa">Đăng nhập lại</a>',500);}));
});