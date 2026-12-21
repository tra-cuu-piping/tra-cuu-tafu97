// Giai ma noi dung ngay trong trinh duyet: moi file trong app/ lay tu d/<ma>.bin (AES-256-CBC + gzip)
var TYPES={html:'text/html; charset=utf-8',js:'text/javascript; charset=utf-8',pdf:'application/pdf'};
var manifest=null,manifestKey=null;
self.addEventListener('install',function(){self.skipWaiting();});
self.addEventListener('activate',function(e){e.waitUntil(self.clients.claim());});
function db(){return new Promise(function(ok,no){var r=indexedDB.open('k',1);r.onupgradeneeded=function(){r.result.createObjectStore('k');};r.onsuccess=function(){ok(r.result);};r.onerror=no;});}
function getKey(){return db().then(function(d){return new Promise(function(ok,no){var q=d.transaction('k').objectStore('k').get('key');q.onsuccess=function(){var v=q.result;ok(v&&v.exp>Date.now()?v.key:null);};q.onerror=no;});});}
function open(id,key){
 return fetch(new URL('d/'+id+'.bin',self.registration.scope),{cache:'no-cache'}).then(function(r){if(!r.ok)throw new Error('404');return r.arrayBuffer();}).then(function(buf){
  var u=new Uint8Array(buf);return crypto.subtle.decrypt({name:'AES-CBC',iv:u.slice(0,16)},key,u.slice(16));
 }).then(function(plain){return new Response(new Blob([plain]).stream().pipeThrough(new DecompressionStream('gzip'))).arrayBuffer();});
}
function page(msg,status){return new Response('<!DOCTYPE html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><body style="font:16px Segoe UI,Arial;padding:24px">'+msg+'</body>',{status:status,headers:{'Content-Type':TYPES.html}});}
self.addEventListener('fetch',function(e){
 var url=new URL(e.request.url),scope=new URL(self.registration.scope);
 if(url.origin!==scope.origin||url.pathname.indexOf(scope.pathname+'app/')!==0)return;
 var path=decodeURIComponent(url.pathname.slice((scope.pathname+'app/').length));
 e.respondWith(getKey().then(function(key){
  if(!key)return Response.redirect(scope.href+'index.html',302);
  var ready=(manifest&&manifestKey)?Promise.resolve(manifest):open('m',key).then(function(b){manifest=JSON.parse(new TextDecoder().decode(b));manifestKey=1;return manifest;});
  return ready.then(function(m){
   var id=m[path];if(!id)return page('File PDF này không được đưa lên web. Mở trên máy tính nội bộ.',404);
   return open(id,key).then(function(body){return new Response(body,{headers:{'Content-Type':TYPES[path.split('.').pop().toLowerCase()]||'application/octet-stream','Cache-Control':'no-store'}});});
  }).catch(function(){manifest=null;return Response.redirect(scope.href+'index.html#khoa',302);});
 }));
});
