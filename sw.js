// Pitchside — funciona sem internet. Rede primeiro para o app (pega atualizações), cache como reserva.
const V='pitchside-v2',SHELL=['./','index.html','privacidade.html','manifest.webmanifest','icons/favicon-192.png','icons/icon-512.png','icons/apple-touch-icon.png','icons/favicon-32.png','icons/icon.svg'];
self.addEventListener('install',e=>{e.waitUntil(caches.open(V).then(c=>c.addAll(SHELL)).then(()=>self.skipWaiting()))});
self.addEventListener('activate',e=>{e.waitUntil(caches.keys().then(ks=>Promise.all(ks.filter(k=>k!=V).map(k=>caches.delete(k)))).then(()=>self.clients.claim()))});
self.addEventListener('fetch',e=>{
  const r=e.request,u=new URL(r.url);if(r.method!='GET')return;
  if(u.hostname=='fonts.googleapis.com'||u.hostname=='fonts.gstatic.com'){
    e.respondWith(caches.open(V).then(c=>c.match(r).then(hit=>{const f=fetch(r).then(res=>{if(res.ok||res.type=='opaque')c.put(r,res.clone());return res}).catch(()=>hit);return hit||f})));return}
  if(u.origin!=location.origin)return;
  // a página sempre confere com o servidor (o GitHub Pages deixa o navegador guardar por 10 min)
  const pg=r.mode=='navigate'||/(\/|\.html)$/.test(u.pathname);
  e.respondWith((pg?fetch(u.href,{cache:'no-cache',credentials:'same-origin'}):fetch(r)).then(res=>{if(res.ok){const cp=res.clone();caches.open(V).then(c=>c.put(r,cp))}return res})
    .catch(()=>caches.match(r,{ignoreSearch:r.mode=='navigate'}).then(hit=>hit||(r.mode=='navigate'?caches.match('index.html'):Response.error()))));
});
