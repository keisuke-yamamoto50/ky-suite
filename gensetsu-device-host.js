
'use strict';
(() => {
 const frame=document.getElementById('ledger');
 const current=document.querySelector('meta[name="gensetsu-version"]').content;
 let updateWait=null,requestId=0,updating=false,checking=false,available=false;
 function saveBarrier(){
   return new Promise((resolve,reject)=>{
     const id=++requestId;
     const timeout=setTimeout(()=>{updateWait=null;reject(Error('save-timeout'));},8000);
     updateWait={id,finish(ok){clearTimeout(timeout);updateWait=null;if(ok)resolve();else reject(Error('unsaved'));}};
     emit({kind:'device-prepare-update',id});
   });
 }
 async function latest(){
   const url=new URL('./gensetsu.html',location.href);
   url.searchParams.set('refresh',String(Date.now()));
   const controller=new AbortController(),timeout=setTimeout(()=>controller.abort(),9000);
   try{
     const res=await fetch(url,{cache:'no-store',credentials:'omit',signal:controller.signal});
     if(!res.ok)throw Error('page');
     const html=await res.text();
     const version=html.match(/<meta name="gensetsu-version" content="([0-9]{14})">/)?.[1];
     if(!html.includes('<meta name="gensetsu-app" content="device">')||!version)throw Error('page');
     return {url,version};
   }finally{clearTimeout(timeout);}
 }
 function versionNotice(){emit({kind:'device-version',available});}
 function notice(text,busy){emit({kind:'device-update-status',text,busy});}
 async function checkVersion(){
   if(updating||checking||document.hidden)return;
   checking=true;
   try{const {version}=await latest();if(!updating){const old=available;available=version>current;if(old!==available)versionNotice();}}catch{}finally{checking=false;}
 }
 async function updateApp(){
   if(updating)return;updating=true;frame.inert=true;notice('最新版を確認中…',true);
   try{
     const {url,version}=await latest();
     available=version>current;versionNotice();
     if(!available){notice('最新版です。',false);return;}
     notice('記録の保存を確認中…',true);await saveBarrier();
     location.replace(url.href);
   }catch(err){
     notice(err.message==='unsaved'||err.message==='save-timeout'?'保存を確認できないため更新しませんでした。':'通信できません。ネットにつないで更新してください。',false);
   }finally{
     frame.inert=false;updating=false;
   }
 }
 document.addEventListener('visibilitychange',checkVersion);
 addEventListener('online',checkVersion);
 setInterval(checkVersion,300000);
 const name='gensetsu-device-vault-v1';
 const table='ledger';
 const emit=m=>frame.contentWindow.postMessage(m,'*');
 function openDB(){
   return new Promise((resolve,reject)=>{
     const r=indexedDB.open(name,1);
     r.onupgradeneeded=()=>r.result.createObjectStore(table);
     r.onerror=()=>reject(r.error);r.onblocked=()=>reject(Error('blocked'));
     r.onsuccess=()=>resolve(r.result);
   });
 }
 const db=openDB();db.catch(()=>{});
 const dataOK=x=>x&&typeof x.iv==='string'&&/^[a-zA-Z0-9+/]{16}$/.test(x.iv)&&typeof x.data==='string'&&x.data.length>=24&&x.data.length<=11000000&&/^[a-zA-Z0-9+/]+={0,2}$/.test(x.data);
 const keyOK=x=>x instanceof CryptoKey&&!x.extractable&&x.algorithm.name==='AES-GCM'&&x.usages.includes('decrypt')&&x.usages.includes('encrypt');
 const recordOK=x=>x&&Number.isSafeInteger(x.version)&&x.version>0&&keyOK(x.key)&&dataOK(x.packet);
 async function read(){
   const d=await db;
   return new Promise((resolve,reject)=>{
     const r=d.transaction(table).objectStore(table).get('main');
     r.onerror=()=>reject(r.error);
     r.onsuccess=()=>{const x=r.result;if(x&&!recordOK(x))reject(Error('stored data'));else resolve(x||null)};
   });
 }
 async function write(m){
   if(!keyOK(m.key)||!dataOK(m.packet)||!Number.isSafeInteger(m.version)||m.version<0)throw Error('invalid input');
   const d=await db;
   return new Promise((resolve,reject)=>{
     const tx=d.transaction(table,'readwrite'), store=tx.objectStore(table), q=store.get('main');
     tx.onabort=()=>reject(tx.error||Error('stale version'));
     tx.onerror=()=>reject(tx.error||Error('write failed'));
     const version=m.version+1;
     tx.oncomplete=()=>resolve(version);
     q.onsuccess=()=>{
       const old=q.result;
       if((old?.version||0)!==m.version||(old&&!recordOK(old))){tx.abort();return}
       store.put({version,key:old?.key||m.key,packet:m.packet},'main');
     };
   });
 }
 addEventListener('message',async ev=>{
   if(ev.source!==frame.contentWindow||ev.origin!=='null'||!ev.data)return;
   const m=ev.data;
   if(m.kind==='device-update-ready'&&updateWait?.id===m.id){updateWait.finish(m.ok===true);return;}
   if(m.kind==='device-request-update'){void updateApp();return;}
   if(m.kind==='device-ready'){try{emit({kind:'device-init',record:await read()});if(available)versionNotice();void checkVersion();}catch{emit({kind:'device-init',error:true})}}
   if(m.kind==='device-save'&&Number.isSafeInteger(m.id)){try{emit({kind:'device-ack',id:m.id,ok:true,version:await write(m)})}catch{emit({kind:'device-ack',id:m.id,ok:false})}}
 });
 frame.src='./gensetsu-device-frame.html?v=20261217195311';
})();
