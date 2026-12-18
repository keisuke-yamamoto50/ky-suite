
'use strict';
(() => {
  const spare=new URLSearchParams(location.search).get('ledger')==='2';
  const key=spare?'ky.gensetsu.vault.1.second':'ky.gensetsu.vault.1';
  const jump=document.getElementById('ledger-switch');
  if(spare){
    jump.textContent='元の家計簿に戻る';
    jump.href='./gensetsu.html';
    document.title='限界節約（ゲンセツ）｜別の家計簿';
  }else{
    jump.addEventListener('click',event=>{
      if(!confirm('元の記録は消さずに、別の家計簿を開きます。元の記録を読むには元の合言葉が必要です。続けますか？'))event.preventDefault();
    });
  }
  const frame=document.getElementById('ledger');
  const valid64=(s,max)=>typeof s==='string'&&s.length>0&&s.length<=max&&s.length%4===0&&/^[A-Za-z0-9+/]+={0,2}$/.test(s);
  const valid=p=>p&&p.v===1&&Array.isArray(Object.keys(p))&&Object.keys(p).length===4&&valid64(p.salt,24)&&p.salt.length===24&&valid64(p.iv,16)&&p.iv.length===16&&valid64(p.data,11000000);
  const respond=data=>frame.contentWindow.postMessage(data,'*');
  window.addEventListener('message',({source,origin,data})=>{
    if(source!==frame.contentWindow||origin!=='null'||!data||typeof data!=='object')return;
    if(data.kind==='gensetsu-ready'){
      try{
        const raw=localStorage.getItem(key),packet=raw===null?null:JSON.parse(raw);
        if(raw!==null&&!valid(packet))throw Error('invalid local vault');
        respond({kind:'gensetsu-init',packet});
      }catch{respond({kind:'gensetsu-init',packet:null,error:true})}
    } else if(data.kind==='gensetsu-save'&&Number.isSafeInteger(data.id)){
      try{
        if(!valid(data.packet))throw Error('invalid packet');
        const {v,salt,iv,data:cipher}=data.packet;
        localStorage.setItem(key,JSON.stringify({v,salt,iv,data:cipher}));
        respond({kind:'gensetsu-ack',id:data.id,ok:true});
      }catch{respond({kind:'gensetsu-ack',id:data.id,ok:false})}
    } else if(data.kind==='gensetsu-lock'){
      frame.src='./gensetsu-frame.html?v=20261217151843';
    }
  });
  frame.src='./gensetsu-frame.html?v=20261217151843';
})();
