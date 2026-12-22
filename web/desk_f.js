/* DESK-F */
(function(){
 var $=function(s){return document.querySelector(s)};
 var box=$('#desk');if(!box)return;
 var SV='<svg viewBox="0 0 24 24" width="26" height="26" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">';
 var ICONS={paste:'<rect x="6" y="4" width="12" height="17" rx="2"/><path d="M9 4h6v3H9z"/><path d="M9 12h6M9 16h4"/>',search:'<circle cx="11" cy="11" r="6"/><path d="M20 20l-4.5-4.5"/>',shield:'<path d="M12 3l7 3v5c0 5-3 8-7 10-4-2-7-5-7-10V6z"/><path d="M9 12l2 2 4-4"/>'};
 function icon(k){var s=h('span',{class:'dk-ic'});s.innerHTML=SV+ICONS[k]+'</svg>';return s}
 var LV=[['SAFE','No warning signs were found.'],['SUSPICIOUS','Verify before you click, pay or share.'],['HIGH RISK','Do not open it or enter details.'],['CRITICAL','Do not interact with it. Report it.']];
 var dom=['cybercrime','gov','in'].join('.');
 var nEl=h('b',{},'-'),tEl=h('b',{},'-'),sEl=h('b',{},'-'),list=h('div',{class:'dk-list'});
 function stat(l,e){return h('div',{class:'dk-stat'},e,h('span',{},l))}
 var glance=h('section',{class:'dk-card dk-dark'},h('div',{class:'dk-t'},'Your safety at a glance'),
  h('div',{class:'dk-stats'},stat('Checks',nEl),stat('Threats found',tEl),stat('Security score',sEl)),
  h('div',{class:'dk-sub'},'Recent checks'),list,
  h('div',{class:'dk-note'},'Counts come from your own scan history.'));
 var help=h('section',{class:'dk-card dk-help'},h('div',{class:'dk-t'},'Lost money? Act fast'),
  h('p',{},'Call the national cyber crime helpline, then report online.'),
  h('div',{class:'row'},h('a',{class:'dk-call',href:'tel:1930'},'Call 1930')),
  h('p',{class:'dk-dom'},'Report online: '+dom));
 var steps=[['paste','Paste','Add a link, a message or QR text. You can also upload an APK.'],['search','We check','SecureAI looks for warning signs and explains each one.'],['shield','You decide','You get a clear verdict and what to do next.']];
 var how=h('section',{class:'dk-card'},h('div',{class:'dk-t'},'How it works'),
  h('ol',{class:'dk-steps'},steps.map(function(s){return h('li',{},icon(s[0]),h('div',{},h('b',{},s[1]),h('span',{},s[2])))})));
 var lvl=h('section',{class:'dk-card'},h('div',{class:'dk-t'},'The four levels'),
  LV.map(function(x){return h('div',{class:'dk-lv dk-'+x[0].replace(' ','-')},h('i',{}),h('b',{},x[0]),h('span',{},x[1]))}));
 box.append(glance,help,how,lvl);
 function jget(u){return fetch(u).then(function(r){if(!r.ok)throw new Error(r.status);return r.json()})}
 function openItem(id){if(typeof show!=='function')return;
  jget('/api/history/'+id).then(function(d){show(d)}).catch(function(){var m=$('#msg');if(m)m.textContent='Could not open that check.'})}
 function load(){
  jget('/api/stats').then(function(s){
   nEl.textContent=(s.total_scans==null?'-':s.total_scans);
   tEl.textContent=(s.threats==null?'-':s.threats);
   sEl.textContent=(s.security_score==null?'-':s.security_score)}).catch(function(){});
  jget('/api/history?limit=3').then(function(l){
   list.replaceChildren();
   if(!Array.isArray(l)||!l.length){list.append(h('div',{class:'dk-empty'},'No checks yet. Paste a link or message to begin.'));return}
   l.slice(0,3).forEach(function(i){var t=String(i.target||'');
    list.append(h('button',{type:'button',class:'dk-row dk-'+String(i.risk_level||'').replace(' ','-'),onclick:function(){openItem(i.id)}},
     h('span',{class:'dk-tg'},t.length>38?t.slice(0,36)+'...':t),
     h('span',{class:'dk-lvl'},(i.risk_score==null?'':i.risk_score+' ')+(i.risk_level||''))))})
  }).catch(function(){})}
 if(typeof show==='function'&&!show.__desk){var o=show;var w=function(){var r=o.apply(this,arguments);setTimeout(load,500);return r};w.__desk=1;show=w}
 var nav=$('#nav');if(nav)nav.addEventListener('click',function(){setTimeout(load,400)});
 load();
})();
