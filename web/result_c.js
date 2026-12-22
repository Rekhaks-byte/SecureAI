 /* RESULT-C */
 const LV=['SAFE','SUSPICIOUS','HIGH RISK','CRITICAL'];
 const LS={'SAFE':'We found no warning signs. Still stay careful with unknown senders.','SUSPICIOUS':'Some warning signs. Do not click, pay or share details until you verify through the official website or app.','HIGH RISK':'Several warning signs match known scam patterns. Do not open it or enter any details.','CRITICAL':'Strong, repeated signs of a scam or malicious app. Do not interact with it, and report it.'};
 const lv=String(d.risk_level||''),lc='rs-'+lv.replace(/ /g,'-');
 const sc=Math.max(0,Math.min(100,Number(d.risk_score)||0));
 c.classList.add('res');
 c.append(h('div',{class:'rs-hero '+lc},
  h('div',{class:'rs-top'},h('div',{class:'rs-ring',style:'--p:'+sc},h('span',{},sc)),
   h('div',{class:'rs-txt'},h('div',{class:'rs-lvl'},lv),h('div',{class:'rs-sent'},LS[lv]||''))),
  h('div',{class:'rs-ruler'},LV.map(k=>h('div',{class:k===lv?'on':''},k)))));
 if(d.scam_type)c.append(h('div',{class:'rs-pill'},'Scam type: '+d.scam_type));
 c.append(h('div',{class:'mu rs-target'},d.target));
 const ind=(d.indicators||[]).filter(x=>x&&x.label);
 const hl=(d.highlights||[]).filter(x=>x&&x.text);
 let signs=[],usedReasons=false;
 if(ind.length)signs=ind.map(x=>[x.label,(typeof x.weight==='number'&&x.weight)?'+'+x.weight:'']);
 else if(hl.length)signs=hl.map(x=>[x.text,'']);
 else if((d.reasons||[]).length){signs=d.reasons.map(r=>[r,'']);usedReasons=true}
 if(signs.length)c.append(h('div',{class:'rs-h'},'Signs we found'),h('div',{},signs.map(g=>h('span',{class:'rs-chip'},g[0],g[1]?h('b',{},' '+g[1]):''))));
 if(ind.length&&hl.length)c.append(h('div',{class:'rs-h'},'Words that raised the alarm'),h('div',{},hl.map(x=>h('span',{class:'rs-chip rs-soft'},x.text))));
 const todo=((d.what_to_do&&d.what_to_do.length)?d.what_to_do:d.recommendations)||[];
 if(todo.length)c.append(h('div',{class:'rs-do'},h('div',{class:'rs-h'},'Do this now'),h('ol',{},todo.map(r=>h('li',{},r)))));
 if(lv==='HIGH RISK'||lv==='CRITICAL')c.append(h('div',{class:'row'},h('a',{class:'rs-call',href:'tel:1930'},'Call 1930')));
 const feat=((d.explanation||{}).features||[]).filter(x=>x.contribution).sort((a,b)=>Math.abs(b.contribution)-Math.abs(a.contribution)).slice(0,4);
 const mo=h('details',{class:'rs-more'},h('summary',{},'More details'),h('div',{class:'mu'},(d.scan_type||'').toUpperCase()+DOT+(d.analysis_method||d.prediction||'')));
 if((d.reasons||[]).length&&!usedReasons)mo.append(h('b',{},'Why'),h('ul',{},d.reasons.map(r=>h('li',{},r))));
 if((d.recommendations||[]).length&&d.what_to_do&&d.what_to_do.length)mo.append(h('b',{},'More advice'),h('ul',{},d.recommendations.map(r=>h('li',{},r))));
 if(feat.length)mo.append(h('b',{},'Biggest model factors'),h('div',{},feat.map(x=>h('span',{class:'chip'},x.label+' ('+(x.contribution>0?'+':'')+x.contribution+')'))));
 c.append(mo);
