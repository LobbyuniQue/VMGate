// Offline Edge rendering only. Use an isolated temp profile and mocked /api/* responses.
'use strict';
const assert=require('node:assert/strict');
const path=require('node:path');
const fs=require('node:fs');
const sizes=[[320,640],[390,800],[820,720],[1280,890]];
const out=process.env.VMGATE_SHOTS_WEB;

async function measure(page,panels) {
  return page.evaluate(selectors=>{
    const values={};
    const width=document.documentElement.clientWidth;
    for(const selector of selectors) {
      const nodes=document.querySelectorAll(selector);
      if(!nodes.length) throw new Error('Missing panel '+selector);
      const visible=[...nodes].filter(node=>node.getClientRects().length);
      if(!visible.length) throw new Error('Hidden panel '+selector);
      values[selector]=Math.max(...visible.map(node=>{
        const {left,right}=node.getBoundingClientRect();
        return Math.max(0,node.scrollWidth-node.clientWidth,Math.ceil(right-width),Math.ceil(-left));
      }));
    }
    return values;
  },['html','body',...panels]);
}

async function checkLayout(page,panels,actions=[]) {
  const overflow=await measure(page,panels);
  const targets={};
  for(const selector of actions) {
    const element=page.locator(selector);
    assert(await element.isVisible(),selector+' must be visible');
    const result=await element.evaluate(node=>{
      node.scrollIntoView({block:'center',inline:'nearest',behavior:'instant'});
      const r=node.getBoundingClientRect();
      const target=document.elementFromPoint(r.x+r.width/2,r.y+r.height/2);
      return {
        reachable:r.left>=-1 && r.right<=innerWidth+1 && r.top>=-1 && r.bottom<=innerHeight+1 && !!target && node.contains(target),
        width:Math.round(r.width),height:Math.round(r.height)
      };
    });
    targets[selector]=result;
    assert(result.reachable,selector+' is clipped or covered');
  }
  assert(Math.max(...Object.values(overflow))<=1,'unexpected horizontal overflow '+JSON.stringify(overflow));
  return {overflow,targets};
}

async function matrix(page,name,panels,actions) {
  const results=[];
  for(const [width,height] of sizes) {
    await page.setViewportSize({width,height});
    await page.mouse.move(0,0);
    await page.evaluate(async()=>{
      await document.fonts.ready;
      window.scrollTo(0,0);
      const content=document.getElementById('n-content');
      if(content)content.scrollTop=0;
      await new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve)));
    });
    const screenshot=name+'-'+width+'x'+height+'.png';
    if(out){
      fs.mkdirSync(out,{recursive:true});
      await page.screenshot({path:path.join(out,screenshot)});
      if(await page.evaluate(()=>document.documentElement.scrollHeight>innerHeight+1)){
        await page.screenshot({path:path.join(out,'full',screenshot),fullPage:true});
      }
    }
    const metrics=await checkLayout(page,panels,actions);
    results.push({width,height,...metrics,screenshot:out?screenshot:null});
    console.log(name,width+'x'+height,'maxOverflow='+Math.max(...Object.values(metrics.overflow))+'px','actions='+actions.length);
  }
  if(out)fs.writeFileSync(path.join(out,name+'.json'),JSON.stringify({
    environment:'Mock API responses / CSS viewport, device scale factor 1',
    browser:page.context().browser().version(),name,results
  },null,2)+'\n');
}
module.exports={matrix,checkLayout};
