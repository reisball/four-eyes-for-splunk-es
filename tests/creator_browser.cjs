/* Isolated Chromium regressions: real Creator JS + synthetic Studio data only.
   PLAYWRIGHT_CORE=/existing/path/to/playwright-core node tests/creator_browser.cjs
   No live Splunk, credentials, installation or externally managed browser. */
const assert=require('node:assert/strict'),fs=require('node:fs'),http=require('node:http'),path=require('node:path');
const {chromium}=require(process.env.PLAYWRIGHT_CORE||'playwright-core');
const root=path.resolve(__dirname,'..');
(async()=>{
 const server=http.createServer((req,res)=>{
  const file=path.resolve(root,'.'+new URL(req.url,'http://localhost').pathname);
  if(!file.startsWith(root+path.sep)){res.writeHead(403).end();return;}
  fs.readFile(file,(error,body)=>{if(error){res.writeHead(404).end();return;}res.setHeader('Content-Type',file.endsWith('.js')?'text/javascript':'text/html');res.end(body);});
 });
 await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
 let browser;
 try{
  browser=await chromium.launch({executablePath:process.env.CHROME_PATH||'/usr/bin/google-chrome',headless:true,args:['--no-sandbox']});
  const page=await browser.newPage(),errors=[],metrics=[];
  page.on('pageerror',error=>errors.push(error.message));
  await page.setContent('<button id="before">Vorher</button><main id="editor"></main><button id="after">Nachher</button>');
  await page.addScriptTag({path:path.join(root,'scripts/spl_editor.js')});
  await page.evaluate(()=>createSplEditor(document.getElementById('editor'),{value:'index=test'}));
  const spl=page.getByRole('textbox',{name:'SPL search',exact:true});
  await spl.focus();await page.keyboard.press('Tab');
  assert.equal(await page.evaluate(()=>document.activeElement.textContent),'Expand editor');
  await spl.focus();await page.keyboard.press('Shift+Tab');
  assert.equal(await page.evaluate(()=>document.activeElement.id),'before');
  assert.equal(await spl.inputValue(),'index=test');
  for(const kind of ['entity','threat','annotation','additional']){
   for(const width of [1200,800,640,360]){
    await page.setViewportSize({width,height:513});
    await page.goto('http://127.0.0.1:'+server.address().port+'/tests/fixtures/creator_kv_smoke.html?kind='+kind);
    await page.getByRole('button',{name:'Remove row',exact:true}).waitFor();
    const sizes=await page.evaluate(()=>({viewport:innerWidth,height:innerHeight,root:document.documentElement.scrollWidth,rows:document.querySelector('.rows').clientWidth,rowsScroll:document.querySelector('.rows').scrollWidth,row:document.querySelector('.row').clientWidth,rowScroll:document.querySelector('.row').scrollWidth,controls:[...document.querySelectorAll('.row input,.row button')].map(el=>{const r=el.getBoundingClientRect();return {left:r.left,right:r.right,top:r.top,bottom:r.bottom};})}));
    assert.ok(sizes.root<=width,JSON.stringify({kind,width,sizes}));
    assert.ok(sizes.rowsScroll<=sizes.rows,JSON.stringify({kind,width,sizes}));
    assert.ok(sizes.rowScroll<=sizes.row,JSON.stringify({kind,width,sizes}));
    for(const control of sizes.controls){assert.ok(control.left>=0&&control.right<=width);assert.ok(control.bottom<=405,'Controls clipped below shipped entity panel');}
    if(kind==='entity'){
     assert.equal(sizes.controls.length,5);
     if(width<=700){assert.ok(sizes.controls[2].top>sizes.controls[0].top,'Entity fields must reflow');}
     else assert.equal(sizes.controls[2].top,sizes.controls[0].top);
    }
    metrics.push({kind,...sizes});
   }
  }
  await page.goto('http://127.0.0.1:'+server.address().port+'/tests/fixtures/creator_kv_smoke.html?kind=entity');
  await page.getByRole('textbox',{name:'Message (or default) 1',exact:true}).fill('Risiko für $user$ auf $dest$');
  await page.getByRole('textbox',{name:'Message (or default) 1',exact:true}).blur();
  await page.waitForFunction(()=>__fixture.events.length>0);
  let rows=await page.evaluate(()=>JSON.parse(__fixture.events.at(-1).payload['click.value']));
  assert.deepEqual(rows,[{entity:'user',score:'70',type:'user',message:'Risiko für $user$ auf $dest$'}]);
  await page.getByRole('button',{name:'+ Add row',exact:true}).click();
  assert.equal(await page.getByRole('button',{name:'Remove row',exact:true}).count(),2);
  await page.getByRole('button',{name:'Remove row',exact:true}).last().click();
  assert.equal(await page.getByRole('button',{name:'Remove row',exact:true}).count(),1);
  assert.equal(await page.getByRole('textbox',{name:'Message (or default) 1',exact:true}).inputValue(),'Risiko für $user$ auf $dest$');
  assert.deepEqual(errors,[]);
  const report={scope:'Local Chromium Creator components; synthetic Studio data; not native Splunk view/edit mode or outer navigation',metrics,errors,checks:['Native Tab/Shift+Tab leave SPL unchanged and move focus forward/backward','Installed shell CSS fixture: body minimum, negative row margin, clearfix grid items and native input width','4 editor kinds × 1200/800/640/360px at height 513; no horizontal document or row overflow','Entity fields reflow below 700px without hiding controls','Edit/add/remove preserves the original four-field token payload']};
  const output=process.env.CREATOR_REPORT;
  if(output)fs.writeFileSync(output,JSON.stringify(report,null,2)+'\n');
  console.log(JSON.stringify(report,null,2));
 }finally{if(browser)await browser.close();await new Promise(resolve=>server.close(resolve));}
})().catch(error=>{console.error(error);process.exitCode=1;});
