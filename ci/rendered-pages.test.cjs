'use strict';
const assert = require('node:assert/strict');
const {test} = require('node:test');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const {routes} = require('../castle-gate/analyzers/rendered-pages');
const {DomSemanticsProbe} = require('../castle-gate/analyzers/dom-semantics-probe');

test('central DOM checks read actual documents and fail closed for invalid or missing routes', t => {
  const source = fs.mkdtempSync(path.join(os.tmpdir(), 'rendered-'));
  const dist = path.join(source, 'dist');
  const before = process.env.CASTLE_RENDERED_DIR;
  t.after(() => {
    if (before === undefined) delete process.env.CASTLE_RENDERED_DIR;
    else process.env.CASTLE_RENDERED_DIR = before;
    fs.rmSync(source,{recursive:true,force:true});
  });
  process.env.CASTLE_RENDERED_DIR = dist;
  const probe = new DomSemanticsProbe();
  const run = () => probe.run(source);
  const blocked = () => {
    const result = run();
    assert.equal(result.scanned_files_count,0);
    assert.equal(Object.keys(result.controls).length,7);
    for (const item of Object.values(result.controls)) assert.equal(item.status,'FAIL');
  };
  fs.mkdirSync(path.join(source,'src/pages'),{recursive:true});
  blocked();
  const html = '<!doctype html><html lang="es"><head><title>Inicio</title><meta content="Sitio" name="description"><meta name="viewport" content="width=device-width"></head><body><header></header><main><h1>Inicio</h1><h2>Servicios</h2><img alt="Logo"></main><footer></footer></body></html>';
  for (const route of routes) {
    const file = path.join(dist,route+'.html');
    fs.mkdirSync(path.dirname(file),{recursive:true});
    fs.writeFileSync(file,html);
  }
  assert.equal(routes.length,31);
  const valid = run();
  assert.equal(valid.scanned_files_count,31);
  for (const item of Object.values(valid.controls)) assert.equal(item.status,'PASS');
  const home = path.join(dist,'index.html');
  fs.writeFileSync(home, '<!doctype html><html><head><script>/* <header><main><h1>Inicio</h1></main></header> */</script></head><body><h3>Wrong</h3><img><a aria-expanded="wrong" tabindex="2">link</a></body></html>');
  const invalid = run();
  assert.equal(invalid.scanned_files_count,31);
  for (const item of Object.values(invalid.controls)) assert.equal(item.status,'FAIL');
  fs.writeFileSync(home,html.replace('<h2>','<h2 style="color:#eee;background:#fff">'));
  assert.equal(run().controls['ACC-03.1'].status,'FAIL');
  fs.writeFileSync(home,'');
  blocked();
  fs.unlinkSync(home);
  blocked();
  fs.symlinkSync(path.join(dist,'404.html'),home);
  blocked();
  fs.unlinkSync(home);
  fs.writeFileSync(home,html);
  fs.writeFileSync(path.join(source,'src/pages/new.astro'),'<Layout />');
  blocked();
});
