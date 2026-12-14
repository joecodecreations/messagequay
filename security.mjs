import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
const check = process.argv.includes('--check');
function walk(dir) { return fs.readdirSync(dir,{withFileTypes:true}).flatMap(e=>e.name.startsWith('.')||e.name==='node_modules'?[]:e.isDirectory()?walk(path.join(dir,e.name)):e.name.endsWith('.html')?[path.join(dir,e.name)]:[]); }
let failed=false;
for (const file of walk('.')) {
 let html=fs.readFileSync(file,'utf8');
 const hashes=[...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/gi)].filter(m=>! /\bsrc\s*=/.test(m[1])).map(m=>"'sha256-"+createHash('sha256').update(m[2]).digest('base64')+"'");
 const policy=["default-src 'self'","script-src 'self' "+[...new Set(hashes)].join(' ')+" https://www.googletagmanager.com","script-src-attr 'none'","style-src 'self' 'unsafe-inline' https://fonts.googleapis.com","font-src 'self' https://fonts.gstatic.com","img-src 'self' data: https:","connect-src 'self' https://app.courtbriefly.com https://www.google-analytics.com https://region1.google-analytics.com https://www.googletagmanager.com","object-src 'none'","base-uri 'none'","form-action 'self' https://app.custodycommander.com https://app.courtbriefly.com","frame-src 'none'","upgrade-insecure-requests"].join('; ');
 const meta='<meta http-equiv="Content-Security-Policy" content="'+policy+'">\n  <meta name="referrer" content="strict-origin-when-cross-origin">';
 const clean=html.replace(/\s*<meta\s+http-equiv=["']Content-Security-Policy["'][^>]*>/gi,'').replace(/\s*<meta\s+name=["']referrer["'][^>]*>/gi,'');
 const next=clean.replace(/<head>/i,'<head>\n  '+meta);
 if(/<[^>]+\son[a-z]+\s*=/i.test(next)) { console.error(file+': inline event handler would be blocked'); failed=true; }
 if(check && html!==next){ console.error(file+': stale browser policy; run node scripts/security.mjs'); failed=true; }
 if(!check)fs.writeFileSync(file,next);
}
if(failed)process.exitCode=1;
else console.log(check?'Marketing security policies verified':'Marketing security policies updated');
